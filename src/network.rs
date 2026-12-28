//! Sets up the container's own network namespace, and its way out with NAT.

use std::fs;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::{Command, Stdio};

use anyhow::{bail, ensure, Context, Result};
use nix::unistd::Pid;

use crate::config::{Network, Protocol, Publish, Subnet};
use crate::log;

const INTERFACE_PREFIX: &str = "cm";
const TABLE_PREFIX: &str = "sietch_";

/// A new network namespace has a loopback interface, but it is down.
pub fn enable_loopback() -> Result<()> {
    set_loopback_up().context("cannot enable the loopback interface")
}

fn set_loopback_up() -> io::Result<()> {
    // SAFETY: takes no pointers.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel just returned this descriptor and nothing else owns it.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };

    // SAFETY: ifreq is plain data, for which all zeroes is valid.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (to, from) in request.ifr_name.iter_mut().zip(b"lo") {
        *to = *from as libc::c_char;
    }
    // SAFETY: both calls get a valid ifreq, and the first fills in the flags.
    unsafe {
        if libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFFLAGS as _, &mut request) < 0 {
            return Err(io::Error::last_os_error());
        }
        request.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
        if libc::ioctl(socket.as_raw_fd(), libc::SIOCSIFFLAGS as _, &request) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// A pair of connected interfaces, `cm<N>` on the host and `eth0` in the
/// container, and an nftables table that belongs to them.
///
/// Every container has a network of its own, rather than sharing a bridge, so
/// containers cannot reach each other.
pub struct Nat {
    interface: String,
    /// Keeps other programs from using the published ports.
    _reserved: Vec<OwnedFd>,
}

impl Nat {
    pub fn create(init: Pid, network: &Network) -> Result<Self> {
        Self::try_create(init, network).context("cannot set up NAT")
    }

    fn try_create(init: Pid, config: &Network) -> Result<Self> {
        ensure!(
            fs::read_to_string("/proc/sys/net/ipv4/ip_forward")?.trim() == "1",
            "the host does not forward packets; enable it with 'sysctl net.ipv4.ip_forward=1'"
        );
        remove_stale_tables()?;

        let reserved = config.publish.iter().map(reserve).collect::<Result<_>>()?;
        let pid = init.to_string();
        let (interface, network) = create_interfaces(&pid, config.subnet)?;
        // From here on, dropping this cleans up.
        let nat = Self { interface, _reserved: reserved };
        let interface = nat.interface.as_str();
        let host = Ipv4Addr::from(network + 1);
        let container = Ipv4Addr::from(network + 2);

        // No IPv6, not even link-local addresses.
        run("ip", &["address", "add", &format!("{host}/30"), "dev", interface])?;
        run("ip", &["link", "set", "dev", interface, "addrgenmode", "none", "up"])?;
        let inside = |args: &[&str]| {
            run("nsenter", &[&["--net", "--target", &pid, "ip"], args].concat())
        };
        inside(&["address", "add", &format!("{container}/30"), "dev", "eth0"])?;
        inside(&["link", "set", "dev", "eth0", "addrgenmode", "none", "up"])?;
        inside(&["route", "add", "default", "via", &host.to_string()])?;

        run_with_input("nft", &["-f", "-"], &ruleset(interface, container, &config.publish))?;
        if !config.publish.is_empty() {
            // Connections to 127.0.0.1 would not leave the loopback interface.
            fs::write(format!("/proc/sys/net/ipv4/conf/{interface}/route_localnet"), "1")
                .context("cannot publish ports on 127.0.0.1")?;
        }
        warn_about_other_firewalls(!config.publish.is_empty());
        Ok(nat)
    }
}

impl Drop for Nat {
    fn drop(&mut self) {
        // Usually gone already, together with the container's namespace.
        let _ = run("ip", &["link", "delete", "dev", &self.interface]);
        let table = format!("{TABLE_PREFIX}{}", self.interface);
        // May not have been created if the setup failed.
        let _ = run("nft", &["delete", "table", "inet", &table]);
    }
}

/// Without this, a program that already uses the port would silently stop
/// getting connections.
fn reserve(publish: &Publish) -> Result<OwnedFd> {
    let address = (publish.host_address.unwrap_or(Ipv4Addr::UNSPECIFIED), publish.host_port);
    let socket = match publish.protocol {
        Protocol::Udp => UdpSocket::bind(address).map(OwnedFd::from),
        _ => TcpListener::bind(address).map(OwnedFd::from),
    };
    socket.with_context(|| format!("cannot publish on {}:{} of the host", address.0, address.1))
}

/// nftables rules that send connections for published ports to the container.
fn publish_rules(publish: &[Publish], container: Ipv4Addr) -> String {
    let rule = |p: &Publish| {
        let to = match p.host_address {
            Some(address) => format!("ip daddr {address}"),
            None => "fib daddr type local".into(),
        };
        let protocol = if p.protocol == Protocol::Udp { "udp" } else { "tcp" };
        let (from, port) = (p.host_port, p.port);
        format!("meta nfproto ipv4 {to} {protocol} dport {from} dnat ip to {container}:{port}")
    };
    publish.iter().map(rule).collect::<Vec<_>>().join("\n        ")
}

fn ruleset(interface: &str, container: Ipv4Addr, publish: &[Publish]) -> String {
    let published = publish_rules(publish, container);
    format!(
        r#"table inet {TABLE_PREFIX}{interface} {{
    chain forward {{
        type filter hook forward priority filter - 10;
        iifname "{interface}" ip saddr != {container} drop
        iifname "{interface}" meta nfproto ipv6 drop
        oifname "{interface}" ct state established,related accept
        oifname "{interface}" ct status dnat accept
        oifname "{interface}" drop
    }}
    # The host itself is not reachable, only what is behind it.
    chain input {{
        type filter hook input priority filter - 10;
        iifname "{interface}" ct state established,related accept
        iifname "{interface}" drop
    }}
    # Containers cannot reach each other through published ports either.
    chain prerouting {{
        type nat hook prerouting priority dstnat;
        iifname "{INTERFACE_PREFIX}*" return
        {published}
    }}
    # The same for connections from the host itself.
    chain output {{
        type nat hook output priority -100;
        {published}
    }}
    chain postrouting {{
        type nat hook postrouting priority srcnat;
        ip saddr 127.0.0.0/8 oifname "{interface}" masquerade
        ip saddr {container} oifname != "{interface}" masquerade
    }}
}}
"#
    )
}

/// Create the interfaces with the first free number. Returns the name and the
/// /30 network that belongs to it.
fn create_interfaces(pid: &str, pool: Subnet) -> Result<(String, u32)> {
    let IpAddr::V4(start) = pool.ip else { bail!("the subnet has to be IPv4") };
    let start = u32::from(start) & netmask(pool.prefix);
    let routes = routes()?;

    for number in 0..1u32 << (30 - pool.prefix) {
        let interface = format!("{INTERFACE_PREFIX}{number}");
        let network = start + number * 4;
        if interface_exists(&interface) || routes.iter().any(|route| route.overlaps(network)) {
            continue;
        }
        let add = ["link", "add", &interface, "type", "veth", "peer", "name", "eth0", "netns", pid];
        match run("ip", &add) {
            Ok(()) => return Ok((interface, network)),
            // Another sietch was faster.
            Err(_) if interface_exists(&interface) => {}
            Err(e) => return Err(e),
        }
    }
    bail!(
        "no free addresses in {}; set network.subnet to a network that the host does not use",
        String::from(pool)
    )
}

fn interface_exists(name: &str) -> bool {
    // Unlike /sys, this always shows the network namespace of the process.
    let interfaces = fs::read_to_string("/proc/net/dev").unwrap_or_default();
    interfaces.lines().any(|line| line.split(':').next().map(str::trim) == Some(name))
}

fn netmask(prefix: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
}

#[derive(Debug, PartialEq, Eq)]
struct Route {
    network: u32,
    mask: u32,
}

impl Route {
    /// Whether it covers part of a /30 network.
    fn overlaps(&self, network: u32) -> bool {
        let mask = self.mask & netmask(30);
        network & mask == self.network & mask
    }
}

fn routes() -> Result<Vec<Route>> {
    let table = fs::read_to_string("/proc/net/route").context("cannot read the routing table")?;
    Ok(parse_routes(&table))
}

/// Everything but default routes, including ones that are split up into a few
/// very large networks.
fn parse_routes(table: &str) -> Vec<Route> {
    // The kernel prints addresses as numbers, but keeps them in network order.
    let number = |text: &str| u32::from_str_radix(text, 16).ok().map(u32::from_be);
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            Some(Route { network: number(fields.get(1)?)?, mask: number(fields.get(7)?)? })
        })
        .filter(|route| route.mask >= netmask(8))
        .collect()
}

/// Remove tables left by a sietch that was killed. The interface is always
/// created before the table, so a table without one is not in use.
fn remove_stale_tables() -> Result<()> {
    let tables = output("nft", &["list", "tables", "inet"])?;
    for table in tables.lines().filter_map(|line| line.strip_prefix("table inet ")) {
        let Some(interface) = table.strip_prefix(TABLE_PREFIX) else { continue };
        if !interface_exists(interface) {
            // Another sietch may be removing it at the same time.
            let _ = run("nft", &["delete", "table", "inet", table]);
        }
    }
    Ok(())
}

/// The host's own firewall also decides about the container's packets. If it
/// drops them, tell which rules are missing, but leave adding them to the user.
fn warn_about_other_firewalls(published: bool) {
    for firewall in dropping_firewalls() {
        let missing = firewall.missing_rules();
        let outgoing = [missing.outgoing, missing.replies];
        for (commands, problem) in [
            (outgoing.into_iter().flatten().collect::<Vec<_>>(), "the container may not reach anything"),
            (
                missing.published.into_iter().filter(|_| published).collect(),
                "nobody may reach the published ports",
            ),
        ] {
            if !commands.is_empty() {
                log(format_args!(
                    "warning: the host's firewall drops forwarded packets by default, so \
                     {problem}. To allow it: {}",
                    commands.join(" && ")
                ));
            }
        }
    }
}

/// A chain that drops forwarded packets by default.
struct Firewall {
    /// Starts the command that adds a rule.
    insert: String,
    is_iptables: bool,
    /// The rules in the chain, and in the ones it leads to, as far as known.
    rules: Vec<String>,
}

/// Commands for the rules that a firewall does not have yet.
#[derive(Debug, PartialEq)]
struct MissingRules {
    outgoing: Option<String>,
    replies: Option<String>,
    published: Option<String>,
}

impl Firewall {
    fn missing_rules(&self) -> MissingRules {
        let (input, output) = if self.is_iptables {
            (format!("-i {INTERFACE_PREFIX}"), format!("-o {INTERFACE_PREFIX}"))
        } else {
            (format!("iifname \"{INTERFACE_PREFIX}"), format!("oifname \"{INTERFACE_PREFIX}"))
        };
        let any_interface =
            |rule: &str| !["iif", "oif", "-i ", "-o "].iter().any(|text| rule.contains(text));
        let has = |matches: &dyn Fn(&str) -> bool| {
            self.rules.iter().any(|rule| rule.contains("accept") && matches(rule))
        };
        let has_outgoing = has(&|rule| rule.contains(&input));
        let has_replies = has(&|rule| {
            let for_replies = rule.contains("established") || !rule.contains("ct");
            for_replies && rule.contains(&output)
                || rule.contains("established") && any_interface(rule)
        });
        let has_published = has(&|rule| {
            rule.contains(&output) && (rule.contains("dnat") || !rule.contains("established"))
        });
        let commands = if self.is_iptables {
            [
                format!("-i {INTERFACE_PREFIX}+ -j ACCEPT"),
                format!(
                    "-o {INTERFACE_PREFIX}+ -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
                ),
                format!("-o {INTERFACE_PREFIX}+ -m conntrack --ctstate DNAT -j ACCEPT"),
            ]
        } else {
            [
                format!("iifname '\"{INTERFACE_PREFIX}*\"' accept"),
                format!("oifname '\"{INTERFACE_PREFIX}*\"' ct state established,related accept"),
                format!("oifname '\"{INTERFACE_PREFIX}*\"' ct status dnat accept"),
            ]
        };
        let [outgoing, replies, published] =
            commands.map(|rule| format!("{} {rule}", self.insert));
        MissingRules {
            outgoing: (!has_outgoing).then_some(outgoing),
            replies: (!has_replies).then_some(replies),
            published: (!has_published).then_some(published),
        }
    }
}

fn dropping_firewalls() -> Vec<Firewall> {
    let mut found = Vec::new();
    let chains = output("nft", &["list", "chains"]).unwrap_or_default();
    for (family, table, chain) in dropping_chains(&chains) {
        // Made by iptables, which would not understand all rules from nft.
        if (family, table, chain) == ("ip", "filter", "FORWARD") {
            let saved = output("iptables-nft-save", &["-t", "filter"]).unwrap_or_default();
            if let Some(rules) = iptables_rules(&saved) {
                let insert = "iptables-nft -I FORWARD".to_string();
                found.push(Firewall { insert, is_iptables: true, rules });
                continue;
            }
        }
        let rules = output("nft", &["list", "chain", family, table, chain]).unwrap_or_default();
        found.push(Firewall {
            insert: format!("nft insert rule {family} {table} {chain}"),
            is_iptables: false,
            rules: rules.lines().map(str::to_lowercase).collect(),
        });
    }

    // The old iptables is separate from nftables. Asking it would load it into
    // the kernel, so first look whether it is there.
    let tables = fs::read_to_string("/proc/net/ip_tables_names").unwrap_or_default();
    if tables.lines().any(|table| table == "filter") {
        let saved = output("iptables-legacy-save", &["-t", "filter"]).unwrap_or_default();
        if let Some(rules) = iptables_rules(&saved) {
            let insert = "iptables-legacy -I FORWARD".to_string();
            found.push(Firewall { insert, is_iptables: true, rules });
        }
    }
    found
}

/// The rules for forwarded packets in the output of iptables-save, or None if
/// it does not drop them by default. Tools like ufw have them in other chains.
fn iptables_rules(saved: &str) -> Option<Vec<String>> {
    saved.lines().find(|line| line.starts_with(":FORWARD DROP"))?;
    let mut chains = vec!["FORWARD"];
    let mut rules = Vec::new();
    let mut next = 0;
    while let Some(chain) = chains.get(next).copied() {
        next += 1;
        for line in saved.lines() {
            let Some(rule) = line.strip_prefix("-A ") else { continue };
            let Some(rule) = rule.strip_prefix(chain).filter(|rest| rest.starts_with(' ')) else {
                continue;
            };
            rules.push(rule.to_lowercase());
            let target = rule.split(" -j ").nth(1).and_then(|rest| rest.split(' ').next());
            if let Some(target) = target.filter(|target| !chains.contains(target)) {
                chains.push(target);
            }
        }
    }
    Some(rules)
}

/// Family, table and name of the chains that drop forwarded packets by default.
fn dropping_chains(listing: &str) -> Vec<(&str, &str, &str)> {
    let mut found = Vec::new();
    let (mut table, mut chain) = (None, None);
    for line in listing.lines() {
        match line.split_whitespace().collect::<Vec<_>>()[..] {
            ["table", family, name, ..] => table = Some((family, name)),
            ["chain", name, ..] => chain = Some(name),
            _ if line.contains("hook forward") && line.contains("policy drop") => {
                // Our containers only use IPv4.
                if let (Some((family @ ("ip" | "inet"), table)), Some(chain)) = (table, chain) {
                    found.push((family, table, chain));
                }
            }
            _ => {}
        }
    }
    found
}

fn run(program: &str, args: &[&str]) -> Result<()> {
    run_with_input(program, args, "")
}

fn run_with_input(program: &str, args: &[&str], input: &str) -> Result<()> {
    execute(program, args, input).map(|_| ())
}

fn output(program: &str, args: &[&str]) -> Result<String> {
    execute(program, args, "")
}

fn execute(program: &str, args: &[&str], input: &str) -> Result<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("cannot run '{program}'; is it installed?"))?;
    if let Some(mut stdin) = child.stdin.take() {
        // If it does not read this, its exit code says why.
        let _ = stdin.write_all(input.as_bytes());
    }
    let result = child.wait_with_output()?;
    ensure!(
        result.status.success(),
        "'{program} {}' failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&result.stderr).trim()
    );
    Ok(String::from_utf8_lossy(&result.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_missing_firewall_rules() {
        let missing = |is_iptables: bool, rules: &[&str]| {
            let rules = rules.iter().map(|rule| rule.to_lowercase()).collect();
            let missing =
                Firewall { insert: "add".into(), is_iptables, rules }.missing_rules();
            [missing.outgoing, missing.replies, missing.published].map(|rule| rule.is_some())
        };
        let nft = |rules: &[&str]| missing(false, rules);
        assert_eq!(nft(&[]), [true, true, true]);
        assert_eq!(nft(&["ct state established,related accept"]), [true, false, true]);
        assert_eq!(nft(&["iifname \"docker0\" ct state established accept"]), [true, true, true]);
        assert_eq!(nft(&["iifname \"cm*\" accept"]), [false, true, true]);
        assert_eq!(nft(&["iifname \"cm*\" drop"]), [true, true, true]);
        assert_eq!(nft(&["oifname \"cm*\" ct status dnat accept"]), [true, true, false]);
        assert_eq!(nft(&["oifname \"cm*\" ct state established accept"]), [true, false, true]);
        assert_eq!(nft(&["oifname \"cm*\" accept"]), [true, false, false]);

        let saved = "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:ufw - [0:0]\n\
                     -A INPUT -i cm+ -j ACCEPT\n-A FORWARD -j ufw\n\
                     -A ufw -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\nCOMMIT\n";
        let rules = iptables_rules(saved).unwrap();
        let rules: Vec<&str> = rules.iter().map(String::as_str).collect();
        assert_eq!(missing(true, &rules), [true, false, true]);
        let all = [
            " -i cm+ -j ACCEPT",
            " -o cm+ -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
            " -o cm+ -m conntrack --ctstate DNAT -j ACCEPT",
        ];
        assert_eq!(missing(true, &all), [false, false, false]);
        assert_eq!(missing(true, &all[..2]), [false, false, true]);
        assert_eq!(iptables_rules(&saved.replace("FORWARD DROP", "FORWARD ACCEPT")), None);
    }

    #[test]
    fn finds_firewalls_that_drop() {
        let listing = "table ip filter {\n\tchain FORWARD {\n\
                       \t\ttype filter hook forward priority filter; policy accept;\n\t}\n}\n\
                       table inet filter {\n\tchain input {\n\
                       \t\ttype filter hook input priority filter; policy drop;\n\t}\n\
                       \tchain forward {\n\
                       \t\ttype filter hook forward priority filter; policy drop;\n\t}\n}\n";
        assert_eq!(dropping_chains(listing), [("inet", "filter", "forward")]);
    }

    #[test]
    fn avoids_routes_of_the_host() {
        // default, 128.0.0.0/1, 10.200.0.0/29 and 10.200.0.9/32
        let table = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
                     wlan0\t00000000\t0101460A\t0003\t0\t0\t20\t00000000\t0\n\
                     tun0\t00000080\t00000000\t0001\t0\t0\t0\t00000080\t0\n\
                     tun0\t0000C80A\t00000000\t0001\t0\t0\t0\tF8FFFFFF\t0\n\
                     tun0\t0900C80A\t00000000\t0001\t0\t0\t0\tFFFFFFFF\t0\n";
        let routes = parse_routes(table);
        assert_eq!(routes.len(), 2);
        let taken = |last: u8| {
            let network = u32::from(Ipv4Addr::new(10, 200, 0, last));
            routes.iter().any(|route| route.overlaps(network))
        };
        assert_eq!([0, 4, 8, 12].map(taken), [true, true, true, false]);
    }
}
