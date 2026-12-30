//! The JSON profile: parsing, defaults and validation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::MetadataExt;
use std::ops::Range;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use anyhow::{bail, ensure, Context, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::{home, include, lsm, seccomp};

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    pub command: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default = "root_dir")]
    pub working_dir: PathBuf,
    pub rootfs: Rootfs,
    #[serde(default)]
    pub mounts: Vec<Mount>,
    pub user: User,
    #[serde(default)]
    pub cgroup: Cgroup,
    /// What happens when the program does something the profile forbids.
    #[serde(default)]
    pub on_violation: Violation,
    /// Whether to also check the file rules with Landlock.
    #[serde(default)]
    pub landlock: Landlock,
    /// Where to log what happens while the program runs.
    #[serde(default)]
    pub log_to: LogTo,
    /// Lines about violations per 10 seconds, or 0 for no limit.
    #[serde(default = "default_log_limit")]
    pub log_limit: u32,
    /// Allow memory that is writable and executable, which JIT compilers use.
    #[serde(default)]
    pub allow_write_exec_memory: bool,
    #[serde(default)]
    pub seccomp: Seccomp,
    #[serde(default)]
    pub filesystem: Filesystem,
    #[serde(default)]
    pub network: Network,
}

/// Paths the program may use, as seen inside the container. A path is exact,
/// unless it ends in "/**", which covers a directory and everything below it.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Filesystem {
    pub read: Vec<String>,
    pub write: Vec<String>,
    pub exec: Vec<String>,
    /// Refused even if another rule allows it.
    pub deny: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Network {
    pub mode: NetworkMode,
    pub connect: Vec<AddressRule>,
    pub bind: Vec<AddressRule>,
    /// Allow Unix sockets that were not created in this container.
    pub host_unix_sockets: bool,
    /// DNS servers for /etc/resolv.conf, which also get a connect rule.
    pub dns: Vec<IpAddr>,
    /// Ports of the container that others can reach through the host.
    pub publish: Vec<Publish>,
    /// Where NAT mode takes addresses from.
    pub subnet: Subnet,
    pub egress: Egress,
}

impl Default for Network {
    fn default() -> Self {
        Self {
            mode: NetworkMode::None,
            connect: Vec::new(),
            bind: Vec::new(),
            host_unix_sockets: false,
            dns: Vec::new(),
            publish: Vec::new(),
            subnet: Subnet { ip: Ipv4Addr::new(10, 200, 0, 0).into(), prefix: 16 },
            egress: Egress::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum LogTo {
    /// The systemd journal, or stderr if there is none.
    #[default]
    Journal,
    Stderr,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Landlock {
    /// Use what the kernel supports, and warn if it has none.
    #[default]
    Auto,
    /// Do not start without it.
    Required,
    Off,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    /// A network of its own, with only a loopback interface.
    #[default]
    None,
    /// A network of its own, connected to the host's through NAT.
    Nat,
    /// The host's network.
    Host,
}

/// Connections to `host_port` on the host go to `port` in the container.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Publish {
    /// Only this address of the host. All of them if not set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_address: Option<Ipv4Addr>,
    pub host_port: u16,
    pub port: u16,
    #[serde(default = "tcp")]
    pub protocol: Protocol,
}

fn tcp() -> Protocol {
    Protocol::Tcp
}

impl FromStr for Publish {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let (ports, protocol) = match text.split_once('/') {
            None | Some((_, "tcp")) => (text.trim_end_matches("/tcp"), Protocol::Tcp),
            Some((ports, "udp")) => (ports, Protocol::Udp),
            Some((_, other)) => bail!("unknown protocol '{other}'"),
        };
        let parts: Vec<&str> = ports.split(':').collect();
        let (host_address, host_port, port) = match parts[..] {
            [port] => (None, port, port),
            // An address has dots.
            [address, port] if address.contains('.') => (Some(address), port, port),
            [host_port, port] => (None, host_port, port),
            [address, host_port, port] => (Some(address), host_port, port),
            _ => bail!("'{text}' is not [HOST_ADDRESS:]HOST_PORT[:PORT][/udp]"),
        };
        let number = |port: &str| port.parse().with_context(|| format!("invalid port '{port}'"));
        let host_address = host_address
            .map(|address| address.parse().with_context(|| format!("invalid address '{address}'")))
            .transpose()?;
        Ok(Self { host_address, host_port: number(host_port)?, port: number(port)?, protocol })
    }
}

/// The firewall on the container's cgroup, which checks every packet.
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Egress {
    /// Follows the connect rules if not set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow: Option<Vec<EgressRule>>,
    /// Refused even if a rule allows it.
    pub deny: Vec<Subnet>,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EgressRule {
    pub address: Subnet,
    /// Any port if not set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Any of them if not set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<Protocol>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AddressRule {
    pub address: Subnet,
    /// Any port if not set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

/// An address such as "10.0.0.0/8" or "::1".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct Subnet {
    pub ip: IpAddr,
    pub prefix: u8,
}

impl Subnet {
    /// Whether all of `other` is in this one.
    pub fn contains(self, other: Self) -> bool {
        let bits = |ip: IpAddr| match ip {
            IpAddr::V4(ip) => u128::from(u32::from(ip)) << 96,
            IpAddr::V6(ip) => u128::from(ip),
        };
        let mask = u128::MAX.checked_shl(128 - u32::from(self.prefix)).unwrap_or(0);
        self.ip.is_ipv4() == other.ip.is_ipv4()
            && self.prefix <= other.prefix
            && bits(self.ip) & mask == bits(other.ip) & mask
    }
}

impl From<Subnet> for String {
    fn from(subnet: Subnet) -> Self {
        format!("{}/{}", subnet.ip, subnet.prefix)
    }
}

impl TryFrom<String> for Subnet {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        let (ip, prefix) = match text.split_once('/') {
            Some((ip, prefix)) => (ip, Some(prefix)),
            None => (text.as_str(), None),
        };
        let ip: IpAddr = ip.parse().map_err(|_| format!("invalid address '{text}'"))?;
        if matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()) {
            return Err(format!("write '{text}' as an IPv4 address"));
        }
        let longest = if ip.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => longest,
            Some(prefix) => prefix
                .parse()
                .ok()
                .filter(|p| *p <= longest)
                .ok_or_else(|| format!("invalid prefix length in '{text}'"))?,
        };
        Ok(Self { ip, prefix })
    }
}

impl Filesystem {
    fn validate(&self) -> Result<()> {
        let mut rules = self.read.iter().chain(&self.write).chain(&self.exec).chain(&self.deny);
        rules.try_for_each(|rule| Self::check_rule(rule))
    }

    pub fn check_rule(rule: &str) -> Result<()> {
        let path = rule.strip_suffix("/**").unwrap_or(rule);
        ensure!(
            rule == "/"
                || rule == "/**"
                || (is_clean_absolute(Path::new(path))
                    && !path.ends_with('/')
                    && !path.contains("//")
                    && !path.contains("/./")
                    && !path.contains(['*', '\0'])),
            "invalid path '{rule}'; use an absolute path, optionally ending in '/**'"
        );
        ensure!(lsm::rule_fits(Path::new(rule)), "path '{rule}' is too long");
        Ok(())
    }
}

impl NetworkMode {
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Nat => "nat",
            Self::Host => "host",
        }
    }
}

impl Network {
    /// Whether the mode has any address in this subnet.
    pub fn can_reach(&self, subnet: Subnet) -> bool {
        self.mode == NetworkMode::Host
            || subnet.prefix == 0
            || subnet.ip.is_loopback()
            // To listen on every address.
            || subnet.ip.is_unspecified()
            || (self.mode == NetworkMode::Nat && subnet.ip.is_ipv4())
    }

    /// The connect rules, including those for the DNS servers.
    pub fn connect_rules(&self) -> impl Iterator<Item = AddressRule> + '_ {
        let dns = self.dns.iter().map(|ip| AddressRule {
            address: Subnet { ip: *ip, prefix: if ip.is_ipv4() { 32 } else { 128 } },
            port: Some(53),
        });
        self.connect.iter().copied().chain(dns)
    }

    /// The bind rules, including those for published ports.
    pub fn bind_rules(&self) -> impl Iterator<Item = AddressRule> + '_ {
        let any = [
            Subnet { ip: Ipv4Addr::UNSPECIFIED.into(), prefix: 32 },
            Subnet { ip: Ipv6Addr::UNSPECIFIED.into(), prefix: 128 },
        ];
        let published = self.publish.iter().flat_map(move |publish| {
            any.map(|address| AddressRule { address, port: Some(publish.port) })
        });
        self.bind.iter().copied().chain(published)
    }

    pub fn egress_rules(&self) -> Vec<EgressRule> {
        self.egress.allow.clone().unwrap_or_else(|| {
            self.connect_rules()
                .map(|rule| EgressRule { address: rule.address, port: rule.port, protocol: None })
                .collect()
        })
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.connect.iter().chain(&self.bind).all(|rule| rule.port != Some(0))
                && self.egress.allow.iter().flatten().all(|rule| rule.port != Some(0)),
            "port must not be 0; leave it out to allow any port"
        );
        // Such a rule would silently do nothing.
        if let Some(rule) = self
            .connect_rules()
            .chain(self.bind_rules())
            .find(|rule| !self.can_reach(rule.address))
        {
            bail!(
                "{} cannot be used with network mode '{}'",
                String::from(rule.address),
                self.mode.name()
            );
        }
        ensure!(
            self.subnet.ip.is_ipv4() && (8..=30).contains(&self.subnet.prefix),
            "subnet must be an IPv4 network between /8 and /30"
        );
        for publish in &self.publish {
            ensure!(self.mode == NetworkMode::Nat, "publish needs network mode 'nat'");
            ensure!(publish.port != 0 && publish.host_port != 0, "a published port must not be 0");
            ensure!(publish.protocol != Protocol::Icmp, "only tcp and udp ports can be published");
        }
        let icmp_port = |rule: &EgressRule| {
            rule.protocol == Some(Protocol::Icmp) && rule.port.is_some()
        };
        ensure!(
            !self.egress.allow.iter().flatten().any(icmp_port),
            "an egress rule for icmp cannot have a port"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Violation {
    /// Refuse with EPERM and log it.
    #[default]
    Deny,
    /// Allow it, but log it. This is not a sandbox.
    Log,
    /// Kill the process that did it and log it.
    Kill,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Seccomp {
    /// Names of the only syscalls the program may use.
    pub syscalls: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rootfs {
    pub path: PathBuf,
    #[serde(default = "yes")]
    pub read_only: bool,
    #[serde(default)]
    pub noexec: bool,
    #[serde(default = "yes")]
    pub nosuid: bool,
    #[serde(default = "yes")]
    pub nodev: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MountType {
    Bind,
    Tmpfs,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Mount {
    #[serde(rename = "type")]
    pub kind: MountType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<PathBuf>,
    pub target: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<String>,
    /// Show the source's owner as the container's user, and store files the
    /// container creates as belonging to that owner.
    #[serde(default)]
    pub map_owner: bool,
    /// Defaults to true, except for a tmpfs on /tmp.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_only: Option<bool>,
    #[serde(default = "yes")]
    pub noexec: bool,
    #[serde(default = "yes")]
    pub nosuid: bool,
    #[serde(default = "yes")]
    pub nodev: bool,
}

/// The single user and group that exist inside the container.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub uid: u32,
    pub gid: u32,
    /// Derived from the container's name if not set; see `Profile::host_ids`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_gid: Option<u32>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Cgroup {
    /// Parent cgroup, below /sys/fs/cgroup.
    pub path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpus: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_max: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_swap_max: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pids_max: Option<u64>,
    /// Raw io.max lines, such as "8:0 wbps=1048576".
    pub io_max: Vec<String>,
}

impl Default for Cgroup {
    fn default() -> Self {
        Self {
            path: "sietch".into(),
            cpus: None,
            memory_max: None,
            memory_swap_max: None,
            pids_max: None,
            io_max: Vec::new(),
        }
    }
}

/// Restrictions applied to one mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MountFlags {
    pub read_only: bool,
    pub noexec: bool,
    pub nosuid: bool,
    pub nodev: bool,
}

impl Rootfs {
    pub fn flags(&self) -> MountFlags {
        MountFlags {
            read_only: self.read_only,
            noexec: self.noexec,
            nosuid: self.nosuid,
            nodev: self.nodev,
        }
    }
}

impl Mount {
    pub fn flags(&self) -> MountFlags {
        let writable_tmp = self.kind == MountType::Tmpfs && self.target == Path::new("/tmp");
        MountFlags {
            read_only: self.read_only.unwrap_or(!writable_tmp),
            noexec: self.noexec,
            nosuid: self.nosuid,
            nodev: self.nodev,
        }
    }

    fn default_tmp() -> Self {
        Self {
            kind: MountType::Tmpfs,
            source: None,
            target: "/tmp".into(),
            size: None,
            map_owner: false,
            read_only: None,
            noexec: true,
            nosuid: true,
            nodev: true,
        }
    }

    fn validate(&self) -> Result<()> {
        ensure!(is_clean_absolute(&self.target), "target must be an absolute path without '..'");
        ensure!(self.target != Path::new("/"), "use rootfs to configure '/'");
        for reserved in ["/proc", "/dev"] {
            ensure!(!self.target.starts_with(reserved), "{reserved} is managed by sietch");
        }
        match self.kind {
            MountType::Bind => {
                let source = self.source.as_ref().context("a bind mount needs a source")?;
                ensure!(source.is_absolute(), "source must be an absolute path");
                ensure!(self.size.is_none(), "size only applies to tmpfs");
            }
            MountType::Tmpfs => {
                ensure!(self.source.is_none(), "a tmpfs has no source");
                ensure!(!self.map_owner, "map_owner only applies to bind mounts");
                if let Some(size) = &self.size {
                    ensure!(is_size(size), "invalid size '{size}'; use for example 64M");
                }
            }
        }
        Ok(())
    }
}

/// Where derived host IDs come from. Far above the IDs of real users and the
/// ranges in /etc/subuid, and above those that systemd uses for containers.
const HOST_IDS: Range<u32> = 0x7000_0000..0x7ffe_0000;

impl Profile {
    /// Read a profile with everything it includes, and fill in defaults. Call
    /// `validate` before using it.
    pub fn load(path: &Path) -> Result<Self> {
        let mut profile = Self::from_json(include::load(path)?)
            .with_context(|| format!("invalid profile {}", path.display()))?;
        let rootfs = &profile.rootfs.path;
        profile.rootfs.path = fs::canonicalize(rootfs)
            .with_context(|| format!("cannot find rootfs {}", rootfs.display()))?;
        Ok(profile)
    }

    fn from_json(json: serde_json::Value) -> Result<Self> {
        let mut profile: Self = serde_json::from_value(json)?;
        if !profile.mounts.iter().any(|m| m.target == Path::new("/tmp")) {
            profile.mounts.insert(0, Mount::default_tmp());
        }
        Ok(profile)
    }

    /// Replace a leading `~` in a path in the container.
    pub fn expand_home(&self, path: &str) -> Result<String> {
        home::expand(path, || home::in_container(self.env.get("HOME").map(String::as_str)))
    }

    /// Add a bind mount from the command line, optionally with the rules to
    /// use all of it.
    pub fn add_bind(&mut self, bind: Bind, add_rules: bool) -> Result<()> {
        let metadata = fs::metadata(&bind.source)?;
        let target = bind.target.to_str().context("the target must be valid UTF-8")?;
        let target = self.expand_home(target)?;
        let target = target.as_str();
        let rule = if metadata.is_dir() { format!("{target}/**") } else { target.to_string() };
        if add_rules {
            if bind.writable {
                self.filesystem.write.push(rule.clone());
            }
            self.filesystem.read.push(rule);
        }

        self.mounts.retain(|mount| mount.target != Path::new(target));
        self.mounts.push(Mount {
            kind: MountType::Bind,
            source: Some(bind.source),
            target: target.into(),
            size: None,
            // Root's files keep their owner; see mounts::map_owner.
            map_owner: metadata.uid() != 0 && metadata.gid() != 0,
            read_only: Some(!bind.writable),
            noexec: true,
            nosuid: true,
            nodev: true,
        });
        Ok(())
    }

    /// The user and group that the program has on the host.
    ///
    /// By default, both are a number that only depends on the name. So every
    /// container has its own, and can still open files it stored earlier.
    pub fn host_ids(&self) -> (u32, u32) {
        // Changing this would cut containers off from their files.
        let derived = derived_id(&self.name);
        (self.user.host_uid.unwrap_or(derived), self.user.host_gid.unwrap_or(derived))
    }

    /// The host user and group of the process that handles the output. A name
    /// cannot contain a slash, so this belongs to no container.
    pub fn worker_id(&self) -> u32 {
        derived_id(&format!("{}/worker", self.name))
    }

    /// Settings that differ in `new`, except for network rules, which can be
    /// replaced while the container runs.
    pub fn changes_needing_restart(&self, new: &Self) -> Result<Vec<String>> {
        let settings = |profile: &Self| -> Result<BTreeMap<String, serde_json::Value>> {
            let serde_json::Value::Object(mut all) = serde_json::to_value(profile)? else {
                bail!("a profile must be an object");
            };
            let mut settings = BTreeMap::new();
            if let Some(serde_json::Value::Object(network)) = all.remove("network") {
                let fixed = network
                    .into_iter()
                    .filter(|(key, _)| !["connect", "bind", "egress"].contains(&key.as_str()));
                settings.extend(fixed.map(|(key, value)| (format!("network.{key}"), value)));
            }
            settings.extend(all);
            Ok(settings)
        };
        let (old, new) = (settings(self)?, settings(new)?);
        let names: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
        let changed = names.into_iter().filter(|name| old.get(*name) != new.get(*name));
        Ok(changed.cloned().collect())
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.name.is_empty()
                && self.name.chars().all(|c| c.is_ascii_alphanumeric() || "-_".contains(c)),
            "name may only contain letters, digits, '-' and '_'"
        );
        ensure!(self.command.first().is_some_and(|c| !c.is_empty()), "command must not be empty");
        ensure!(is_clean_absolute(&self.working_dir), "working_dir must be an absolute path");
        ensure!(self.rootfs.path != Path::new("/"), "rootfs must not be the host's root");
        ensure!(self.rootfs.path.is_dir(), "rootfs must be a directory");
        for mount in &self.mounts {
            mount
                .validate()
                .with_context(|| format!("invalid mount {}", mount.target.display()))?;
        }
        let (host_uid, host_gid) = self.host_ids();
        for (field, id) in [
            ("uid", self.user.uid),
            ("gid", self.user.gid),
            ("host_uid", host_uid),
            ("host_gid", host_gid),
        ] {
            ensure!(id != u32::MAX, "user.{field} is out of range");
        }
        ensure!(
            host_uid != 0 && host_gid != 0,
            "host_uid and host_gid must not be 0"
        );
        seccomp::validate(&self.seccomp, self.on_violation).context("invalid seccomp")?;
        self.filesystem.validate().context("invalid filesystem")?;
        self.network.validate().context("invalid network")?;
        self.cgroup.validate().context("invalid cgroup")
    }
}

impl Cgroup {
    fn validate(&self) -> Result<()> {
        let relative = self.relative_path();
        ensure!(
            relative.components().next().is_some()
                && relative.components().all(|c| matches!(c, Component::Normal(_))),
            "path must be a cgroup below /sys/fs/cgroup, without '..'"
        );
        if let Some(cpus) = self.cpus {
            ensure!((0.01..=100_000.0).contains(&cpus), "cpus must be at least 0.01");
        }
        for (field, value) in [
            ("memory_max", &self.memory_max),
            ("memory_swap_max", &self.memory_swap_max),
        ] {
            if let Some(value) = value {
                ensure!(is_size(value), "invalid {field} '{value}'; use for example 256M");
            }
        }
        if self.io_max.iter().any(|line| line.trim().is_empty() || line.contains('\n')) {
            bail!("each io_max entry must be a single line");
        }
        Ok(())
    }

    /// The parent cgroup relative to the cgroup mount.
    pub fn relative_path(&self) -> &Path {
        self.path
            .strip_prefix("/sys/fs/cgroup")
            .or_else(|_| self.path.strip_prefix("/"))
            .unwrap_or(&self.path)
    }
}

/// A bind mount given as SOURCE[:TARGET][:ro|:rw].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bind {
    pub source: PathBuf,
    pub target: PathBuf,
    pub writable: bool,
}

impl FromStr for Bind {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let (paths, writable) = match text.rsplit_once(':') {
            Some((paths, "rw")) => (paths, true),
            Some((paths, "ro")) => (paths, false),
            _ => (text, false),
        };
        let (source, target) = match paths.split_once(':') {
            Some((source, target)) => (source, Some(target)),
            None => (paths, None),
        };
        ensure!(
            !target.is_some_and(|t| t.contains(':')),
            "'{text}' is not SOURCE[:TARGET][:ro|:rw]"
        );
        let source = home::expand(source, home::on_host)?;
        let source =
            fs::canonicalize(&source).with_context(|| format!("cannot find '{source}'"))?;
        let target = target.map_or_else(|| source.clone(), PathBuf::from);
        // The home folder in the container is only known with the profile.
        let below_home = target.strip_prefix("~").map(|rest| Path::new("/").join(rest));
        ensure!(
            is_clean_absolute(below_home.as_ref().unwrap_or(&target)),
            "the target must be an absolute path"
        );
        // Rebuilt from its parts, to drop trailing and repeated slashes.
        Ok(Self { source, target: target.components().collect(), writable })
    }
}

/// FNV-1a, within the range for host users.
fn derived_id(text: &str) -> u32 {
    let hash = text.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    let size = u64::from(HOST_IDS.end - HOST_IDS.start);
    HOST_IDS.start + (hash % size) as u32
}

fn default_log_limit() -> u32 {
    100
}

fn yes() -> bool {
    true
}

fn root_dir() -> PathBuf {
    "/".into()
}

fn is_clean_absolute(path: &Path) -> bool {
    path.is_absolute() && !path.components().any(|c| c == Component::ParentDir)
}

/// Digits with an optional K, M or G suffix.
fn is_size(value: &str) -> bool {
    let digits = value.strip_suffix(['K', 'M', 'G', 'k', 'm', 'g']).unwrap_or(value);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal profile with extra top-level JSON fields added.
    fn profile(extra: &str) -> Result<Profile> {
        with_syscalls(r#""read", "execve""#, extra)
    }

    fn with_syscalls(syscalls: &str, extra: &str) -> Result<Profile> {
        let profile = Profile::from_json(serde_json::from_str(&format!(
            r#"{{
                "name": "test",
                "command": ["/bin/true"],
                "rootfs": {{ "path": "/usr" }},
                "seccomp": {{ "syscalls": [{syscalls}] }},
                "user": {{ "uid": 1000, "gid": 1000, "host_uid": 101000, "host_gid": 101000 }}
                {extra}
            }}"#
        ))?)?;
        profile.validate()?;
        Ok(profile)
    }

    #[test]
    fn defaults_are_restrictive() {
        let p = profile("").unwrap();
        let root = p.rootfs.flags();
        assert!(root.read_only && !root.noexec && root.nosuid && root.nodev);
        assert_eq!(p.mounts.len(), 1);
        let tmp = p.mounts[0].flags();
        assert!(!tmp.read_only && tmp.noexec && tmp.nosuid && tmp.nodev);
    }

    #[test]
    fn mount_options_can_be_changed() {
        let p = profile(
            r#", "mounts": [
                { "type": "tmpfs", "target": "/tmp", "read_only": true, "noexec": false },
                { "type": "bind", "source": "/srv", "target": "/srv" },
                { "type": "bind", "source": "/srv", "target": "/data", "read_only": false }
            ]"#,
        )
        .unwrap();
        assert_eq!(p.mounts.len(), 3);
        assert!(p.mounts[0].flags().read_only && !p.mounts[0].flags().noexec);
        assert!(p.mounts[1].flags().read_only && p.mounts[1].flags().noexec);
        assert!(!p.mounts[2].flags().read_only && p.mounts[2].flags().noexec);
    }

    #[test]
    fn rejects_bad_mounts() {
        for mount in [
            r#"{ "type": "tmpfs", "target": "/" }"#,
            r#"{ "type": "tmpfs", "target": "/a/../b" }"#,
            r#"{ "type": "tmpfs", "target": "/proc/sys" }"#,
            r#"{ "type": "tmpfs", "target": "/a", "size": "1M,mode=0" }"#,
            r#"{ "type": "bind", "target": "/a" }"#,
            r#"{ "type": "bind", "source": "a", "target": "/a" }"#,
        ] {
            assert!(profile(&format!(r#", "mounts": [{mount}]"#)).is_err(), "{mount}");
        }
    }

    #[test]
    fn cgroup_path_stays_below_the_mount() {
        for path in ["a/b", "/a/b", "/sys/fs/cgroup/a/b"] {
            let p = profile(&format!(r#", "cgroup": {{ "path": "{path}" }}"#)).unwrap();
            assert_eq!(p.cgroup.relative_path(), Path::new("a/b"));
        }
        for path in ["", "/", "/sys/fs/cgroup", "../a", "a/../../b"] {
            assert!(profile(&format!(r#", "cgroup": {{ "path": "{path}" }}"#)).is_err(), "{path}");
        }
    }

    #[test]
    fn rejects_unknown_fields() {
        assert!(profile(r#", "no_such_field": {}"#).is_err());
    }

    #[test]
    fn survives_a_round_trip() {
        let p = profile(r#", "network": { "mode": "host", "connect": [{ "address": "10.0.0.0/8" }] }"#).unwrap();
        let text = serde_json::to_string(&p).unwrap();
        let again = Profile::from_json(serde_json::from_str(&text).unwrap()).unwrap();
        again.validate().unwrap();
        assert_eq!(serde_json::to_string(&again).unwrap(), text);
    }

    #[test]
    fn host_ids_depend_on_the_name() {
        let mut p = profile("").unwrap();
        assert_eq!(p.host_ids(), (101000, 101000));
        p.user.host_uid = None;
        p.user.host_gid = None;
        // Must never change, as files on the host belong to these.
        assert_eq!(p.host_ids(), (2147232549, 2147232549));
        p.user.host_gid = Some(5);
        assert_eq!(p.host_ids().1, 5);

        let ids: BTreeSet<u32> = (0..1000)
            .map(|number| {
                p.name = format!("web-{number}");
                p.host_ids().0
            })
            .collect();
        assert!(ids.len() == 1000 && ids.iter().all(|id| HOST_IDS.contains(id)));
    }

    #[test]
    fn knows_what_needs_a_restart() {
        let old = profile("").unwrap();
        let network = r#", "network": { "mode": "host", "bind": [{ "address": "::" }], "dns": ["::1"],
                                         "egress": { "deny": ["::/0"] } }, "hostname": "x""#;
        let new = profile(network).unwrap();
        let changes = old.changes_needing_restart(&new).unwrap();
        assert_eq!(changes, ["hostname", "network.dns", "network.mode"]);
        assert!(new.changes_needing_restart(&new).unwrap().is_empty());
    }

    #[test]
    fn published_ports() {
        let parse = |text: &str| {
            let p: Publish = text.parse().ok()?;
            Some((p.host_address.map(|a| a.to_string()), p.host_port, p.port, p.protocol))
        };
        let local = || Some("127.0.0.1".to_string());
        assert_eq!(parse("80"), Some((None, 80, 80, Protocol::Tcp)));
        assert_eq!(parse("80:8080/tcp"), Some((None, 80, 8080, Protocol::Tcp)));
        assert_eq!(parse("127.0.0.1:53/udp"), Some((local(), 53, 53, Protocol::Udp)));
        assert_eq!(parse("127.0.0.1:80:8080"), Some((local(), 80, 8080, Protocol::Tcp)));
        for bad in ["", "x", "80:", "1:2:3:4", "70000", "80/icmp", "1.2.3:80:80"] {
            assert_eq!(parse(bad), None, "{bad}");
        }

        let network = |mode: &str, fields: &str| {
            profile(&format!(
                r#", "network": {{ "mode": "{mode}", "publish": [{{ {fields} }}] }}"#
            ))
        };
        let p = network("nat", r#""host_port": 80, "port": 8080"#).unwrap();
        assert!(p.network.bind_rules().all(|rule| rule.port == Some(8080)));
        assert_eq!(p.network.bind_rules().count(), 2);
        assert!(network("host", r#""host_port": 80, "port": 8080"#).is_err());
        assert!(network("nat", r#""host_port": 0, "port": 8080"#).is_err());
        assert!(network("nat", r#""host_port": 1, "port": 1, "protocol": "icmp""#).is_err());
    }

    #[test]
    fn parses_binds() {
        let bind = |text: &str| text.parse::<Bind>().unwrap();
        let expected = |target: &str, writable| Bind {
            source: "/usr".into(),
            target: target.into(),
            writable,
        };
        assert_eq!(bind("/usr"), expected("/usr", false));
        assert_eq!(bind("/usr:rw"), expected("/usr", true));
        assert_eq!(bind("/usr/:/data/:ro"), expected("/data", false));
        assert_eq!(bind("/usr:/data:rw"), expected("/data", true));
        assert_eq!(bind("/usr:~/data:rw"), expected("~/data", true));
        for bad in ["/usr:~/../b", "/usr:~me/b", "/no/such/dir", "/usr:data", "/usr:/a/../b", "/usr:/data:rx"] {
            assert!(bad.parse::<Bind>().is_err(), "{bad}");
        }
    }

    #[test]
    fn binds_from_the_command_line() {
        let mut p = profile("").unwrap();
        p.add_bind("/usr:/data:rw".parse().unwrap(), true).unwrap();
        p.add_bind("/etc/passwd:/data".parse().unwrap(), true).unwrap();
        p.validate().unwrap();
        // The second one replaced the first.
        assert_eq!(p.mounts.len(), 2);
        assert!(p.mounts[1].flags().read_only && p.mounts[1].flags().noexec);
        assert_eq!(p.filesystem.read, ["/data/**", "/data"]);
        assert_eq!(p.filesystem.write, ["/data/**"]);

        let mut p = profile(r#", "env": { "HOME": "/home/me" }"#).unwrap();
        p.add_bind("/usr:~/data".parse().unwrap(), true).unwrap();
        assert_eq!(p.mounts[1].target, Path::new("/home/me/data"));
        assert_eq!(p.filesystem.read, ["/home/me/data/**"]);
        assert!(profile("").unwrap().add_bind("/usr:~/data".parse().unwrap(), true).is_err());
    }

    #[test]
    fn checks_filesystem_rules() {
        for path in ["/", "/**", "/a", "/a/b/**"] {
            assert!(profile(&format!(r#", "filesystem": {{ "read": ["{path}"] }}"#)).is_ok());
        }
        for path in ["", "a", "/a/", "/a/*", "/a/../b", "/**/a", "//", "/a//b"] {
            let result = profile(&format!(r#", "filesystem": {{ "read": ["{path}"] }}"#));
            assert!(result.is_err(), "{path}");
        }
    }

    #[test]
    fn checks_network_rules() {
        let rule = |rule: &str| profile(&format!(r#", "network": {{ "mode": "host", "connect": [{rule}] }}"#));
        assert!(rule(r#"{ "address": "10.0.0.0/8", "port": 443 }"#).is_ok());
        assert!(rule(r#"{ "address": "::1" }"#).is_ok());
        for bad in [
            r#"{ "address": "10.0.0.0/33" }"#,
            r#"{ "address": "example.com" }"#,
            r#"{ "address": "::ffff:10.0.0.1" }"#,
            r#"{ "address": "10.0.0.1", "port": 0 }"#,
        ] {
            assert!(rule(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn has_no_network_by_default() {
        assert_eq!(profile("").unwrap().network.mode, NetworkMode::None);
        let rule =
            |address: &str| profile(&format!(
                r#", "network": {{ "connect": [{{ "address": "{address}" }}] }}"#
            ));
        for address in ["127.0.0.1", "::1", "0.0.0.0/0"] {
            assert!(rule(address).is_ok(), "{address}");
        }
        assert!(rule("10.0.0.0/8").is_err());
    }

    #[test]
    fn egress_follows_connect_unless_set() {
        let network = |fields: &str| {
            profile(&format!(r#", "network": {{ "mode": "nat", {fields} }}"#)).map(|p| p.network)
        };
        let connect = r#""connect": [{ "address": "192.0.2.1", "port": 443 }], "dns": ["9.9.9.9"]"#;
        let ports = |n: Network| n.egress_rules().iter().map(|r| r.port).collect::<Vec<_>>();
        assert_eq!(ports(network(connect).unwrap()), [Some(443), Some(53)]);
        let own = format!(r#"{connect}, "egress": {{ "allow": [] }}"#);
        assert!(ports(network(&own).unwrap()).is_empty());

        for bad in [
            r#""connect": [{ "address": "2001:db8::1" }]"#,
            r#""subnet": "10.0.0.0/31""#,
            r#""egress": { "allow": [{ "address": "192.0.2.1", "port": 1, "protocol": "icmp" }] }"#,
        ] {
            assert!(network(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn checks_syscalls() {
        assert_eq!(profile("").unwrap().on_violation, Violation::Deny);
        assert!(with_syscalls(r#""execve", "no_such_call""#, "").is_err());
        // Nothing could start, unless violations are only logged.
        assert!(with_syscalls(r#""read""#, "").is_err());
        assert!(with_syscalls("", r#", "on_violation": "log""#).is_ok());
    }
}
