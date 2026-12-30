//! Loads the eBPF LSM programs in src/bpf/policy.bpf.c for one container and
//! reports what they refuse.
//!
//! The programs belong to this process: they are detached when `Lsm` is
//! dropped, and by the kernel if sietch dies.

use std::collections::HashSet;
use std::ffi::{c_int, c_void, OsStr};
use std::fs::{self, File};
use std::io::{self, IsTerminal};
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use std::ptr::NonNull;
use std::slice;
use std::time::Instant;

use anyhow::{ensure, Context, Result};
use libseccomp::ScmpSyscall;
use nix::unistd::Pid;
use libbpf_rs::{libbpf_sys, Link, MapCore, MapFlags, MapHandle, Object, ObjectBuilder};

use crate::cgroup::Cgroup;
use crate::config::{Filesystem, Network, NetworkMode, Profile, Protocol, Subnet, Violation};
use crate::dryrun::Recording;
use crate::journal::{self, Priority};
use crate::{is_quiet, log, warn};
use crate::loglimit::LogLimit;

static PROGRAMS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/policy.bpf.o"));

/// Only used to record a dry run.
const DRY_RUN_PROGRAMS: [&str; 2] = ["record_syscall", "record_exec"];

/// Only needed together with Landlock.
const EARLY_PROGRAMS: [&str; 4] =
    ["early_file_open", "early_path_truncate", "early_unix_connect", "early_unix_send"];

/// Attached to the container's cgroup instead of the whole system.
const CGROUP_PROGRAMS: [&str; 2] = ["firewall_ingress", "firewall_egress"];

/// Only improves the log, so sietch works without it.
const SECCOMP_LOG_PROGRAM: &str = "seccomp_violation";

const KEY_SIZE: usize = 256;
const AF_INET: u16 = libc::AF_INET as u16;
const AF_INET6: u16 = libc::AF_INET6 as u16;

// enum op in policy.bpf.c.
pub const OP_READ: u32 = 1;
pub const OP_WRITE: u32 = 2;
pub const OP_EXEC: u32 = 4;
pub const OP_CONNECT: u32 = 8;
pub const OP_BIND: u32 = 16;
pub const OP_LINK: u32 = 32;
pub const OP_SOCKET: u32 = 64;
pub const OP_UNIX: u32 = 128;
const OP_PINNED: u32 = 256;
pub const OP_ENTRY: u32 = 512;
const OP_EGRESS: u32 = 1024;
const OP_SYSCALL: u32 = 2048;
pub const OP_MEMORY: u32 = 4096;
pub const OP_MAPPED: u32 = 8192;
pub const OP_SETID: u32 = 16384;
const EGRESS_ALLOW: u16 = 0x4000;
const EGRESS_DENY: u16 = 0x8000;
/// Never sent to the kernel: removes all other operations.
const OP_DENY: u32 = 1 << 31;

pub struct Lsm {
    // Dropped in this order: detach first, then unload.
    _links: Vec<Link>,
    state: MapHandle,
    object: Object,
    dry_run: bool,
}

impl Lsm {
    /// Load and attach the programs. They allow everything until `activate`.
    /// In a dry run, they keep allowing everything and record it instead.
    pub fn load(
        profile: &Profile,
        cgroup: &Cgroup,
        init: Pid,
        dry_run: bool,
        landlock: bool,
    ) -> Result<Self> {
        // Without this, the programs would load and attach but never run.
        let active = fs::read_to_string("/sys/kernel/security/lsm")
            .context("cannot read the list of active LSMs")?;
        ensure!(
            active.trim().split(',').any(|lsm| lsm == "bpf"),
            "the BPF LSM is not active; add 'bpf' to the lsm= kernel parameter"
        );

        let mut open = ObjectBuilder::default().open_memory(PROGRAMS).context("cannot read the eBPF object")?;
        open.maps_mut()
            .find(|map| map.name().to_string_lossy().ends_with(".rodata.config"))
            .context("the eBPF object has no configuration")?
            .set_initial_value(&config_bytes(profile, cgroup, init, dry_run)?)
            .context("cannot configure the eBPF programs")?;
        let has_seccomp_log = kernel_has_function("audit_seccomp");
        if !has_seccomp_log {
            warn("this kernel cannot report refused syscalls; see its audit log instead");
        }
        let unused = |name: &OsStr| {
            (!dry_run && DRY_RUN_PROGRAMS.iter().any(|unused| name == *unused))
                || (!landlock && EARLY_PROGRAMS.iter().any(|unused| name == *unused))
                || (!has_seccomp_log && name == SECCOMP_LOG_PROGRAM)
        };
        for mut program in open.progs_mut() {
            if unused(program.name()) {
                program.set_autoload(false);
            }
        }
        let object = open.load().context("cannot load the eBPF programs")?;

        // Without rules, a dry run sees every access as a violation to record.
        let no_rules = (Filesystem::default(), Network::default());
        let (filesystem, network) = if dry_run {
            (&no_rules.0, &no_rules.1)
        } else {
            (&profile.filesystem, &profile.network)
        };
        let paths = find_map(&object, "paths")?;
        for (key, ops) in path_rules(filesystem) {
            paths
                .update(&key, &ops.to_ne_bytes(), MapFlags::ANY)
                .context("cannot add a filesystem rule")?;
        }
        update_network(&object, network)?;

        let cgroup_dir = File::open(cgroup.path())?;
        let links = object
            .progs_mut()
            .filter(|program| !unused(program.name()))
            .map(|program| {
                let link = if CGROUP_PROGRAMS.iter().any(|name| program.name() == *name) {
                    program.attach_cgroup(cgroup_dir.as_raw_fd())
                } else {
                    program.attach()
                };
                link.with_context(|| format!("cannot attach {}", program.name().to_string_lossy()))
            })
            .collect::<Result<Vec<_>>>()?;

        let state = find_map(&object, ".bss")?;
        Ok(Self { _links: links, state, object, dry_run })
    }

    /// Where the programs report violations, for `ViolationLog`.
    pub fn events(&self) -> Result<MapHandle> {
        find_map(&self.object, "events")
    }

    /// Start enforcing the policy.
    pub fn activate(&self) -> Result<()> {
        let mut state = self.state()?;
        state[..4].copy_from_slice(&1u32.to_ne_bytes());
        self.state
            .update(&0u32.to_ne_bytes(), &state, MapFlags::ANY)
            .context("cannot activate the eBPF policy")
    }

    /// Replace the network rules while the container runs. Returns whether that
    /// changed anything.
    pub fn reload_network(&self, network: &Network) -> Result<bool> {
        update_network(&self.object, network)
    }

    /// What a dry run saw. Call this after the program has stopped.
    pub fn recording(&self) -> Result<Recording> {
        let syscalls = find_map(&self.object, "syscalls")?;
        let records = find_map(&self.object, "records")?;
        let state = self.state()?;
        Ok(Recording {
            started: state_u32(&state, 4) != 0,
            syscalls: syscalls
                .keys()
                .filter(|key| {
                    let value = syscalls.lookup(key, MapFlags::ANY).ok().flatten();
                    value.is_some_and(|value| value.iter().any(|byte| *byte != 0))
                })
                .filter_map(|key| Some(i32::from_ne_bytes(key.try_into().ok()?)))
                .collect(),
            accesses: records.keys().filter_map(|key| Access::parse(&key)).collect(),
            lost: self.lost_events(),
            foreign_abi: state_u32(&state, 16) != 0,
        })
    }

    /// struct state in policy.bpf.c.
    fn state(&self) -> Result<Vec<u8>> {
        self.state
            .lookup(&0u32.to_ne_bytes(), MapFlags::ANY)?
            .filter(|state| state.len() == 24)
            .context("unexpected eBPF state")
    }

    fn lost_events(&self) -> u64 {
        let state = self.state().unwrap_or_default();
        state.get(8..16).and_then(|b| b.try_into().ok()).map_or(0, u64::from_ne_bytes)
    }
}

fn state_u32(state: &[u8], at: usize) -> u32 {
    state.get(at..at + 4).and_then(|b| b.try_into().ok()).map_or(0, u32::from_ne_bytes)
}

impl Drop for Lsm {
    fn drop(&mut self) {
        let lost = self.lost_events();
        if lost > 0 && !self.dry_run {
            let message = format_args!("warning: {lost} violations were not logged");
            journal::event(Priority::Warning, message);
        }
    }
}

/// Whether an eBPF program can be attached to this kernel function.
fn kernel_has_function(name: &str) -> bool {
    // The type information that attaching needs has all names, separated by
    // NULs. Reading it is much faster than /proc/kallsyms.
    let types = fs::read("/sys/kernel/btf/vmlinux").unwrap_or_default();
    types.split(|byte| *byte == 0).any(|found| found == name.as_bytes())
}

fn find_map(object: &Object, name: &str) -> Result<MapHandle> {
    let map = object
        .maps()
        // The kernel's names for data sections are prefixed with the object's.
        .find(|map| {
            let found = map.name().to_string_lossy();
            found == name || (name.starts_with('.') && found.ends_with(name))
        })
        .with_context(|| format!("the eBPF object has no map '{name}'"))?;
    Ok(MapHandle::try_from(&map)?)
}

/// struct config in policy.bpf.c.
fn config_bytes(
    profile: &Profile,
    cgroup: &Cgroup,
    init: Pid,
    dry_run: bool,
) -> Result<Vec<u8>> {
    let network = &profile.network;
    let on_violation: u32 = match profile.on_violation {
        _ if dry_run => 3,
        Violation::Deny => 0,
        Violation::Log => 1,
        Violation::Kill => 2,
    };
    let allow_host_unix = network.host_unix_sockets && !dry_run;
    let mut bytes = cgroup.id()?.to_ne_bytes().to_vec();
    for field in [
        cgroup.level(),
        on_violation,
        allow_host_unix.into(),
        init.as_raw() as u32,
        (network.mode != NetworkMode::Host).into(),
        (profile.allow_write_exec_memory && !dry_run).into(),
    ] {
        bytes.extend(field.to_ne_bytes());
    }
    Ok(bytes)
}

/// Entries for the `paths` trie.
///
/// The trie only returns the longest match, so each entry also carries what
/// broader rules allow.
fn path_rules(config: &Filesystem) -> Vec<(Vec<u8>, u32)> {
    let rules: Vec<(&str, u32)> =
        [
            (&config.read, OP_READ),
            (&config.write, OP_WRITE),
            (&config.exec, OP_EXEC),
            (&config.deny, OP_DENY),
        ]
        .into_iter()
        .flat_map(|(paths, op)| paths.iter().map(move |path| (path.as_str(), op)))
        .collect();

    let mut entries = Vec::new();
    for (rule, _) in &rules {
        match rule.strip_suffix("/**") {
            // The directory itself, and everything below it.
            Some(dir) => {
                let dir_itself = if dir.is_empty() { "/" } else { dir };
                entries.push((path_key(dir_itself, true), allowed_ops(&rules, dir_itself)));
                entries.push((path_key(&format!("{dir}/"), false), ops_below(&rules, dir)));
            }
            None => entries.push((path_key(rule, true), allowed_ops(&rules, rule))),
        }
    }
    // Last, so that these replace entries for the same path.
    for (rule, op) in &rules {
        let path = Path::new(rule.strip_suffix("/**").unwrap_or(rule));
        for parent in path.ancestors().skip(1).filter_map(Path::to_str) {
            let ops = allowed_ops(&rules, parent);
            // Without this, it cannot be renamed anyway.
            if ops & OP_WRITE != 0 && is_special(&rules, rule, *op, parent) {
                entries.push((path_key(parent, true), ops | OP_PINNED));
            }
        }
    }
    entries
}

/// Whether a rule makes a difference compared to the rest of what is below
/// `parent`. If the program could rename that, it could choose which files the
/// rule applies to.
fn is_special(rules: &[(&str, u32)], rule: &str, op: u32, parent: &str) -> bool {
    let others = ops_below(rules, parent.trim_end_matches('/'));
    let path = rule.strip_suffix("/**").unwrap_or(rule);
    match op {
        OP_DENY => true,
        // It could write its own programs there anyway.
        OP_EXEC if allowed_ops(rules, path) & OP_WRITE != 0 => false,
        _ => others & op == 0,
    }
}

/// Everything the rules allow for all paths below `dir`.
fn ops_below(rules: &[(&str, u32)], dir: &str) -> u32 {
    let ops = rules
        .iter()
        .filter_map(|(rule, op)| Some((rule.strip_suffix("/**")?, op)))
        .filter(|(rule, _)| dir == *rule || dir.starts_with(&format!("{rule}/")))
        .fold(0, |ops, (_, op)| ops | op);
    without_denied(ops)
}

/// Everything the rules allow for exactly `path`.
fn allowed_ops(rules: &[(&str, u32)], path: &str) -> u32 {
    let applies = |rule: &str| match rule.strip_suffix("/**") {
        Some(dir) => path == dir || path.starts_with(&format!("{dir}/")),
        None => path == rule,
    };
    without_denied(rules.iter().filter(|(rule, _)| applies(rule)).fold(0, |ops, (_, op)| ops | op))
}

fn without_denied(ops: u32) -> u32 {
    if ops & OP_DENY != 0 {
        0
    } else {
        ops
    }
}

/// struct path_key. An exact key includes the terminating NUL.
fn path_key(path: &str, exact: bool) -> Vec<u8> {
    let length = path.len() + usize::from(exact);
    let mut key = (length as u32 * 8).to_ne_bytes().to_vec();
    key.extend(path.as_bytes());
    key.resize(size_of::<u32>() + KEY_SIZE, 0);
    key
}

/// Make the kernel's network rules match the profile's.
///
/// Only touches rules that differ, so everything both allow keeps working. The
/// order makes sure that nothing is allowed in between, or after an error, that
/// neither the old nor the new rules allow.
fn update_network(object: &Object, network: &Network) -> Result<bool> {
    let addresses = find_map(object, "addresses")?;
    let limit = addresses.max_entries() as usize;
    let new: HashSet<Vec<u8>> = address_rules(network).into_iter().collect();
    ensure!(new.len() <= limit, "too many network rules; {limit} fit in the kernel's table");
    let old: HashSet<Vec<u8>> = addresses.keys().collect();
    let is_deny = |key: &&Vec<u8>| key_op(key) == EGRESS_DENY;

    let add = |key: &Vec<u8>| {
        addresses
            .update(key, &1u32.to_ne_bytes(), MapFlags::ANY)
            .context("cannot add a network rule")
    };
    let remove = |key: &Vec<u8>| addresses.delete(key).context("cannot remove a network rule");
    let (added, removed): (Vec<_>, Vec<_>) =
        (new.difference(&old).collect(), old.difference(&new).collect());
    added.iter().copied().filter(is_deny).try_for_each(add)?;
    removed.iter().copied().filter(|key| !is_deny(key)).try_for_each(remove)?;
    forget_clients(object, &removed)?;
    added.iter().copied().filter(|key| !is_deny(key)).try_for_each(add)?;
    removed.iter().copied().filter(is_deny).try_for_each(remove)?;
    Ok(!added.is_empty() || !removed.is_empty())
}

/// Stop answering clients of ports that the removed rules were for. If another
/// rule still allows it, their next packet makes that possible again.
fn forget_clients(object: &Object, removed: &[&Vec<u8>]) -> Result<()> {
    let ports: Vec<u16> = removed
        .iter()
        .filter(|key| key_op(key) == OP_BIND as u16)
        .map(|key| u16::from_ne_bytes([key[8], key[9]]))
        .collect();
    if ports.is_empty() {
        return Ok(());
    }
    let flows = find_map(object, "flows")?;
    // struct flow in policy.bpf.c.
    let clients: Vec<Vec<u8>> = flows
        .keys()
        .filter(|flow| {
            let port = u16::from_ne_bytes([flow[4], flow[5]]);
            ports.iter().any(|removed| *removed == 0 || *removed == port)
        })
        .collect();
    for client in clients {
        // The kernel may have dropped it in the meantime, to make room.
        let _ = flows.delete(&client);
    }
    Ok(())
}

/// The first field after the prefix length in struct addr_key.
fn key_op(key: &[u8]) -> u16 {
    u16::from_ne_bytes([key[4], key[5]])
}

/// Entries for the `addresses` trie.
fn address_rules(network: &Network) -> Vec<Vec<u8>> {
    let connect = network
        .connect_rules()
        .map(|rule| address_key(OP_CONNECT as u16, rule.address, rule.port));
    let bind = network.bind_rules().map(|r| address_key(OP_BIND as u16, r.address, r.port));
    let egress = network.egress_rules().into_iter().flat_map(|rule| {
        let protocols: &[u16] = match rule.protocol {
            None => &[0],
            Some(Protocol::Tcp) => &[libc::IPPROTO_TCP as u16],
            Some(Protocol::Udp) => &[libc::IPPROTO_UDP as u16],
            Some(Protocol::Icmp) => &[libc::IPPROTO_ICMP as u16, libc::IPPROTO_ICMPV6 as u16],
        };
        protocols
            .iter()
            .map(move |protocol| address_key(EGRESS_ALLOW | protocol, rule.address, rule.port))
    });
    let deny = network.egress.deny.iter().map(|subnet| address_key(EGRESS_DENY, *subnet, None));
    let mut rules: Vec<_> = connect.chain(bind).chain(egress).chain(deny).collect();
    if network.connect_rules().next().is_some() || network.bind_rules().next().is_some() {
        // Allows creating IP sockets at all. No family, port or address.
        let mut key = 48u32.to_ne_bytes().to_vec();
        key.extend((OP_SOCKET as u16).to_ne_bytes());
        key.resize(28, 0);
        rules.push(key);
    }
    rules
}

/// struct addr_key in policy.bpf.c.
fn address_key(op: u16, address: Subnet, port: Option<u16>) -> Vec<u8> {
    let (family, mut octets) = match address.ip {
        IpAddr::V4(ip) => (AF_INET, ip.octets().to_vec()),
        IpAddr::V6(ip) => (AF_INET6, ip.octets().to_vec()),
    };
    // The kernel ignores bits after the prefix, so 10.0.0.1/8 and 10.0.0.2/8 are
    // one rule. Clear them, or comparing keys would show two.
    for (index, octet) in octets.iter_mut().enumerate() {
        let used = usize::from(address.prefix).saturating_sub(index * 8).min(8);
        *octet &= !(0xffu32 >> used) as u8;
    }
    // op, family and port always have to match.
    let mut key = (48 + u32::from(address.prefix)).to_ne_bytes().to_vec();
    for field in [op, family, port.unwrap_or(0)] {
        key.extend(field.to_ne_bytes());
    }
    key.extend(octets);
    key.resize(28, 0);
    key
}

/// Prints what the programs report. Belongs to the worker process, which gets
/// nothing but the descriptor of the ring buffer.
pub struct ViolationLog {
    ring: NonNull<libbpf_sys::ring_buffer>,
    /// From a Box. The ring buffer has this pointer too.
    printer: NonNull<Printer>,
    _events: OwnedFd,
}

struct Printer {
    on_violation: Violation,
    limit: LogLimit,
    /// Where to look for the violations, to be shown once at the end.
    hint: Option<String>,
    any: bool,
}

impl ViolationLog {
    /// libbpf-rs has no way to use a map that another process sent.
    pub fn open(events: OwnedFd, profile: &Profile, run_id: &str) -> Result<Self> {
        let printer = NonNull::from(Box::leak(Box::new(Printer {
            on_violation: profile.on_violation,
            limit: LogLimit::new(profile.log_limit),
            // Someone who watches should know why something was refused.
            hint: (!is_quiet() && journal::is_enabled() && io::stderr().is_terminal())
                .then(|| format!("journalctl SIETCH_ID={run_id}")),
            any: false,
        })));
        // SAFETY: the descriptor and the printer live as long as the ring.
        let ring = unsafe {
            libbpf_sys::ring_buffer__new(
                events.as_raw_fd(),
                Some(print_event),
                printer.as_ptr().cast(),
                std::ptr::null_mut(),
            )
        };
        let ring = NonNull::new(ring)
            .ok_or_else(io::Error::last_os_error)
            .context("cannot read the violations")?;
        Ok(Self { ring, printer, _events: events })
    }

    /// Print violations as they come, for a moment.
    pub fn wait(&mut self) {
        // SAFETY: the ring is valid. Interrupted polls are simply repeated.
        unsafe { libbpf_sys::ring_buffer__poll(self.ring.as_ptr(), 100) };
        self.summarize(false);
    }

    /// Print what is left.
    pub fn finish(mut self) {
        // SAFETY: as above.
        unsafe { libbpf_sys::ring_buffer__consume(self.ring.as_ptr()) };
        self.summarize(true);
        // SAFETY: as in `summarize`.
        let printer = unsafe { self.printer.as_ref() };
        if let (true, Some(command)) = (printer.any, &printer.hint) {
            log(format_args!("there were violations; see: {command}"));
        }
    }

    fn summarize(&mut self, force: bool) {
        // SAFETY: only used here and during a poll, never at the same time.
        let printer = unsafe { self.printer.as_mut() };
        for line in printer.limit.summary(Instant::now(), force) {
            journal::event(Priority::Warning, line);
        }
    }
}

impl Drop for ViolationLog {
    fn drop(&mut self) {
        // SAFETY: both are valid, and not used after this.
        unsafe {
            libbpf_sys::ring_buffer__free(self.ring.as_ptr());
            drop(Box::from_raw(self.printer.as_ptr()));
        }
    }
}

unsafe extern "C" fn print_event(context: *mut c_void, data: *mut c_void, size: usize) -> c_int {
    // SAFETY: libbpf passes the pointer from `open`, which nothing else uses
    // during a poll, and a record of this size.
    let (printer, data) = unsafe {
        (&mut *context.cast::<Printer>(), slice::from_raw_parts(data.cast::<u8>(), size))
    };
    if let Some(event) = Event::parse(data) {
        printer.any = true;
        let verdict = event.access.verdict(printer.on_violation);
        let what = format!("{verdict}: {}", event.access);
        if printer.limit.allows(&what, Instant::now()) {
            journal::event(Priority::Warning, format_args!("{verdict}: {event}"));
        }
    }
    0
}

/// One use of a file, address or socket: struct record in policy.bpf.c.
#[derive(Clone, Debug, Default)]
pub struct Access {
    pub op: u32,
    pub family: u16,
    pub port: u16,
    pub address: [u8; 16],
    pub path: String,
    /// False if the path was too long, or is not valid UTF-8.
    pub path_complete: bool,
}

impl Access {
    fn parse(data: &[u8]) -> Option<Self> {
        let path = data.get(24..24 + KEY_SIZE)?;
        let end = path.iter().position(|b| *b == 0).unwrap_or(path.len());
        Some(Self {
            op: u32::from_ne_bytes(data.get(0..4)?.try_into().ok()?),
            family: u16::from_ne_bytes(data.get(4..6)?.try_into().ok()?),
            port: u16::from_ne_bytes(data.get(6..8)?.try_into().ok()?),
            address: data.get(8..24)?.try_into().ok()?,
            path: String::from_utf8_lossy(&path[..end]).into_owned(),
            // A path that was cut off fills the whole buffer.
            path_complete: end < KEY_SIZE - 1 && std::str::from_utf8(&path[..end]).is_ok(),
        })
    }

    pub fn ip(&self) -> IpAddr {
        if self.family == AF_INET6 {
            IpAddr::V6(Ipv6Addr::from(self.address))
        } else {
            let [a, b, c, d, ..] = self.address;
            IpAddr::V4(Ipv4Addr::new(a, b, c, d))
        }
    }

    /// The layer that noticed this, and what it did about it.
    fn verdict(&self, on_violation: Violation) -> String {
        let layer = match self.op {
            OP_SYSCALL => "seccomp",
            OP_EGRESS => "firewall",
            _ => "ebpf",
        };
        let action = match on_violation {
            // Here, the port is the signal that the kernel sent.
            _ if self.op == OP_SYSCALL && self.port != 0 => "killed",
            Violation::Log => "allowed, but not in the profile",
            // A packet has no process that could be killed.
            Violation::Kill if self.op != OP_EGRESS => "killed",
            _ => "denied",
        };
        format!("{layer}: {action}")
    }

    fn syscall_name(&self) -> String {
        let [a, b, c, d, ..] = self.address;
        let number = i32::from_ne_bytes([a, b, c, d]);
        if self.family != 0 {
            return format!("{number} of the 32-bit interface");
        }
        ScmpSyscall::from(number).get_name().unwrap_or_else(|_| number.to_string())
    }

    /// Whether a network rule could allow this socket.
    pub fn is_supported_socket(&self) -> bool {
        self.op & OP_SOCKET != 0 && self.port != 0
    }
}

/// struct event in policy.bpf.c: an access, and who tried it.
struct Event {
    pid: u32,
    comm: String,
    access: Access,
}

impl Event {
    fn parse(data: &[u8]) -> Option<Self> {
        Some(Self {
            pid: u32::from_ne_bytes(data.get(0..4)?.try_into().ok()?),
            comm: c_string(data.get(4..20)?),
            access: Access::parse(data.get(20..)?)?,
        })
    }
}

impl std::fmt::Display for Event {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.access)?;
        if self.pid != 0 {
            write!(f, " (pid {}, {})", self.pid, self.comm)?;
        }
        Ok(())
    }
}

/// The program chooses its name, so escape what a terminal would interpret.
fn c_string(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).escape_debug().to_string()
}

impl std::fmt::Display for Access {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.op == OP_SYSCALL {
            return write!(f, "syscall {}", self.syscall_name());
        }
        if self.op == OP_MEMORY {
            f.write_str("memory that is writable and executable")?;
            if !self.path.is_empty() {
                write!(f, ", from {}", self.path.escape_debug())?;
            }
            return Ok(());
        }
        if self.op == OP_EGRESS {
            // The path field has the protocol.
            let to = std::net::SocketAddr::new(self.ip(), self.port);
            return write!(f, "{} packet to {to}", self.path);
        }
        let names = [
            (OP_READ, "read"),
            (OP_WRITE, "write"),
            (OP_EXEC, "exec"),
            (OP_CONNECT, "connect to"),
            (OP_BIND, "bind"),
            (OP_LINK, "hard link"),
            (OP_SETID, "setuid or setgid file"),
            (OP_SOCKET, "socket of family"),
            (OP_UNIX, "Unix socket of another container or the host"),
        ];
        let ops: Vec<&str> =
            names.iter().filter(|(op, _)| self.op & op != 0).map(|(_, name)| *name).collect();
        write!(f, "{}", ops.join("+"))?;

        if self.op & (OP_CONNECT | OP_BIND) != 0 {
            write!(f, " {}", std::net::SocketAddr::new(self.ip(), self.port))?;
        } else if self.op & OP_SOCKET != 0 {
            return write!(f, " {}", self.family);
        } else if self.op & OP_UNIX == 0 {
            if self.path.is_empty() {
                return f.write_str(" (unknown path)");
            }
            // The program chooses the path, so escape what a terminal would
            // interpret.
            write!(f, " {}", self.path.escape_debug())?;
        }
        Ok(())
    }
}

/// Whether a filesystem rule fits in a trie key.
pub fn rule_fits(rule: &Path) -> bool {
    rule.as_os_str().len() < KEY_SIZE
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ops_for(config: &Filesystem, path: &str) -> u32 {
        // The kernel's lookup: the longest entry that is a prefix of the path.
        let mut wanted = path.as_bytes().to_vec();
        wanted.push(0);
        path_rules(config)
            .into_iter()
            .filter_map(|(key, ops)| {
                let bits = u32::from_ne_bytes(key[..4].try_into().unwrap());
                let prefix = &key[4..4 + bits as usize / 8];
                wanted.starts_with(prefix).then_some((prefix.len(), ops))
            })
            .max()
            .map_or(0, |(_, ops)| ops)
    }

    #[test]
    fn equal_networks_have_equal_keys() {
        let key = |text: &str| address_key(1, Subnet::try_from(text.to_string()).unwrap(), None);
        assert_eq!(key("10.0.0.1/8"), key("10.255.3.2/8"));
        assert_eq!(key("10.0.207.1/20"), key("10.0.192.0/20"));
        assert_ne!(key("10.0.207.1/21"), key("10.0.192.0/21"));
        assert_ne!(key("10.0.0.1"), key("10.0.0.2"));
        assert_eq!(key("1.2.3.4/0"), key("0.0.0.0/0"));
        assert_eq!(key("2001:db8::1/32"), key("2001:db8:1::/32"));
    }

    #[test]
    fn path_rules_combine() {
        let config = Filesystem {
            read: vec!["/".into(), "/usr/**".into(), "/etc/hosts".into()],
            write: vec!["/usr/share/x/**".into()],
            exec: vec!["/usr/bin/app".into()],
            deny: vec![],
        };
        assert_eq!(ops_for(&config, "/"), OP_READ);
        assert_eq!(ops_for(&config, "/other"), 0);
        assert_eq!(ops_for(&config, "/usr"), OP_READ);
        assert_eq!(ops_for(&config, "/usr/a/b"), OP_READ);
        assert_eq!(ops_for(&config, "/usrlocal"), 0);
        assert_eq!(ops_for(&config, "/usr/share/x"), OP_READ | OP_WRITE);
        assert_eq!(ops_for(&config, "/usr/share/x/y"), OP_READ | OP_WRITE);
        assert_eq!(ops_for(&config, "/usr/share/xy"), OP_READ);
        assert_eq!(ops_for(&config, "/usr/bin/app"), OP_READ | OP_EXEC);
        assert_eq!(ops_for(&config, "/usr/bin/app2"), OP_READ);
        assert_eq!(ops_for(&config, "/etc/hosts"), OP_READ);
        assert_eq!(ops_for(&config, "/etc/hosts2"), 0);
    }

    #[test]
    fn everything_rule() {
        let config = Filesystem {
            read: vec!["/**".into()],
            write: vec!["/tmp/**".into()],
            exec: vec![],
            deny: vec![],
        };
        assert_eq!(ops_for(&config, "/"), OP_READ);
        assert_eq!(ops_for(&config, "/a/b"), OP_READ);
        assert_eq!(ops_for(&config, "/tmp/a"), OP_READ | OP_WRITE);
    }

    #[test]
    fn directories_above_special_rules_stay() {
        let config = Filesystem {
            read: vec!["/tmp/app/logs/**".into(), "/data/**".into(), "/data/a/b".into()],
            write: vec!["/tmp/**".into(), "/data/**".into()],
            exec: vec!["/data/x/bin/**".into()],
            deny: vec![],
        };
        for (path, pinned) in [
            ("/tmp", true),
            ("/tmp/app", true),
            ("/tmp/app/logs", false),
            ("/tmp/other", false),
            // These rules allow nothing that the program could not do already.
            ("/data", false),
            ("/data/a", false),
            ("/data/x", false),
        ] {
            assert_eq!(ops_for(&config, path) & OP_PINNED != 0, pinned, "{path}");
        }
    }

    #[test]
    fn deny_wins() {
        let config = Filesystem {
            read: vec!["/home/**".into(), "/home/me/.ssh/known_hosts".into()],
            write: vec!["/home/**".into()],
            exec: vec![],
            deny: vec!["/home/me/.ssh/**".into(), "/home/me/.netrc".into()],
        };
        let all = OP_READ | OP_WRITE;
        assert_eq!(ops_for(&config, "/home/me/a"), all);
        assert_eq!(ops_for(&config, "/home/me/.netrc"), 0);
        assert_eq!(ops_for(&config, "/home/me/.netrc2"), all);
        assert_eq!(ops_for(&config, "/home/me/.ssh"), 0);
        assert_eq!(ops_for(&config, "/home/me/.ssh/id"), 0);
        assert_eq!(ops_for(&config, "/home/me/.ssh/known_hosts"), 0);
        assert_eq!(ops_for(&config, "/home/me"), all | OP_PINNED);
        assert_eq!(ops_for(&config, "/home"), all | OP_PINNED);
        assert_eq!(ops_for(&config, "/"), 0);
    }

    #[test]
    fn events_are_escaped() {
        let mut data = vec![0u8; 44 + KEY_SIZE];
        data[0] = 5;
        data[20..24].copy_from_slice(&OP_READ.to_ne_bytes());
        data[44..50].copy_from_slice(b"/a\n\x1b[m");
        assert_eq!(Event::parse(&data).unwrap().to_string(), "read /a\\n\\u{1b}[m (pid 5, )");
    }
}
