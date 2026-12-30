//! Turns what a program did during a dry run into profile rules.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;

use libseccomp::ScmpSyscall;

use crate::config::{AddressRule, Filesystem, Network, Profile, Subnet};
use crate::log;
use crate::lsm::{
    Access, OP_BIND, OP_CONNECT, OP_ENTRY, OP_EXEC, OP_LINK, OP_MAPPED, OP_MEMORY, OP_READ, OP_SETID, OP_SOCKET, OP_UNIX, OP_WRITE,
};

/// Needed to start and stop, or used by the kernel after a signal, so a dry
/// run may not show them. They give a program nothing to abuse.
pub const BASE_SYSCALLS: [&str; 5] =
    ["execve", "exit", "exit_group", "restart_syscall", "rt_sigreturn"];

/// Names in here tend to differ on every run.
const TEMP_DIRS: [&str; 3] = ["/tmp", "/var/tmp", "/dev/shm"];

/// Directories with more used files than this get one rule for all of them.
const MAX_FILES_PER_DIR: usize = 16;

#[derive(Debug, Default)]
pub struct Recording {
    pub started: bool,
    pub syscalls: Vec<i32>,
    pub accesses: Vec<Access>,
    /// Accesses that did not fit in the kernel's table.
    pub lost: u64,
    /// The program used 32-bit or x32 syscalls.
    pub foreign_abi: bool,
}

/// Add rules for everything in the recording to the profile.
pub fn extend_profile(profile: &mut Profile, recording: &Recording) {
    let mut syscalls: BTreeSet<String> = profile.seccomp.syscalls.drain(..).collect();
    for number in &recording.syscalls {
        match ScmpSyscall::from(*number).get_name() {
            Ok(name) => {
                syscalls.insert(name);
            }
            Err(_) => log(format_args!("warning: libseccomp does not know syscall {number}")),
        }
    }
    profile.seccomp.syscalls = syscalls.into_iter().collect();

    let accesses = with_exec_for_code(&profile.filesystem, &recording.accesses);
    extend_filesystem(&mut profile.filesystem, &accesses);
    extend_network(&mut profile.network, &recording.accesses);
    let needs_memory = needs_write_exec_memory(&profile.filesystem, &recording.accesses);
    if needs_memory && !profile.allow_write_exec_memory {
        profile.allow_write_exec_memory = true;
        log("warning: the program used memory that is writable and executable, so the profile \
             allows that; try it without allow_write_exec_memory, as many programs manage");
    }
    if profile.network.egress.allow.is_some() {
        log("warning: network.egress.allow is set, and may need more rules as well");
    }
    warn(recording, &profile.network);
}

fn has_rule(list: &[String], path: &str) -> bool {
    list.iter().any(|rule| match rule.strip_suffix("/**") {
        Some(dir) => is_below(path, dir),
        None => rule == path,
    })
}

/// Files mapped as code, such as libraries, need an exec rule. Not those that the
/// program can write to, as it could then run anything: they need
/// allow_write_exec_memory.
fn with_exec_for_code(rules: &Filesystem, accesses: &[Access]) -> Vec<Access> {
    let mut rules = rules.clone();
    // Only for its write rules. Warnings are for the real run.
    let writes: Vec<Access> = accesses
        .iter()
        .filter(|a| a.op & OP_WRITE != 0 && rule_for(a, OP_WRITE, false).is_some())
        .map(|a| Access { op: a.op & (OP_WRITE | OP_ENTRY), ..a.clone() })
        .collect();
    extend_filesystem(&mut rules, &writes);

    let mut accesses = accesses.to_vec();
    for access in &mut accesses {
        if access.op == OP_MAPPED && !has_rule(&rules.write, &access.path) {
            access.op = OP_EXEC;
        }
    }
    accesses
}

/// Whether something that it mapped as code can be written with these rules.
fn needs_write_exec_memory(rules: &Filesystem, accesses: &[Access]) -> bool {
    accesses.iter().any(|access| match access.op {
        OP_MEMORY => true,
        OP_MAPPED => {
            has_rule(&rules.write, &access.path) && !has_rule(&rules.exec, &access.path)
        }
        _ => false,
    })
}

fn warn(recording: &Recording, network: &Network) {
    let used = |op: u32| recording.accesses.iter().filter(move |a| a.op & op != 0);
    if recording.lost > 0 {
        log(format_args!("warning: {} accesses were not recorded", recording.lost));
    }
    if recording.foreign_abi {
        log("warning: the program made 32-bit or x32 syscalls, which are always refused");
    }
    for link in used(OP_LINK) {
        log(format_args!("warning: hard links are always refused: {}", link.path));
    }
    for file in used(OP_SETID) {
        log(format_args!("warning: setuid and setgid files are always refused: {}", file.path));
    }
    for socket in used(OP_SOCKET) {
        if !socket.is_supported_socket() {
            log(format_args!("warning: sockets like this are always refused: {socket}"));
        } else if network.connect.is_empty() && network.bind_rules().next().is_none() {
            log("warning: the program created an IP socket without using it; \
                 that is refused unless the profile has a network rule");
        }
    }
    if used(OP_UNIX).next().is_some() {
        log("warning: the program used a Unix socket of the host, so host_unix_sockets is on; \
             that allows all of them, including abstract ones");
    }
}

fn extend_filesystem(rules: &mut Filesystem, accesses: &[Access]) {
    // The directories of created, deleted and renamed files get the rule, as
    // the names may be different next time.
    let changed: BTreeSet<&str> =
        accesses.iter().filter(|a| a.op & OP_ENTRY != 0).map(|a| a.path.as_str()).collect();

    for (op, list) in
        [(OP_READ, &mut rules.read), (OP_WRITE, &mut rules.write), (OP_EXEC, &mut rules.exec)]
    {
        let mut found = BTreeSet::new();
        for access in accesses.iter().filter(|a| a.op & op != 0) {
            match rule_for(access, op, changed.contains(access.path.as_str())) {
                Some(rule) => {
                    found.insert(rule);
                }
                None => log(format_args!("warning: no rule can be written for {access}")),
            }
        }
        // Collapsing only looks at new rules, not at ones from the user.
        let mut all = collapse(found);
        all.extend(list.drain(..));
        *list = remove_covered(&all);
    }
}

fn rule_for(access: &Access, op: u32, changed: bool) -> Option<String> {
    let path = access.path.as_str();
    if op != OP_EXEC {
        // Process IDs differ on every run.
        let is_process = path
            .strip_prefix("/proc/")
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()));
        if is_process {
            return Some("/proc/**".into());
        }
        if let Some(dir) = TEMP_DIRS.iter().find(|dir| is_below(path, dir)) {
            return Some(format!("{dir}/**"));
        }
    }
    // Shown for files that exist only in memory.
    let in_memory = path.starts_with("/memfd:");
    let nameless = path.ends_with(" (deleted)") && !in_memory;
    let exact = Filesystem::check_rule(path).is_ok() && access.path_complete;
    if exact && !nameless && !(changed && op != OP_EXEC) {
        return Some(path.into());
    }

    let parent = Path::new(path).parent()?.to_str()?;
    let rule = format!("{parent}/**");
    if parent != "/" && Filesystem::check_rule(&rule).is_ok() {
        return Some(rule);
    }
    // Never open up everything for the sake of one file.
    exact.then(|| path.into())
}

fn collapse(rules: BTreeSet<String>) -> BTreeSet<String> {
    let mut per_dir: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut result = BTreeSet::new();
    for rule in rules {
        match Path::new(&rule).parent().and_then(Path::to_str) {
            Some(parent) if parent != "/" && !rule.ends_with("/**") => {
                per_dir.entry(parent.into()).or_default().push(rule)
            }
            _ => {
                result.insert(rule);
            }
        }
    }
    for (dir, files) in per_dir {
        if files.len() > MAX_FILES_PER_DIR {
            log(format_args!("note: {dir}/** stands for {} used files", files.len()));
            result.insert(format!("{dir}/**"));
        } else {
            result.extend(files);
        }
    }
    result
}

fn remove_covered(rules: &BTreeSet<String>) -> Vec<String> {
    let covers = |broad: &str, rule: &str| {
        broad.strip_suffix("/**").is_some_and(|dir| {
            broad != rule && is_below(rule.strip_suffix("/**").unwrap_or(rule), dir)
        })
    };
    rules.iter().filter(|rule| !rules.iter().any(|broad| covers(broad, rule))).cloned().collect()
}

/// Whether `path` is `dir` or below it.
fn is_below(path: &str, dir: &str) -> bool {
    path.strip_prefix(dir).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn extend_network(rules: &mut Network, accesses: &[Access]) {
    let mode_only = Network { mode: rules.mode, ..Default::default() };
    let can_reach = |address| mode_only.can_reach(address);
    for (op, list) in [(OP_CONNECT, &mut rules.connect), (OP_BIND, &mut rules.bind)] {
        let used: BTreeSet<(IpAddr, u16)> =
            accesses.iter().filter(|a| a.op & op != 0).map(|a| (a.ip(), a.port)).collect();
        for (ip, port) in &used {
            let address = Subnet { ip: *ip, prefix: if ip.is_ipv4() { 32 } else { 128 } };
            if !can_reach(address) {
                log(format_args!(
                    "warning: no rule for {ip}, as network mode '{}' cannot reach it; repeat the \
                     dry run with '--network nat' or 'host' if the program needs it",
                    rules.mode.name()
                ));
                continue;
            }
            // Port 0 lets the kernel choose, so any port may come out.
            let any_port = used.contains(&(*ip, 0));
            if any_port && *port != 0 {
                continue;
            }
            let rule = AddressRule {
                address,
                port: (*port != 0).then_some(*port),
            };
            if !list.contains(&rule) {
                list.push(rule);
            }
        }
    }
    rules.host_unix_sockets |= accesses.iter().any(|a| a.op & OP_UNIX != 0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::NetworkMode;

    fn file(op: u32, path: &str) -> Access {
        Access { op, path: path.into(), path_complete: true, ..Default::default() }
    }

    fn filesystem(accesses: &[Access]) -> Filesystem {
        let mut rules = Filesystem::default();
        extend_filesystem(&mut rules, accesses);
        rules
    }

    #[test]
    fn notices_code_that_can_be_written() {
        let rules = Filesystem {
            write: vec!["/data/**".into(), "/opt/x".into()],
            exec: vec!["/data/bin/**".into()],
            ..Default::default()
        };
        let needs = |op, path| needs_write_exec_memory(&rules, &[file(op, path)]);
        assert!(needs(OP_MAPPED, "/data/plugin.so") && needs(OP_MAPPED, "/opt/x"));
        assert!(!needs(OP_MAPPED, "/usr/lib/libc.so") && !needs(OP_MAPPED, "/data/bin/x"));
        assert!(needs(OP_MEMORY, "") && !needs(OP_READ, "/data/plugin.so"));
    }

    #[test]
    fn code_gets_exec_rules_unless_it_can_be_written() {
        let accesses = [
            file(OP_MAPPED, "/usr/lib/libc.so"),
            file(OP_MAPPED, "/data/plugin.so"),
            file(OP_WRITE | OP_ENTRY, "/data/other.so"),
        ];
        let rules = filesystem(&with_exec_for_code(&Filesystem::default(), &accesses));
        assert_eq!(rules.exec, ["/usr/lib/libc.so"]);
        assert_eq!(rules.write, ["/data/**"]);
    }

    #[test]
    fn keeps_stable_paths_exact() {
        let rules = filesystem(&[
            file(OP_READ, "/etc/hosts"),
            file(OP_READ, "/"),
            file(OP_WRITE, "/dev/null"),
            file(OP_EXEC, "/bin/sh"),
            file(OP_READ | OP_WRITE, "/data/db"),
        ]);
        assert_eq!(rules.read, ["/", "/data/db", "/etc/hosts"]);
        assert_eq!(rules.write, ["/data/db", "/dev/null"]);
        assert_eq!(rules.exec, ["/bin/sh"]);
    }

    #[test]
    fn generalizes_changing_names() {
        let rules = filesystem(&[
            file(OP_READ, "/proc/12/status"),
            file(OP_READ, "/proc/meminfo"),
            file(OP_READ | OP_WRITE, "/tmp/abc"),
            file(OP_WRITE | OP_ENTRY, "/data/x.tmp1234"),
            file(OP_READ, "/data/x.tmp1234"),
            file(OP_READ, "/data2/config"),
            file(OP_WRITE, "/var/lib/#12 (deleted)"),
            file(OP_WRITE | OP_ENTRY, "/top"),
        ]);
        assert_eq!(rules.read, ["/data/**", "/data2/config", "/proc/**", "/tmp/**"]);
        assert_eq!(rules.write, ["/data/**", "/tmp/**", "/top", "/var/lib/**"]);
    }

    #[test]
    fn collapses_busy_directories() {
        let mut accesses: Vec<Access> =
            (0..17).map(|i| file(OP_READ, &format!("/usr/lib/{i}"))).collect();
        accesses.push(file(OP_READ, "/usr/lib/sub/x"));
        accesses.push(file(OP_READ, "/usr/library"));
        assert_eq!(filesystem(&accesses).read, ["/usr/lib/**", "/usr/library"]);
    }

    #[test]
    fn never_opens_everything_for_one_file() {
        let cut_off = Access { path_complete: false, ..file(OP_READ, "/x") };
        assert!(filesystem(&[cut_off, file(OP_READ, "/a*b")]).read.is_empty());
    }

    #[test]
    fn network_rules() {
        let address = |op, port| Access {
            op,
            family: libc::AF_INET as u16,
            address: [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            port,
            ..Default::default()
        };
        let mut rules = Network::default();
        let used = [address(OP_CONNECT, 80), address(OP_BIND, 0), address(OP_BIND, 40123)];
        extend_network(&mut rules, &used);
        extend_network(&mut rules, &used);
        assert_eq!(rules.connect.len(), 1);
        assert_eq!(rules.connect[0].port, Some(80));
        assert_eq!(rules.bind.len(), 1);
        assert_eq!(rules.bind[0].port, None);
        assert!(!rules.host_unix_sockets);

        let outside = Access { address: [10; 16], ..address(OP_CONNECT, 443) };
        extend_network(&mut rules, std::slice::from_ref(&outside));
        assert_eq!(rules.connect.len(), 1);
        rules.mode = NetworkMode::Host;
        extend_network(&mut rules, &[outside]);
        assert_eq!(rules.connect.len(), 2);
    }
}
