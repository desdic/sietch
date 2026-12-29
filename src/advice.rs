//! Points out settings that are allowed, but weaken the sandbox.

use std::path::Path;

use crate::config::{Landlock, MountType, NetworkMode, Profile, Subnet, Violation};

/// Syscalls that few programs need, and why they are risky.
const RISKY_SYSCALLS: [(&[&str], &str); 8] = [
    (
        &["ptrace", "process_vm_readv", "process_vm_writev", "pidfd_getfd", "kcmp"],
        "gives access to other processes in the container",
    ),
    (
        &["bpf", "perf_event_open", "userfaultfd", "kexec_load", "kexec_file_load"],
        "is often used in attacks on the kernel",
    ),
    (
        &["io_uring_setup", "io_uring_enter", "io_uring_register"],
        "can do what other syscalls do without seccomp seeing it",
    ),
    (&["keyctl", "add_key", "request_key"], "uses kernel keyrings, which are not separated"),
    (
        &["init_module", "finit_module", "delete_module"],
        "loads kernel modules, which no program in a container should do",
    ),
    (
        &["unshare", "setns", "mount", "umount2", "pivot_root", "chroot", "open_tree",
          "move_mount", "fsopen", "fsconfig", "fsmount", "mount_setattr"],
        "changes namespaces or mounts, which gives access to much more of the kernel",
    ),
    (&["personality"], "can turn off protections such as address randomization"),
    (&["open_by_handle_at"], "can open files without their path"),
];

const PRIVATE_IPV4: [&str; 5] =
    ["10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16"];
/// Only with the host's network, as NAT mode has no IPv6 and its own loopback.
const PRIVATE_HOST: [&str; 4] = ["127.0.0.0/8", "::1/128", "fc00::/7", "fe80::/10"];

const CONTAINER_SOCKETS: [&str; 5] =
    ["docker.sock", "containerd.sock", "podman.sock", "crio.sock", "libvirt-sock"];
const SYSTEM_DIRS: [&str; 9] =
    ["/etc", "/usr", "/bin", "/sbin", "/lib", "/boot", "/var", "/run", "/root"];

pub fn warnings(profile: &Profile) -> Vec<String> {
    let mut warnings = Vec::new();
    if profile.on_violation == Violation::Log {
        warnings.push("on_violation is 'log', so nothing is blocked".into());
    }
    if profile.allow_write_exec_memory {
        warnings.push(
            "allow_write_exec_memory lets an attacker run code of their own; \
             only use it for programs that need it"
                .into(),
        );
    }
    if profile.landlock == Landlock::Off {
        warnings.push("landlock is 'off', so only eBPF checks the file rules".into());
    }
    if profile.log_limit == 0 {
        warnings.push("log_limit is 0, so the program can fill the log".into());
    }
    for (names, reason) in RISKY_SYSCALLS {
        for name in &profile.seccomp.syscalls {
            if names.contains(&name.as_str()) {
                warnings.push(format!("syscall {name} {reason}"));
            }
        }
    }
    if !profile.allow_write_exec_memory
        && profile.seccomp.syscalls.iter().any(|name| name == "memfd_create")
    {
        warnings.push("syscall memfd_create can get around blocked executable memory".into());
    }
    if profile.cgroup.memory_max.is_none() {
        warnings.push("without cgroup.memory_max, it can use all of the host's memory".into());
    }
    if profile.cgroup.pids_max.is_none() {
        warnings.push("without cgroup.pids_max, it can start processes until the host fails".into());
    }
    network_warnings(profile, &mut warnings);
    mount_warnings(profile, &mut warnings);
    warnings
}

fn network_warnings(profile: &Profile, warnings: &mut Vec<String>) {
    let network = &profile.network;
    if network.host_unix_sockets {
        warnings.push(
            "network.host_unix_sockets lets it talk to services of the host, such as D-Bus".into(),
        );
    }
    let private: &[&[&str]] = match network.mode {
        NetworkMode::None => return,
        NetworkMode::Nat => &[&PRIVATE_IPV4],
        NetworkMode::Host => &[&PRIVATE_IPV4, &PRIVATE_HOST],
    };
    let allowed = network.egress_rules();
    let reachable: Vec<&str> = private
        .iter()
        .flat_map(|list| list.iter().copied())
        .filter(|text| {
            let Ok(subnet) = Subnet::try_from(text.to_string()) else { return false };
            // A rule for just this network, or a part of it, is on purpose.
            let by_broad_rule = allowed.iter().any(|rule| {
                rule.address.prefix < subnet.prefix && rule.address.contains(subnet)
            });
            by_broad_rule && !network.egress.deny.iter().any(|denied| denied.contains(subnet))
        })
        .collect();
    if !reachable.is_empty() {
        warnings.push(format!(
            "it can reach private networks; if it should not, add to network.egress.deny: {}",
            reachable.join(", ")
        ));
    }
}

fn mount_warnings(profile: &Profile, warnings: &mut Vec<String>) {
    let targets = profile.mounts.iter().map(|mount| (mount.target.as_path(), mount.flags()));
    for (target, flags) in [(Path::new("/"), profile.rootfs.flags())].into_iter().chain(targets) {
        if !flags.read_only && !flags.noexec {
            warnings.push(format!(
                "{} is writable without noexec, so only the file rules stop the program from \
                 running what it writes there",
                target.display()
            ));
        }
    }
    for mount in profile.mounts.iter().filter(|mount| mount.kind == MountType::Bind) {
        let Some(source) = &mount.source else { continue };
        let shown = source.display();
        let name = source.file_name().and_then(|name| name.to_str()).unwrap_or_default();
        if CONTAINER_SOCKETS.contains(&name) {
            warnings.push(format!("with {shown}, it can become root on the host"));
            continue;
        }
        let is_home = source.parent() == Some(Path::new("/home")) || source == Path::new("/root");
        let writable = !mount.flags().read_only;
        let is_system = source == Path::new("/")
            || source == Path::new("/home")
            || SYSTEM_DIRS.iter().any(|dir| source.starts_with(dir));
        if writable && is_home {
            warnings.push(format!(
                "{shown} is writable, so it can change files such as .bashrc that run on the host"
            ));
        } else if writable && is_system {
            warnings.push(format!("{shown} is writable, and belongs to the host's system"));
        }
        let denies_some =
            profile.filesystem.deny.iter().any(|rule| Path::new(rule).starts_with(&mount.target));
        if is_home && !denies_some {
            warnings.push(format!(
                "it can read all of {shown}; use filesystem.deny for private parts such as .ssh"
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(changes: serde_json::Value) -> Vec<String> {
        let mut profile = serde_json::json!({
            "name": "x", "command": ["/x"], "rootfs": { "path": "/usr" },
            "user": { "uid": 1, "gid": 1 }, "cgroup": { "memory_max": "1M", "pids_max": 5 }
        });
        for (key, value) in changes.as_object().unwrap() {
            profile[key] = value.clone();
        }
        warnings(&serde_json::from_value(profile).unwrap())
    }

    /// Checks for one warning that contains the text.
    fn assert_warns(changes: serde_json::Value, text: &str) {
        let found = check(changes);
        assert!(found.len() == 1 && found[0].contains(text), "{text}: {found:?}");
    }

    #[test]
    fn warns_about_weak_settings() {
        assert!(check(serde_json::json!({})).is_empty());
        for (changes, text) in [
            (r#"{ "on_violation": "log" }"#, "nothing is blocked"),
            (r#"{ "allow_write_exec_memory": true }"#, "code of their own"),
            (r#"{ "landlock": "off" }"#, "only eBPF"),
            (r#"{ "log_limit": 0 }"#, "fill the log"),
            (r#"{ "seccomp": { "syscalls": ["read", "ptrace"] } }"#, "syscall ptrace"),
            (r#"{ "seccomp": { "syscalls": ["memfd_create"] } }"#, "memfd_create"),
            (r#"{ "cgroup": { "memory_max": "1M" } }"#, "pids_max"),
            (r#"{ "network": { "host_unix_sockets": true } }"#, "D-Bus"),
        ] {
            assert_warns(serde_json::from_str(changes).unwrap(), text);
        }
    }

    #[test]
    fn warns_about_private_networks() {
        let network = |mode: &str, connect: &str, deny: &[&str]| {
            check(serde_json::json!({ "network": {
                "mode": mode, "connect": [{ "address": connect }], "egress": { "deny": deny }
            } }))
        };
        let all = network("nat", "0.0.0.0/0", &[]);
        assert!(all[0].ends_with(&PRIVATE_IPV4.join(", ")), "{all:?}");
        assert!(network("nat", "0.0.0.0/0", &PRIVATE_IPV4).is_empty());
        assert!(network("nat", "0.0.0.0/0", &["10.0.0.0/8"])[0].contains("deny: 100.64"));
        // On purpose.
        assert!(network("nat", "10.0.0.0/8", &[]).is_empty());
        assert!(network("nat", "192.168.1.0/24", &[]).is_empty());
        assert!(network("none", "0.0.0.0/0", &[]).is_empty());
        assert!(network("host", "0.0.0.0/0", &PRIVATE_IPV4)[0].ends_with("deny: 127.0.0.0/8"));
        assert!(network("host", "::/0", &[])[0].ends_with("::1/128, fc00::/7, fe80::/10"));
    }

    #[test]
    fn warns_about_mounts() {
        let mount = |source: &str, read_only: bool, deny: &[&str]| {
            check(serde_json::json!({
                "mounts": [{ "type": "bind", "source": source, "target": "/data",
                             "read_only": read_only }],
                "filesystem": { "deny": deny }
            }))
        };
        assert!(mount("/srv/data", false, &[]).is_empty());
        let runs = |read_only: bool| {
            check(serde_json::json!({ "mounts": [
                { "type": "tmpfs", "target": "/run", "read_only": read_only, "noexec": false }
            ] }))
        };
        assert!(runs(false)[0].starts_with("/run is writable without noexec"));
        assert!(runs(true).is_empty());
        let root = serde_json::json!({ "path": "/usr", "read_only": false });
        assert_warns(serde_json::json!({ "rootfs": root }), "/ is writable without noexec");
        assert!(mount("/etc/ssl", true, &[]).is_empty());
        assert!(mount("/etc/ssl", false, &[])[0].contains("host's system"));
        assert!(mount("/run/docker.sock", true, &[])[0].contains("become root"));
        assert!(mount("/home/me", true, &[])[0].contains("read all"));
        assert!(mount("/home/me", true, &["/data/.ssh/**"]).is_empty());
        assert!(mount("/home/me", false, &["/data/.ssh/**"])[0].contains(".bashrc"));
        assert!(mount("/home/me/projects", false, &[]).is_empty());
    }
}
