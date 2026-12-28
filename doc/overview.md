# sietch — Overview

## Goal
Run a process in a container-like sandbox where everything it may do, see and use is defined by one readable JSON profile.

## What This Is
sietch is a Linux command-line tool written in Rust. It starts a program inside its own namespaces, switches it into a root filesystem built with Docker, and applies several independent layers of restriction before the program runs. Docker is only used to build the filesystem, not to run the process.

| Layer | What it does |
|---|---|
| Namespaces | Give the process its own view of mounts, processes, IPC, hostname, users, cgroups and network |
| `pivot_root` | Makes the Docker-built image the process's root filesystem and detaches the host's |
| Privileges | Drops capabilities and always sets `no_new_privs`, so the process cannot gain new privileges |
| seccomp | Allows only the syscalls listed in the profile |
| eBPF LSM | Controls file, network and exec access, and blocks writable and executable memory, using C programs compiled with clang |
| Landlock | Checks the file rules a second time, if the kernel supports it |
| cgroup v2 | Limits CPU, memory, process count and IO, under a configurable cgroup path |
| Egress firewall | An eBPF packet filter on the container's cgroup, which allows only the destinations in the profile |

A dry-run mode runs a program, records what it does and generates a profile from it.

## Problem
- Services often run with far more access than they need, so one compromised service can expose the whole host.
- Running an untrusted program directly gives it the same access as the user who started it.
- Writing a tight sandbox profile by hand is slow, because it is hard to know what a program needs.
- Existing container runtimes hide how these kernel features fit together, which makes them hard to learn from.

## Who It Is For
- People hardening services on Linux hosts.
- People running programs they do not fully trust.
- People learning how containers work.

## Behaviour
- **Default deny:** anything the profile does not allow is refused.
- **Violations:** a refused action returns `EPERM` and is logged. The response is configurable in the profile, for example to log only or to kill the process.
- **Fail closed:** if any layer cannot be applied, the program does not start.
- **Mounts:** the profile lists the mounts inside the container, such as a bind mount from the host or a tmpfs on `/tmp`. Each one can be set to read-only, `noexec`, `nosuid` and `nodev`, and a tmpfs can have a size limit. The same options apply to the root filesystem.
- **Mount defaults:** the root filesystem is read-only, and every mount is `nosuid` and `nodev`. Extra mounts are also read-only and `noexec`, except `/tmp`, which is a writable `noexec` tmpfs. The profile can change any of these.
- **Network:** the process has a network of its own with only a loopback interface by default. The profile can connect it to the outside through NAT, or let it share the host's network.
- **cgroup path:** set in the profile, with a command-line flag to override it.
- **Privileges:** sietch must be started as root and exits with an error otherwise, because loading the eBPF LSM programs needs host privileges. It drops them before starting the program, so the contained process runs as an unprivileged user. sietch gives up most of its own as well, always: a separate process without any privileges handles output and logging, and the main process keeps only the capabilities for signals, reloading and cleanup.
- **Dry-run:** records and logs instead of blocking, so it is not a sandbox and should not be used on untrusted programs outside a disposable environment. Generated profiles should be reviewed before use.

## In Scope for the First Version
- All the layers in the table above
- JSON profiles
- Building a root filesystem from a Dockerfile
- Dry-run profile generation
- A Makefile that runs `cargo build`

## Out of Scope for the First Version
- IPv6 in NAT mode, and networks shared between containers
- Running without root
- Image registries and layered image storage
- Orchestration of multiple containers
- Compatibility with the OCI runtime specification
- Operating systems other than Linux

## Expected Outcome
A user can dry-run a service, review the generated profile, and then run the service with only the access it needs. When something is refused, the log shows what was blocked and by which layer. Someone reading the profile and the code can see how each kernel feature contributes to a container.
