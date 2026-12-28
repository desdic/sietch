# sietch

sietch runs a Linux process in a container-like sandbox, where one JSON profile defines everything it may do, see and use. It is meant for hardening services, running untrusted programs, and learning how containers work.

It combines namespaces, `pivot_root`, seccomp, eBPF (LSM rules and an egress firewall) and cgroup v2, with a root filesystem exported from a Docker image.

## Quick start

Needs root, Docker, clang, and Linux 6.8 or newer with the BPF LSM; see [all requirements](doc/usage.md).

```sh
make build
make rootfs
sudo ./target/release/sietch run --config examples/alpine.json -- /bin/sh
```

## Documentation

- [Usage](doc/usage.md): requirements, commands and options
- [Profile](doc/profile.md): every setting, and what the rules do not cover
- [Networking](doc/networking.md): network modes, NAT and the egress firewall
- [Dry run](doc/dry-run.md): create a profile by recording a program
- [Root filesystems](doc/images.md): the Alpine, Ubuntu and Arch Linux images, and adding software
- [Specification](requirements/overview.md): goals and scope

## Why sietch?

In Frank Herbert's *Dune*, a sietch is a Fremen settlement hidden in the rock: closed off from the desert, with guarded entrances and strict rules for everyone inside. The Fremen word means a place to gather in times of danger. This program does the same for processes, only here the danger may well be inside.
