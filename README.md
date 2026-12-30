# sietch

sietch runs a Linux process in a container-like sandbox, where one JSON profile defines everything it may do, see and use. It is meant for hardening services, running untrusted programs, and learning how containers work.

It combines namespaces, `pivot_root`, seccomp, eBPF (LSM rules and an egress firewall) and cgroup v2, with a root filesystem exported from a Docker image.

## Quick start

Needs root, Docker, clang, and Linux 6.8 or newer with the BPF LSM; see [all requirements](doc/usage.md).

```sh
make build
make rootfs
sudo ./target/release/sietch run --config ./examples/arch-web.json
[arch@arch-web /]$ ls
bin   dev  home  lib64  opt   root  sbin  sys  usr
boot  etc  lib   mnt    proc  run   srv   tmp  var
[arch@arch-web /]$ cd /var
[arch@arch-web var]$ ls
ls: cannot open directory '.': Operation not permitted
[arch@arch-web var]$
exit
sietch: there were violations; see: journalctl SIETCH_ID=e1890bf1-9cf5-4c18-a4d9-e232f87cda93
journalctl SIETCH_ID=e1890bf1-9cf5-4c18-a4d9-e232f87cda93
Dec 30 15:49:32 arrakeen sietch[3348]: started arch-web as e1890bf1-9cf5-4c18-a4d9-e23>
Dec 30 15:49:32 arrakeen sietch[3349]: seccomp: denied: syscall setfsuid (pid 3394, ba>
Dec 30 15:49:32 arrakeen sietch[3349]: seccomp: denied: syscall setfsgid (pid 3394, ba>
Dec 30 15:49:32 arrakeen sietch[3349]: seccomp: denied: syscall setfsuid (pid 3394, ba>
Dec 30 15:49:32 arrakeen sietch[3349]: seccomp: denied: syscall setfsgid (pid 3394, ba>
Dec 30 15:49:33 arrakeen sietch[3349]: seccomp: denied: syscall prctl (pid 3396, ls)
Dec 30 15:49:33 arrakeen sietch[3349]: seccomp: denied: syscall prctl (pid 3396, ls)
Dec 30 15:49:33 arrakeen sietch[3349]: seccomp: denied: syscall prctl (pid 3396, ls)
Dec 30 15:49:33 arrakeen sietch[3349]: seccomp: denied: syscall prctl (pid 3396, ls)
Dec 30 15:49:33 arrakeen sietch[3349]: seccomp: denied: syscall prctl (pid 3396, ls)
Dec 30 15:49:36 arrakeen sietch[3349]: ebpf: denied: read /var (pid 3399, ls)
Dec 30 15:49:42 arrakeen sietch[3349]: seccomp: denied: syscall prctl: 7 more times
Dec 30 15:49:43 arrakeen sietch[3349]: seccomp: denied: syscall chown (pid 3394, bash)
Dec 30 15:49:43 arrakeen sietch[3348]: arch-web stopped with exit code 2
```

## Documentation

- [Usage](doc/usage.md): requirements, commands and options
- [Profile](doc/profile.md): every setting, and what the rules do not cover
- [Networking](doc/networking.md): network modes, NAT and the egress firewall
- [Dry run](doc/dry-run.md): create a profile by recording a program
- [Root filesystems](doc/images.md): the Alpine, Ubuntu and Arch Linux images, and adding software
- [Specification](doc/overview.md): goals and scope

## Why sietch?

In Frank Herbert's *Dune*, a sietch is a Fremen settlement hidden in the rock: closed off from the desert, with guarded entrances and strict rules for everyone inside. The Fremen word means a place to gather in times of danger. This program does the same for processes, only here the danger may well be inside.
