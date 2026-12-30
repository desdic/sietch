# Usage

Needs Linux 6.8 or newer, such as in Ubuntu 24.04, with `bpf` in the active LSMs (`cat /sys/kernel/security/lsm`), cgroup v2, clang, and the libbpf, libseccomp and libelf headers.

```sh
make build
make test                         # unit tests
make test-sandbox                 # runs real containers; uses sudo and Docker
make test-vm                      # the same in a virtual machine with Ubuntu's kernel; uses Docker
make rootfs                       # builds examples/images/alpine.Dockerfile into rootfs/example
./target/release/sietch check --config examples/alpine.json
./target/release/sietch check --config examples/alpine.json --print   # the complete profile
sudo ./target/release/sietch run --config examples/alpine.json
sudo ./target/release/sietch run --config examples/alpine.json -- /bin/ls -la /
```

If `bpf` is not in the list, as in Ubuntu, add it to the kernel parameters and reboot. Keep what is there already. For Ubuntu 24.04, in `/etc/default/grub`, followed by `sudo update-grub`:

```sh
GRUB_CMDLINE_LINUX="lsm=landlock,lockdown,yama,integrity,apparmor,bpf"
```

`check` also warns about settings that weaken the sandbox, such as risky syscalls, private networks that the program can reach, and writable home folders. They are advice: the profile is still valid, and `check` still succeeds.

To make a host directory or file available, use `--bind SOURCE[:TARGET][:rw]`. It can be repeated:

```sh
sudo ./target/release/sietch run --config examples/alpine.json --bind ~/projects -- /bin/ls -la ~/projects
sudo ./target/release/sietch run --config examples/alpine.json --bind ~/projects:/work:rw -- /bin/sh
```

It is read-only without `:rw`, and always `noexec`. `TARGET` defaults to the same path. A `~` in `TARGET` is the profile's `HOME`. The flag also adds the `filesystem` rules needed to use it, and turns on `map_owner` unless the source belongs to root. The rest of the profile still applies, including `filesystem.deny`.

While the program runs, sietch consists of two processes on the host:

- `sietch` stays root, for signals, reloading and cleanup. It keeps only `CAP_KILL` and `CAP_DAC_OVERRIDE`, and `CAP_NET_ADMIN` in `nat` mode. Send signals to this one. Dry runs also keep `CAP_CHOWN` and `CAP_NET_ADMIN`.
- `sietch-out` copies output and logs violations, which is everything that handles data from the program. It runs as an unprivileged user of its own, has no capabilities, and cannot open files or connections. If it stops, the container stops too, so nothing runs without a log.

This cannot be turned off.

`--network none|nat|host` replaces the profile's `network.mode`.

## Terminal

Started from a terminal, the container gets a new one, and sietch copies between the two. The program cannot change the settings of yours or type into it. What it prints is not filtered, so control sequences still reach your terminal.

Violations go to the systemd journal, so they do not mix with the program's own output:

```sh
journalctl -t sietch -f               # all containers, as it happens
journalctl SIETCH_NAME=alpine -b      # every run of one container, since boot
journalctl -t sietch -g started       # all runs, with their IDs
journalctl SIETCH_ID=<id>             # a single run
```

Every run gets a new ID. If there were violations and stderr is a terminal, sietch prints the command for that run when it stops.

Some systems only show these to root or members of the `systemd-journal` group. To see them in the terminal instead, use `--log-to stderr`, or `log_to` in the profile.

Output to a file or a pipe is copied as well, so programs can log to `/dev/stdout` and `/dev/stderr`, and cannot change what is already in the file.

If the output goes to a pipe or a file, as in `sietch run ... | less`, what you type is not passed on, and the program reads an empty stdin. Pipe input into sietch instead.

## Options and exit codes

`run --quiet` (or `-q`) shows no warnings from sietch in the terminal, such as the one about the host's firewall, and not the hint about violations either. The warnings go to the journal instead, or nowhere if violations are not logged there. Errors are still shown, and so are violations with `--log-to stderr`. Only use it once the network works, as that firewall warning says why it does not.

Arguments after `--` replace the profile's `command`. `--cgroup-path` replaces its `cgroup.path`, and `--working-dir` (or `-w`) its `working_dir`, as in `-w '~/project'`. Quote a `~`, or your shell replaces it with your home folder on the host.

sietch exits with the program's own exit code, 128 plus the signal number if a signal killed it, or 125 if the sandbox could not be set up.
