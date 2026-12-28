# Dry run

`dry-run` runs a program without enforcing the seccomp and eBPF rules, records what it does, and writes a profile that allows it:

```sh
sudo ./target/release/sietch dry-run --config base.json --output app.json -- /usr/bin/app
sudo ./target/release/sietch run --config app.json
```

The base profile needs `name`, `command`, `rootfs`, `user` and any `mounts`; `seccomp`, `filesystem` and `network` can be left out. Rules it does have are kept, so a profile can be extended by repeating the dry run with another part of the program's work. To start from an existing profile without its rules:

```sh
./target/release/sietch check --print --config examples/alpine.json \
  | jq 'del(.seccomp, .filesystem, .network)' > base.json
```

Stop a service with Ctrl-C or SIGTERM to get its profile.

**A dry run is not a sandbox.** Namespaces, mounts, dropped capabilities and cgroup limits still apply, but the program can use every syscall, and with `--network nat` or `host` it can reach everything the host can, since the egress firewall is off as well. Use a disposable machine for programs you do not trust.

Review the result before using it:

- It only covers what the program did this time. Error handling, rare features and other inputs may need more.
- Some rules are broader than what was used, because names change between runs: `/proc/**` for process directories, `/tmp/**` and the like for temporary files, and the whole directory wherever files were created, renamed or deleted. More than 16 files in one directory also become one rule.
- With network mode `none`, the program cannot reach anything while it is recorded either. Use `--network nat` or `host` for one that needs the network.
- Network rules list the addresses that were used. Services behind changing addresses need a wider one.
- sietch warns about things no profile can allow, such as hard links.

While it runs, it adds a small cost to every syscall on the host.
