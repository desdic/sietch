# Profile

See [examples/alpine.json](../examples/alpine.json), or all of it with `check --print`. Unknown fields are rejected.

- **`name`**: letters, digits, `-` and `_`. Only one container per name and cgroup path can run at a time.
- **`command`**, **`env`**, **`working_dir`**: the host environment is not passed on; only `env` is, plus a default `PATH`.
- **`rootfs`**: `path` is relative to the profile file. Missing mount points are created in it.
- **`mounts`**: `tmpfs` or `bind`, mounted in order. A `source` can be a directory or a single file. Bind mounts do not include mounts nested below the source, and also need `filesystem` rules. With `map_owner`, files of the source's owner belong to the container's user, and files it creates belong to that owner on the host; without it, a private directory such as a home folder is not accessible.
- **`user`**: `uid` and `gid` are the IDs inside the container; `host_uid` and `host_gid` are the unprivileged host IDs they map to. Leave those out to get a number of its own for each `name`, which stays the same between runs; `check` prints it. Renaming a container changes it, so files it stored on the host then need a `chown`. Only that one user and group exist inside; files owned by anyone else show up as `nobody`. A writable bind mount must be writable by `host_uid`.
- **`cgroup`**: the container gets its own cgroup at `<path>/<name>`, below `/sys/fs/cgroup`. Limits are `cpus`, `memory_max`, `memory_swap_max`, `pids_max` and `io_max`.

- **`seccomp`**: `syscalls` lists the only syscalls the program may use, by name. It must include `execve`. Arguments are not filtered. The example's list suits a shell and basic file tools, without networking.
- **`on_violation`**: `deny` (default) refuses with `EPERM`, `log` allows the action, and `kill` kills the process that did it, which ends the container only if that is the main program. All three are logged. `log` is for working out a profile and is not a sandbox.
- **`landlock`**: also checks the file rules with [Landlock](https://docs.kernel.org/userspace-api/landlock.html), which is separate from eBPF, so a bug in one of them is not enough. `auto` (default) uses what the kernel supports and warns if it has none, `required` refuses to start without it, and `off` does not use it. It is not used if `on_violation` is `log`, or in dry runs. Truncating files needs Linux 6.2, and separating abstract Unix sockets 6.12; eBPF checks those on every kernel. Landlock is less exact:
  - `deny` rules, and creating, renaming and deleting files, are checked by eBPF only.
  - In `mounts`, and in a writable root filesystem, files can be replaced. A rule for one file there applies to the whole mount.
  - What may be executed may also be read.
- **`log_to`**: `journal` (default) sends violations and messages about reloading to the systemd journal, or to stderr if there is no journal. `stderr` always uses stderr. Warnings and errors from before the program starts go to stderr either way.
- **`log_limit`**: how many violations are logged per 10 seconds, 100 by default, and 0 for no limit. The same violation is logged at most 5 times in that period. What was left out is counted, as in `denied: read /srv: 95 more times`. Everything is still blocked, whether it is logged or not.
- **`allow_write_exec_memory`**: `false` by default, which refuses memory that is writable and executable, or becomes executable after it could be written to. Attackers use that to run code of their own. JIT compilers need it, as in Node.js, Java, and some PHP modules: set it to `true` for those. PHP's regular expressions also work without it, but slower and with a warning in the log; `pcre.jit=0` in `php.ini` avoids the warning. It also refuses to map a file as code if the program may write to it, or if the file was deleted, unless it has an `exec` rule. Programs that install their own libraries or plugins while running need the setting as well.

- **`filesystem`**: `read`, `write` and `exec` list the paths the program may use, as seen inside the container. A path is exact; `/dir/**` covers a directory and everything below it. Symlinks are followed first, so list the real path. `deny` has the same form and wins over the other three; use `/dir/**` to deny a directory.
- **`network`**: `mode` is `none` (default), `nat` or `host`; see [Networking](networking.md). The rules apply in all of them. `connect` and `bind` list objects with an `address` (such as `10.0.0.0/8` or `::1`) and an optional `port`. `host_unix_sockets` allows Unix sockets created outside the container.

A path can start with `~` for a home folder, as in `~/.config`:

- On the host (`source`, `rootfs.path` and `include`), it is the home folder of whoever started sietch. With `sudo`, that is yours and not root's.
- In the container (`target`, `working_dir` and the `filesystem` rules), it is `HOME` from the profile's `env`, which has to be set for this.
- Not in `command` and `env`. `~name`, for someone else's home folder, does not work either.

Anything not listed in `filesystem` or `network` is refused and logged. Some details:

- `exec` must also cover script interpreters and the dynamic linker, for example `/lib/**`.
- Loading a library needs `exec` for it too, as well as `read`. Otherwise the dynamic loader could run any program that it can read (`/lib/ld-musl-x86_64.so.1 /path/to/program`). So give folders with libraries, such as `/usr/lib/**`, both; a dry run does that.
- `exec` does not stop an interpreter from running a script it can read. With both `write` and `exec` for a path, or `allow_write_exec_memory`, a program can run anything it brings along.
- Creating, deleting, renaming and changing the mode or owner of a file need `write`. Hard links are always refused, and so are setuid and setgid files: on the host, those would run as their owner.
- Moving something must not make it readable. For a directory, that includes what is in it, and it must not make that writable or executable either. A directory above a path with rules of its own cannot be renamed: with `write` for `/tmp/**` and `read` for `/tmp/app/logs/**`, `/tmp/app` stays where it is.
- File metadata (`stat`), timestamps and extended attributes are not covered.
- Some clients bind to a free port before they connect. They need a `bind` rule for `0.0.0.0` without a port.
- Only TCP, UDP and ping sockets are allowed besides Unix sockets. Host names need a `connect` rule for the DNS server.

Refused syscalls are printed as well, for example `seccomp: denied: syscall mkdir (pid 123, sh)`. The kernel also writes them to its audit log, as `type=1326` lines with the syscall number:

```sh
sudo journalctl -k --grep type=1326     # or: ausearch -m SECCOMP, if auditd is running
```

Without a running audit daemon, the kernel drops entries beyond 10 every 5 seconds, so that log can be incomplete.

Some uses of allowed syscalls are refused as well:

- `clone` with flags that create namespaces.
- `ioctl` with `TIOCSTI`, `TIOCLINUX` or `TIOCSETD`, which type into a terminal, control a console, or load a terminal driver.
- `clone3` always fails with `ENOSYS`, whether it is listed or not, because seccomp cannot see its flags. Programs then use `clone`, which listing `clone3` also allows.

## Reusing parts of a profile

`include` lists other JSON files to start from. A part has the same fields as a profile, but only those it needs:

```json
{
  "include": [
    "alpine.json", "parts/web.json", "parts/netcat.json", "parts/no-private-networks.json"
  ],
  "name": "my-profile"
}
```

This extends a complete profile with web access. The examples are made of these [parts](../examples/parts):

| Part | Contains |
|---|---|
| `rootfs-alpine.json` | The Alpine root filesystem and its programs |
| `rootfs-ubuntu.json` | The Ubuntu root filesystem, its programs, and syscalls that glibc needs |
| `rootfs-arch.json` | The same for Arch Linux |
| `shell.json` | Syscalls, files and a `/tmp` for a shell and basic tools. Its socket calls are for looking up user names |
| `user.json` | The unprivileged user |
| `limits.json` | CPU, memory and process limits |
| `web.json` | NAT, DNS and web servers |
| `netcat.json` | Binding to a port before connecting, as `nc` does |
| `no-private-networks.json` | Blocks private address ranges |

The files are merged in order, then the profile's own settings are put on top:

| Setting | When it is in more than one file |
|---|---|
| Lists, such as `syscalls`, `read` or `connect` | Joined |
| `mounts` | Joined; one with the same `target` replaces the earlier one |
| `command` | The last one wins |
| Objects, such as `env` or `cgroup` | Merged field by field |
| Anything else | The last one wins |

- Paths of included files and `rootfs.path` and the `source` of a mount are relative to the file they are in, unless they start with `/` or `~`. Parts can include others.
- Rules from an included file cannot be removed, only overruled with `deny`. Keep parts small, and only include files you trust: a part can also set `on_violation` or `user`.
- `egress.allow` in any part limits the whole profile. With a part that adds `connect` rules, it has to allow those too.
- `check --print` shows the complete profile. `dry-run` writes a complete one as well, without `include`.

## Sharing a home folder

```json
"mounts": [{ "type": "bind", "source": "/home/me", "target": "/home/me", "map_owner": true, "read_only": true }],
"filesystem": {
  "read": ["/home/me/**"],
  "deny": ["/home/me/.ssh/**", "/home/me/.gnupg/**", "/home/me/.aws/**", "/home/me/.config/**"]
}
```

The program can read everything in it that is not denied, so prefer sharing only the directories it needs. **A writable home folder is not a sandbox**: the program could change `~/.bashrc` or similar files, which then run on the host as you.

## Replacing single files

Files next to the profile can replace those of the image, such as the users:

```json
"mounts": [
  { "type": "bind", "source": "files/passwd", "target": "/etc/passwd" },
  { "type": "bind", "source": "files/shadow", "target": "/etc/shadow", "map_owner": true }
]
```

or for one run, `--bind files/passwd:/etc/passwd --bind files/shadow:/etc/shadow`.

- A private file (mode `600`) needs `map_owner`, which only works if it does not belong to root. **The program can then read it**, so do not use password hashes from the host.
- `/etc/passwd` only gives names to IDs. The program still runs as `user.uid`, and cannot switch to another user, so `su` and `login` do not work.
- Many editors save by replacing the file. A running container then keeps the old one, until it is restarted.

## Mount options and their defaults


| Mount | `read_only` | `noexec` | `nosuid` | `nodev` |
|---|---|---|---|---|
| `rootfs` | true | false | true | true |
| `/tmp` (added if not listed) | false | true | true | true |
| Other mounts | true | true | true | true |

`noexec` does not stop an interpreter from running a script, such as `sh /tmp/x`.

`/proc` and a minimal `/dev` are always mounted. Of `/proc`, only processes, `sys` and common files such as `meminfo` and `cpuinfo` can be opened; the rest is about the host and gives `Permission denied`, whatever the `filesystem` rules say. The program cannot create user namespaces, since those would let it mount filesystems of its own.
