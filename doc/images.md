# Root filesystems

| | `make rootfs` | `make rootfs-ubuntu` | `make rootfs-arch` |
|---|---|---|---|
| Image | Alpine | Ubuntu 26.04, cut down with [chisel](https://github.com/canonical/chisel) | Arch Linux, only the packages needed; x86-64 only |
| C library | musl | glibc | glibc |
| Tools | busybox and `apk` | `bash`, `dash`, coreutils, `grep`; no package manager or setuid programs | `bash`, coreutils, `grep`; no package manager or setuid programs |
| Profile | `examples/alpine.json`, `examples/alpine-web.json` | `examples/ubuntu-web.json` | `examples/arch-web.json` |

`make rootfs-apache-php` builds another one: Alpine with Apache and PHP, for `examples/apache-php.json`. Its pages are in `examples/images/apache-php/www`:

```sh
make rootfs-apache-php
sudo ./target/release/sietch run --config examples/apache-php.json     # http://localhost:8080
```

Software is added when the image is built, not in the container, where the root filesystem is read-only. In the Ubuntu Dockerfile, either:

- add a slice to the `chisel cut` list, if the package [has one](https://github.com/canonical/chisel-releases/tree/ubuntu-26.04/slices),
- copy a program from an earlier build stage, or
- start from `ubuntu:26.04` instead and use `apt-get install`, which works for every package but gives a larger image.

In the Arch Dockerfile, add packages to the `pacman` list. Arch has no versions: every new build gets the latest packages, but Docker may reuse an old layer, so use `docker build --no-cache` for updates.

Then delete the old directory in `rootfs/` and build it again. For your own Dockerfile, use `make rootfs DOCKERFILE=... IMAGE=... DEST=...`.

## Claude Code

[examples/claude.json](../examples/claude.json) runs Claude Code on Arch Linux, with one project it can change. Replace the project in it with your own first (`~/src/private/macrothis.nvim`, in `working_dir` and `mounts`), and the home folder in `HOME`.

```sh
make rootfs-claude
sudo ./target/release/sietch run --config examples/claude.json
sudo ./target/release/sietch run --config examples/claude.json -- /usr/bin/start-claude -p "Explain this project"
```

- **Login:** only `~/.claude/.credentials.json` is shared, not the rest of `~/.claude`. That has your other conversations, and hooks that run on the host. Claude can read the login, so it could use it, but it can only send it to Anthropic.
- **Renewing the login:** the file is writable, as a renewal makes the old login invalid. A running container does not notice if the host replaces the file. If Claude asks you to log in, restart the container.
- **Project:** writable, except for `.git`, since git hooks and settings would run on the host. Claude can use `git status` and `git diff`, but not commit. What it changes in the project is not contained once you run it yourself, so look at the diff first.
- **`EAI_AGAIN`, or it cannot reach the API:** usually the host's firewall, not DNS. sietch then shows a warning with the rule to add when it starts, unless you use `--quiet`.
- **Network:** only Anthropic's servers. Fetching web pages, installing packages and `git push` do not work. For more, add `connect` rules.
- **Home folder:** kept in memory, so conversations and settings are gone when the container stops.
- **Updates:** change the version and checksum in [examples/images/claude.Dockerfile](../examples/images/claude.Dockerfile), and add the tools your project needs there as well.

## Hostname and user name

`hostname` in the profile sets the container's hostname. The user name comes from the image instead: if its `/etc/passwd` has no entry for `user.uid`, bash shows `I have no name!`. That is harmless, and adding a line to the image's `/etc/passwd` fixes it, as [examples/images/ubuntu.Dockerfile](../examples/images/ubuntu.Dockerfile) does.
