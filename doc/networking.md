# Networking

| `network.mode` | The program gets |
|---|---|
| `none` (default) | A network of its own with only a loopback interface |
| `nat` | A network of its own, which leads outside through the host's address |
| `host` | The host's network |

```json
"network": {
  "mode": "nat",
  "connect": [{ "address": "0.0.0.0/0", "port": 443 }],
  "dns": ["9.9.9.9"],
  "egress": {
    "allow": [{ "address": "0.0.0.0/0", "port": 443, "protocol": "tcp" }],
    "deny": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"]
  }
}
```

[examples/alpine-web.json](../examples/alpine-web.json) is a complete profile for a program that may only reach public web servers. `examples/ubuntu-web.json` has nearly the same rules; `examples/alpine.json` has no network.

`dns` writes `/etc/resolv.conf` and allows connections to port 53 of those servers. A server at `127.0.0.53`, as systemd-resolved uses, only works in `host` mode.

## Egress firewall

This is a packet filter on the container's cgroup, separate from the `connect` rules: those check what the program asks for and return `EPERM`, this checks what is really sent. Both have to allow it.

- `egress.allow` takes an `address` and optionally a `port` and a `protocol` (`tcp`, `udp` or `icmp`). Without it, the firewall follows the `connect` rules.
- `egress.deny` always wins. **Use it with broad rules**: `0.0.0.0/0` includes the local network, a VPN and cloud metadata services.
- Answers to clients of a port in `bind` are allowed, without a `connect` rule. For UDP, only from the port that the client contacted. The sender of a UDP packet can be faked, so use `egress.deny` for addresses that must never be reached.
- Packets with IP options or IPv6 extension headers are refused, since those can change where they go.
- With `on_violation` set to `kill`, packets are dropped but nothing is killed, as a packet does not belong to a process.
- TCP connections that the firewall refuses time out in the program, rather than failing at once.

## Publishing ports

In `nat` mode, `publish` makes a port of the container available on the host:

```json
"publish": [{ "host_port": 80, "port": 8080 }]
```

or for one run, `--publish 80:8080`. The program can listen on an unprivileged port this way, while clients use port 80.

- `protocol` is `tcp` (default) or `udp`, with `/udp` on the command line. `host_address` limits it to one address of the host, such as `127.0.0.1` for only this machine: `--publish 127.0.0.1:80:8080`.
- A `bind` rule for `port` is added automatically. The program has to listen on all addresses, not on `127.0.0.1`.
- **Without `host_address`, everyone who can reach the host can connect.** The host's own rules for incoming connections do not apply, as with Docker.
- The program sees the real address of its clients, except for connections from the host to `127.0.0.1`.
- `egress.deny` also applies to answers. With `parts/no-private-networks.json`, clients in private networks, and the host itself, get none.
- sietch refuses to start if something on the host already uses the port. Other containers cannot use published ports. IPv4 only.

[examples/apache-php.json](../examples/apache-php.json) is a complete web server.

## Changing rules while it runs

Change the profile, or a file it includes, and send SIGUSR1 to sietch:

```sh
sudo pkill -USR1 -x sietch     # every running container
```

This replaces the `connect`, `bind` and `egress` rules. sietch logs the result, and which other changes need a restart. If there is a mistake in the profile, the old rules stay.

- Open connections stop working as soon as the firewall no longer allows them.
- A program keeps listening on a port that `bind` no longer allows, but cannot answer new clients, unless an egress rule allows it.
- New `dns` servers can be reached, but `/etc/resolv.conf` stays the same.
- `--network`, `--bind` and the other options still apply.

SIGHUP and SIGTERM go to the program, as before.

## NAT

Each container has its own pair of interfaces, `cm<N>` on the host, and its own nftables table, `sietch_cm<N>`. Both are removed when it stops. Containers cannot reach each other or the host itself. The host can reach the container; other machines only its [published ports](#publishing-ports). There is no IPv6.

- It needs `ip`, `nft`, `nsenter` and `net.ipv4.ip_forward=1`.
- Addresses come from `network.subnet` (`10.200.0.0/16`), leaving out networks the host has routes for.
- sietch does not change other firewall tables. If one of them drops forwarded packets, containers may not reach the network. sietch then prints the rules that are missing, for nftables or iptables. Rules added with these commands are gone after a reboot, unless you save them.
