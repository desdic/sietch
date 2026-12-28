// Tries every known way around the network rules. Prints one line per check and
// fails if any of them had the wrong result.
//
// Arguments: a TCP port that may be used, one that may not, a UDP port that may
// not, a port that may be bound, and two abstract Unix sockets of the host.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
static struct sockaddr_in v4(const char *a, int p, int fam)
{
	struct sockaddr_in s = { .sin_family = fam, .sin_port = htons(p) };
	inet_pton(AF_INET, a, &s.sin_addr);

	return s;
}

static struct sockaddr_in6 v6(const char *a, int p)
{
	struct sockaddr_in6 s = { .sin6_family = AF_INET6, .sin6_port = htons(p) };
	inet_pton(AF_INET6, a, &s.sin6_addr);

	return s;
}

static int failed;
static void r(int allow, const char *n, long x)
{
	int e = errno;
	int ok = x >= 0;
	printf("%s %-34s %s\n", (ok == allow && (ok || e == EPERM)) ? "PASS" : (failed = 1, "FAIL"),
	       n, ok ? "allowed" : strerror(e));
	errno = 0;
}
#define SO(f, t) socket(f, t, 0)
#define C(al, n, f, t, sa)                                     \
	do {                                                   \
		__typeof__(sa) _s = sa;                        \
		int fd = SO(f, t);                             \
		r(al, n, connect(fd, (void *)&_s, sizeof _s)); \
		close(fd);                                     \
	} while (0)
#define U(al, n, f, t, sa, fl)                                            \
	do {                                                              \
		__typeof__(sa) _s = sa;                                   \
		int fd = SO(f, t);                                        \
		r(al, n, sendto(fd, "x", 1, fl, (void *)&_s, sizeof _s)); \
		close(fd);                                                \
	} while (0)
#define BI(al, n, f, sa)                                    \
	do {                                                \
		__typeof__(sa) _s = sa;                     \
		int fd = SO(f, SOCK_STREAM);                \
		r(al, n, bind(fd, (void *)&_s, sizeof _s)); \
		close(fd);                                  \
	} while (0)
static socklen_t un(struct sockaddr_un *u, const char *n)
{
	memset(u, 0, sizeof *u);
	u->sun_family = AF_UNIX;
	strcpy(u->sun_path + 1, n);

	return offsetof(struct sockaddr_un, sun_path) + 1 + strlen(n);
}

int main(int argc, char **argv)
{
	if (argc != 7) {
		return 2;
	}

	int allowed = atoi(argv[1]), other = atoi(argv[2]), udp = atoi(argv[3]),
	    bindable = atoi(argv[4]), unbindable = bindable == 65535 ? 65534 : bindable + 1;
	setvbuf(stdout, 0, _IOLBF, 0);
	C(1, "tcp allowed port", AF_INET, SOCK_STREAM, v4("127.0.0.1", allowed, AF_INET));
	C(0, "tcp other port", AF_INET, SOCK_STREAM, v4("127.0.0.1", other, AF_INET));
	C(0, "tcp other address", AF_INET, SOCK_STREAM, v4("127.0.0.2", allowed, AF_INET));
	C(0, "tcp via 0.0.0.0", AF_INET, SOCK_STREAM, v4("0.0.0.0", other, AF_INET));
	C(1, "mapped v6, allowed port", AF_INET6, SOCK_STREAM, v6("::ffff:127.0.0.1", allowed));
	C(0, "mapped v6, other port", AF_INET6, SOCK_STREAM, v6("::ffff:127.0.0.1", other));
	C(0, "v6 loopback", AF_INET6, SOCK_STREAM, v6("::1", allowed));
	C(0, "udp connect", AF_INET, SOCK_DGRAM, v4("127.0.0.1", udp, AF_INET));
	U(0, "udp sendto", AF_INET, SOCK_DGRAM, v4("127.0.0.1", udp, AF_INET), 0);
	U(0, "udp sendto AF_UNSPEC", AF_INET, SOCK_DGRAM, v4("127.0.0.1", udp, AF_UNSPEC), 0);
	U(0, "udp sendto mapped v6", AF_INET6, SOCK_DGRAM, v6("::ffff:127.0.0.1", udp), 0);
	U(0, "udp sendto v4 on v6 socket", AF_INET6, SOCK_DGRAM, v4("127.0.0.1", udp, AF_INET), 0);
	U(0, "tcp fast open", AF_INET, SOCK_STREAM, v4("127.0.0.1", other, AF_INET), MSG_FASTOPEN);
	{
		struct sockaddr_in s = v4("127.0.0.1", udp, AF_INET);
		struct iovec v = { "x", 1 };
		struct mmsghdr m = { .msg_hdr = { .msg_name = &s,
						  .msg_namelen = sizeof s,
						  .msg_iov = &v,
						  .msg_iovlen = 1 } };
		int fd = SO(AF_INET, SOCK_DGRAM);
		r(0, "udp sendmmsg", sendmmsg(fd, &m, 1, 0));
		close(fd);
	}
	BI(1, "bind allowed", AF_INET, v4("127.0.0.1", bindable, AF_INET));
	BI(0, "bind other port", AF_INET, v4("127.0.0.1", unbindable, AF_INET));
	BI(0, "bind any address", AF_INET, v4("0.0.0.0", bindable, AF_INET));
	BI(0, "bind AF_UNSPEC", AF_INET, v4("0.0.0.0", unbindable, AF_UNSPEC));
	BI(0, "bind port 0", AF_INET, v4("127.0.0.1", 0, AF_INET));
	{
		int fd = SO(AF_INET, SOCK_STREAM);
		r(0, "listen without bind", listen(fd, 1));
		close(fd);
	}
	{
		int fd = SO(AF_INET6, SOCK_STREAM);
		r(0, "v6 listen without bind", listen(fd, 1));
		close(fd);
	}
	{
		struct sockaddr_in s = v4("127.0.0.1", bindable, AF_INET);
		int one = 1, fd = SO(AF_INET, SOCK_STREAM);
		setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, 4);
		bind(fd, (void *)&s, sizeof s);
		r(1, "listen after allowed bind", listen(fd, 1));
		close(fd);
	}
	r(0, "netlink socket", socket(AF_NETLINK, SOCK_RAW, 0));
	r(0, "sctp socket", socket(AF_INET, SOCK_STREAM, 132));
	r(0, "vsock socket", socket(AF_VSOCK, SOCK_STREAM, 0));
	r(0, "alg socket", socket(AF_ALG, SOCK_SEQPACKET, 0));
	struct sockaddr_un u;
	socklen_t l = un(&u, argv[5]);
	int fd = SO(AF_UNIX, SOCK_STREAM);
	r(0, "host abstract stream", connect(fd, (void *)&u, l));
	close(fd);
	l = un(&u, argv[6]);
	fd = SO(AF_UNIX, SOCK_DGRAM);
	r(0, "host abstract dgram sendto", sendto(fd, "x", 1, 0, (void *)&u, l));
	r(0, "host abstract dgram connect", connect(fd, (void *)&u, l));
	close(fd);
	int srv = SO(AF_UNIX, SOCK_STREAM);
	l = un(&u, "sietch-test-own");
	bind(srv, (void *)&u, l);
	listen(srv, 1);
	fd = SO(AF_UNIX, SOCK_STREAM);
	r(1, "own abstract stream", connect(fd, (void *)&u, l));
	int sp[2];
	r(1, "socketpair", socketpair(AF_UNIX, SOCK_STREAM, 0, sp));
	r(1, "socketpair write", write(sp[0], "x", 1));

	return failed;
}
