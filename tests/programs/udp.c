// A UDP server that answers its first client, and tries to reach another port.
// Arguments: the port to listen on, another port or 0 to only answer, and 6 to
// use an IPv6 socket.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

static void show(const char *what, long result)
{
	printf("%s: %s\n", what, result < 0 ? strerrorname_np(errno) : "worked");
}

int main(int argc, char **argv)
{
	struct sockaddr_in other = { .sin_family = AF_INET, .sin_port = htons(atoi(argv[2])) };
	struct sockaddr_in6 other6 = { .sin6_family = AF_INET6, .sin6_port = other.sin_port };
	struct sockaddr_in local = { .sin_family = AF_INET, .sin_port = htons(atoi(argv[1])) };
	struct sockaddr_in6 local6 = { .sin6_family = AF_INET6, .sin6_port = local.sin_port };
	struct sockaddr_storage client;
	socklen_t length = sizeof(client);
	int is_v6 = argc > 3, only_answer = !other.sin_port;
	void *to = is_v6 ? (void *)&other6 : &other;
	socklen_t size = is_v6 ? sizeof(other6) : sizeof(other);
	int family = is_v6 ? AF_INET6 : AF_INET;
	int fd = socket(family, SOCK_DGRAM, 0), unbound = socket(family, SOCK_DGRAM, 0);
	char data[16];

	setbuf(stdout, NULL);
	inet_pton(AF_INET, "127.0.0.1", &other.sin_addr);
	inet_pton(AF_INET6, "::ffff:127.0.0.1", &other6.sin6_addr);
	show("bind", bind(fd, is_v6 ? (void *)&local6 : &local, size));
	if (!only_answer) {
		show("other before", sendto(fd, "x", 1, 0, to, size));
	}
	show("receive", recvfrom(fd, data, sizeof(data), 0, (void *)&client, &length));
	show("answer", sendto(fd, "answer", 6, 0, (void *)&client, length));
	if (!only_answer) {
		show("other after", sendto(fd, "x", 1, 0, to, size));
	}
	if (!only_answer) {
		show("from another port", sendto(unbound, "x", 1, 0, (void *)&client, length));
	}
	if (!only_answer) {
		show("connect other", connect(fd, to, size));
	}
	show("connect client", connect(fd, (void *)&client, length));
	show("send connected", send(fd, "again", 5, 0));

	return 0;
}
