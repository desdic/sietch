// A small threaded service, for the dry-run round trip. Arguments: a TCP port to
// connect to, and optionally a second one, to also do things that a profile made
// without it does not allow.
#include <arpa/inet.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <sys/resource.h>
static void *th(void *a)
{
	FILE *f = fopen("/etc/hostname", "r");
	if (!f) {
		return (void *)1;
	}

	fclose(f);

	return 0;
}
#define CK(x, n)                   \
	do {                       \
		if (x) {           \
			perror(n); \
			bad = 1;   \
		}                  \
	} while (0)
int main(int c, char **v)
{
	int bad = 0;
	if (c < 2) {
		return 2;
	}

	pthread_t t[4];
	for (int i = 0; i < 4; i++) {
		CK(pthread_create(&t[i], 0, th, 0), "thread");
	}
	for (int i = 0; i < 4; i++) {
		void *r = (void *)1;
		pthread_join(t[i], &r);
		CK(r != 0, "thread open");
	}
	char n[] = "/data/tmpXXXXXX";
	int fd = mkstemp(n);
	CK(fd < 0, "mkstemp");
	CK(write(fd, "x", 1) != 1, "write");
	CK(rename(n, "/data/state"), "rename");
	struct sockaddr_in s = { .sin_family = AF_INET, .sin_port = htons(atoi(v[1])) };
	inet_pton(AF_INET, "127.0.0.1", &s.sin_addr);
	int k = socket(AF_INET, SOCK_STREAM, 0);
	CK(connect(k, (void *)&s, sizeof s), "connect");
	int l = socket(AF_INET, SOCK_STREAM, 0);
	s.sin_port = 0;
	CK(bind(l, (void *)&s, sizeof s), "bind");
	CK(listen(l, 1), "listen");
	if (c > 2) {
		s.sin_port = htons(atoi(v[2]));
		k = socket(AF_INET, SOCK_STREAM, 0);
		printf("extra connect: %s\n",
		       connect(k, (void *)&s, sizeof s) ? "refused" : "ALLOWED");
		FILE *f = fopen("/etc/passwd", "r");
		printf("extra read: %s\n", f ? "ALLOWED" : "refused");
		printf("extra syscall: %s\n", getpriority(0, 0) == -1 ? "refused" : "ALLOWED");
	}
	puts(bad ? "app BROKEN" : "app ok");

	return bad;
}
