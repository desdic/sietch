// Sends to loopback in ways that the connect rules allow but the firewall may
// not. Prints one line per check. Arguments: allowed TCP port, other TCP port,
// UDP port that is only allowed for TCP, TCP port of a denied address,
// TCP port of an address where every port is allowed.
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static struct sockaddr_in to(const char *ip, const char *port)
{
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(atoi(port)) };

	inet_pton(AF_INET, ip, &addr.sin_addr);

	return addr;
}

static int reaches(struct sockaddr_in addr, const void *options, int length)
{
	struct timeval limit = { .tv_sec = 1 };
	int fd = socket(AF_INET, SOCK_STREAM, 0);

	// The packets vanish, so connect would keep trying.
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit));
	if (options && setsockopt(fd, IPPROTO_IP, IP_OPTIONS, options, length)) {
		return -1;
	}

	int result = !connect(fd, (void *)&addr, sizeof(addr));
	close(fd);

	return result;
}

int main(int argc, char **argv)
{
	// No-operation options, which are harmless but make the header longer.
	static const unsigned char nops[4] = { 1, 1, 1, 1 };
	struct sockaddr_in udp;

	if (argc != 6) {
		return 2;
	}

	printf("allowed %d\n", reaches(to("127.0.0.1", argv[1]), 0, 0));
	printf("other %d\n", reaches(to("127.0.0.1", argv[2]), 0, 0));
	printf("any port %d\n", reaches(to("127.0.0.3", argv[5]), 0, 0));
	printf("options %d\n", reaches(to("127.0.0.3", argv[5]), nops, sizeof(nops)));
	printf("denied %d\n", reaches(to("127.0.0.9", argv[4]), 0, 0));
	udp = to("127.0.0.1", argv[3]);
	printf("udp %d\n",
	       sendto(socket(AF_INET, SOCK_DGRAM, 0), "x", 1, 0, (void *)&udp, sizeof(udp)) == 1);

	return 0;
}
