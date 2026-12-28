// Tries to reach the host: a TCP port, a UDP port and an abstract Unix socket.
// Prints how many of them worked.
#include <arpa/inet.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>

int main(int argc, char **argv)
{
	struct sockaddr_in in = { .sin_family = AF_INET,
				  .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	struct sockaddr_un un = { .sun_family = AF_UNIX };
	int reached = 0;

	if (argc != 4) {
		return 2;
	}

	in.sin_port = htons(atoi(argv[1]));
	reached += !connect(socket(AF_INET, SOCK_STREAM, 0), (void *)&in, sizeof(in));
	in.sin_port = htons(atoi(argv[2]));
	// Sending works without a receiver; the test checks what arrived.
	sendto(socket(AF_INET, SOCK_DGRAM, 0), "x", 1, 0, (void *)&in, sizeof(in));
	strncpy(un.sun_path + 1, argv[3], sizeof(un.sun_path) - 2);
	reached += !connect(socket(AF_UNIX, SOCK_STREAM, 0), (void *)&un,
			    offsetof(struct sockaddr_un, sun_path) + 1 + strlen(argv[3]));
	printf("reached %d\n", reached);
}
