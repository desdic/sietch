// Answers every TCP connection with the address it came from.
#include <arpa/inet.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	struct sockaddr_in addr = { .sin_family = AF_INET };
	int one = 1, server = socket(AF_INET, SOCK_STREAM, 0);

	if (argc != 2) {
		return 2;
	}

	// Clients may hang up before the answer.
	signal(SIGPIPE, SIG_IGN);
	addr.sin_port = htons(atoi(argv[1]));
	setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	if (bind(server, (void *)&addr, sizeof(addr)) || listen(server, 8)) {
		return 1;
	}

	for (;;) {
		struct sockaddr_in peer;
		socklen_t length = sizeof(peer);
		int client = accept(server, (void *)&peer, &length);
		char *text = inet_ntoa(peer.sin_addr);

		if (client < 0) {
			return 1;
		}

		write(client, text, strlen(text));
		write(client, "\n", 1);
		close(client);
	}
}
