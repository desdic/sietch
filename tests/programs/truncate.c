// Tries to empty a file by opening it only for reading.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
	for (int i = 1; i < argc; i++) {
		int fd = open(argv[i], O_RDONLY | O_TRUNC);

		printf("%s: %s\n", argv[i], fd < 0 ? strerrorname_np(errno) : "emptied");
	}

	return 0;
}
