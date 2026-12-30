// Keeps references to files, and reads those after the files were replaced.
// Arguments: a file that appears when that has happened, and the files.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	int references[16];

	for (int i = 2; i < argc; i++) {
		references[i] = open(argv[i], O_PATH);
	}
	while (access(argv[1], F_OK)) {
		usleep(10000);
	}

	for (int i = 2; i < argc; i++) {
		char path[32], data[16] = "";
		int fd;

		snprintf(path, sizeof(path), "/proc/self/fd/%d", references[i]);
		fd = open(path, O_RDONLY);
		if (fd >= 0) {
			read(fd, data, sizeof(data) - 1);
		}
		printf("%s: %s\n", argv[i], fd < 0 ? strerrorname_np(errno) : data);
	}

	return 0;
}
