// Tries to make setuid and setgid files in the directory it is given.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void show(const char *what, int result)
{
	printf("%s: %s\n", what, result < 0 ? strerrorname_np(errno) : "worked");
}

int main(int argc, char **argv)
{
	int fd;

	setbuf(stdout, NULL);
	umask(0);
	chdir(argv[1]);
	fd = open("plain", O_WRONLY | O_CREAT, 0644);
	show("chmod 755", chmod("plain", 0755));
	show("chmod 4755", chmod("plain", 04755));
	show("chmod 2755", chmod("plain", 02755));
	show("fchmod 4755", fchmod(fd, 04755));
	show("create 4755", open("created", O_WRONLY | O_CREAT, 04755));
	show("create 2755", open("created", O_WRONLY | O_CREAT, 02755));
	show("mknod 4755", mknod("node", S_IFREG | 04755, 0));
	show("directory", mkdir("shared", 0755));
	show("chmod 2755 directory", chmod("shared", 02755));

	return 0;
}
