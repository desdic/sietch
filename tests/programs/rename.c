// Tries to make files readable by moving them to where reading is allowed.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void create(const char *path, const char *data)
{
	int fd = open(path, O_WRONLY | O_CREAT, 0600);

	write(fd, data, 6);
	close(fd);
}

static void show(const char *what, int failed, const char *path)
{
	const char *result = failed ? strerrorname_np(errno) : "moved";
	char data[7] = "";
	int fd = open(path, O_RDONLY);

	if (fd >= 0) {
		read(fd, data, 6);
		close(fd);
	}

	printf("%s: %s, [%s]\n", what, result, data);
}

int main(void)
{
	int failed;

	setbuf(stdout, NULL);
	mkdir("/tmp/open", 0700);
	mkdir("/tmp/listed", 0700);
	mkdir("/tmp/z", 0700);
	mkdir("/tmp/z/logs", 0700);
	create("/tmp/secret", "secret");
	create("/tmp/listed/secret", "secret");
	create("/tmp/z/logs/secret", "secret");
	create("/tmp/open/a", "public");
	create("/tmp/open/b", "public");

	failed = rename("/tmp/secret", "/tmp/open/c");
	show("move", failed, "/tmp/open/c");
	failed = renameat2(AT_FDCWD, "/tmp/secret", AT_FDCWD, "/tmp/open/a", RENAME_EXCHANGE);
	show("exchange", failed, "/tmp/open/a");
	failed = renameat2(AT_FDCWD, "/tmp/open/a", AT_FDCWD, "/tmp/secret", RENAME_EXCHANGE);
	show("exchange back", failed, "/tmp/open/a");
	failed = rename("/tmp/listed", "/tmp/open/listed");
	show("directory", failed, "/tmp/open/listed/secret");
	failed = renameat2(AT_FDCWD, "/tmp/open", AT_FDCWD, "/tmp/listed", RENAME_EXCHANGE);
	show("exchange directories", failed, "/tmp/open/secret");
	failed = rename("/tmp/z", "/tmp/app");
	show("directory above", failed, "/tmp/app/logs/secret");
	mkdir("/tmp/open/d", 0700);
	create("/tmp/open/d/x", "public");
	failed = rename("/tmp/open/d", "/tmp/open/e");
	show("allowed directory", failed, "/tmp/open/e/x");
	failed = renameat2(AT_FDCWD, "/tmp/open/b", AT_FDCWD, "/tmp/open/e/x", RENAME_EXCHANGE);
	show("allowed exchange", failed, "/tmp/open/b");

	return 0;
}
