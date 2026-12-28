// Tries to get memory that is, or was, writable and can be executed.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define SIZE 4096

static void show(const char *name, int failed)
{
	printf("%s %s\n", name, failed ? strerrorname_np(errno) : "worked");
}

static void *map(int protection, int flags, int fd)
{
	return mmap(NULL, SIZE, protection, flags, fd, 0);
}

int main(void)
{
	int anonymous = MAP_PRIVATE | MAP_ANONYMOUS;
	void *data, *code;
	int fd = memfd_create("code", 0);

	setbuf(stdout, NULL);
	show("both", map(PROT_READ | PROT_WRITE | PROT_EXEC, anonymous, -1) == MAP_FAILED);
	data = map(PROT_READ | PROT_WRITE, anonymous, -1);
	show("data", data == MAP_FAILED);
	show("data-to-code", mprotect(data, SIZE, PROT_READ | PROT_EXEC));
	show("data-to-both", mprotect(data, SIZE, PROT_READ | PROT_WRITE | PROT_EXEC));
	show("read-only", mprotect(data, SIZE, PROT_READ));
	show("read-only-to-code", mprotect(data, SIZE, PROT_READ | PROT_EXEC));
	code = map(PROT_READ | PROT_EXEC, anonymous, -1);
	show("code", code == MAP_FAILED);
	show("code-to-both", mprotect(code, SIZE, PROT_READ | PROT_WRITE | PROT_EXEC));
	ftruncate(fd, SIZE);
	show("file", map(PROT_READ | PROT_EXEC, MAP_SHARED, fd) == MAP_FAILED);

	// Written through one descriptor, and mapped from another.
	fd = open("/run/code", O_RDWR | O_CREAT, 0700);
	ftruncate(fd, SIZE);
	close(fd);
	fd = open("/run/code", O_RDONLY);
	show("written file", map(PROT_READ | PROT_EXEC, MAP_SHARED, fd) == MAP_FAILED);
	unlink("/run/code");
	show("deleted file", map(PROT_READ | PROT_EXEC, MAP_SHARED, fd) == MAP_FAILED);
	fd = open("/mnt/memory", O_RDONLY);
	show("library", map(PROT_READ | PROT_EXEC, MAP_PRIVATE, fd) == MAP_FAILED);

	return 0;
}
