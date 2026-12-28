// Opens an allowed and a forbidden file from many processes at once. No process
// may ever see the verdict that belongs to another.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>
// Allowed and denied opens at once on the same CPUs; no verdict may leak.
int main(void)
{
	int bad = 0;
	for (int p = 0; p < 24; p++) {
		if (!fork()) {
			int b = 0;
			for (int i = 0; i < 30000; i++) {
				int d = p & 1;
				int fd = open(d ? "/srv" : "/etc/hostname", O_RDONLY);
				if (d ? (fd >= 0 || errno != EPERM) : fd < 0) {
					b++;
				}
				if (fd >= 0) {
					close(fd);
				}
			}
			_exit(b ? 1 : 0);
		}
	}
	int s;
	while (wait(&s) > 0) {
		bad += s != 0;
	}
	printf("race: %d of 24 processes saw a wrong verdict\n", bad);
}
