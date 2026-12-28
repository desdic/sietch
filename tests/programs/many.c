// Creates 10000 files, to check that a dry run does not miss any.
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>
int main(void)
{
	char p[64];
	int b = 0;
	for (int d = 0; d < 20; d++) {
		sprintf(p, "/data/d%d", d);
		mkdir(p, 0755);
		for (int i = 0; i < 500; i++) {
			sprintf(p, "/data/d%d/f%d", d, i);
			int f = open(p, O_CREAT | O_RDWR, 0644);
			if (f < 0) {
				b++;
			} else {
				close(f);
			}
		}
	}
	printf("many: %d failures\n", b);

	return b != 0;
}
