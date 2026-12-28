// Uses allowed syscalls with arguments that are not. Prints one error each.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

static void *thread(void *arg)
{
	return arg;
}

static void show(const char *name, long result)
{
	printf("%s %s\n", name, result < 0 ? strerrorname_np(errno) : "worked");
}

int main(void)
{
	static const struct {
		const char *name;
		unsigned long flag;
	} flags[] = {
		{ "mount", CLONE_NEWNS },  { "cgroup", CLONE_NEWCGROUP },
		{ "uts", CLONE_NEWUTS },   { "ipc", CLONE_NEWIPC },
		{ "user", CLONE_NEWUSER }, { "pid", CLONE_NEWPID },
		{ "net", CLONE_NEWNET },   { "all", CLONE_NEWNS | CLONE_NEWUSER | CLONE_NEWPID },
	};
	pthread_t id;

	setbuf(stdout, NULL);
	for (unsigned long i = 0; i < sizeof(flags) / sizeof(*flags); i++) {
		long pid = syscall(SYS_clone, flags[i].flag | SIGCHLD, 0, 0, 0, 0);

		if (!pid) {
			_exit(0);
		}
		show(flags[i].name, pid);
	}
	show("clone3", syscall(SYS_clone3, NULL, 0));
	show("sti", syscall(SYS_ioctl, 0, TIOCSTI, "x"));
	// The kernel ignores the upper half.
	show("sti64", syscall(SYS_ioctl, 0, TIOCSTI | 1UL << 32, "x"));
	show("linux", syscall(SYS_ioctl, 0, TIOCLINUX, "x"));
	show("setd", syscall(SYS_ioctl, 0, TIOCSETD, &id));
	show("size", syscall(SYS_ioctl, 0, TIOCGWINSZ, &id));
	errno = pthread_create(&id, NULL, thread, NULL);
	show("thread", errno ? -1 : 0);

	return 0;
}
