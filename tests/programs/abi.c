// Makes one syscall through the 32-bit or the x32 interface. Both number their
// syscalls differently, so they must not get past the allowlist. x86-64 only.
static long call(long number, long a, long b, long c)
{
	long result;
	__asm__ volatile("syscall"
			 : "=a"(result)
			 : "a"(number), "D"(a), "S"(b), "d"(c)
			 : "rcx", "r11", "memory");

	return result;
}

void _start(void)
{
#ifdef I386
	long result;
	__asm__ volatile("int $0x80"
			 : "=a"(result)
			 : "a"(20L)
			 : "r8", "r9", "r10", "r11", "memory");
#else
	call(39 | 0x40000000, 0, 0, 0);
#endif
	call(1, 1, (long)"SURVIVED\n", 9);
	call(231, 0, 0, 0);
}
