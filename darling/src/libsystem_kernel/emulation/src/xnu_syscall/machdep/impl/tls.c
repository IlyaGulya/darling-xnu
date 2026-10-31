#include <darling/emulation/xnu_syscall/machdep/impl/tls.h>

#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/common/simple.h>

#define ARCH_SET_GS	0x1001

void sys_thread_set_tsd_base(void* ptr, int unk)
{
#ifdef __x86_64__
	LINUX_SYSCALL(__NR_arch_prctl, ARCH_SET_GS, ptr);
#elif defined(__i386__)
	struct user_desc
	{
		unsigned int  entry_number;
		unsigned long base_addr;
		unsigned int  limit;
		unsigned int  seg_32bit:1;
		unsigned int  contents:2;
		unsigned int  read_exec_only:1;
		unsigned int  limit_in_pages:1;
		unsigned int  seg_not_present:1;
		unsigned int  useable:1;
		unsigned int  reserved:25;
	};

	unsigned short fs, gs;
	__asm__ volatile ("movw %%fs, %0; movw %%gs, %1"
			: "=r" (fs), "=r" (gs));
	/* Linux i386 libc owns GS. FS is Darling's per-thread descriptor,
	 * inherited by clone/fork and shared by dyld and libsystem_kernel.
	 * A per-image static index allocates another of Linux's three TLS
	 * slots on each image's first use, and races across threads.
	 * Reuse FS instead; only an initially unset FS needs allocation.
	 * Upstream Darling and the sibling fork retain the static-index
	 * implementation, so neither supplies this cross-image fix.
	 */
	if (fs && ((fs & 7) != 3 || fs == gs)) {
		__simple_fprintf(2, "Cannot install i386 TSD: FS=%x GS=%x\n", fs, gs);
		__simple_abort();
	}
	struct user_desc desc = {0};

	desc.base_addr = (unsigned long) ptr;
	desc.limit = 4096;
	desc.seg_32bit = 1;
	desc.contents = 0;
	desc.read_exec_only = 0;
	desc.limit_in_pages = 1;
	desc.seg_not_present = 0;
	desc.useable = 1;
	desc.entry_number = fs ? fs >> 3 : (unsigned int)-1;

	long result = LINUX_SYSCALL(__NR_set_thread_area, &desc);
	if (result < 0) {
		/* This callback cannot return an error. Never advertise TSD setup
		 * or load an invalid selector after a failed raw Linux syscall.
		 */
		__simple_fprintf(2, "Cannot install i386 TSD: set_thread_area=%ld entry=%u\n",
				result, desc.entry_number);
		__simple_abort();
	}
	__asm__ volatile ("movw %0, %%fs"
			:: "r" ((unsigned short)(desc.entry_number * 8 + 3)) : "memory");
#endif
}
