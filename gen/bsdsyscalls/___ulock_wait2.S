#define __SYSCALL_32BIT_ARG_BYTES 16
#include "SYS.h"

#ifndef SYS_ulock_wait2
#error "SYS_ulock_wait2 not defined. The header files libsyscall is building against do not match syscalls.master."
#endif

/*
 * See libsyscall/custom/__ulock_wake.S: the private ulock syscalls return their raw negated errno
 * instead of going through cerror, and libplatform and libdispatch classify every value the kernel
 * can return for a wait. cerror's -1 belongs to no case in those switches.
 */

#if defined(__i386__) || defined(__x86_64__)

LEAF(___ulock_wait2, 0)
	movl	$ SYS_ulock_wait2, %eax
	call	__darling_bsd_syscall
	ret

#elif defined(__arm64__)

	.globl _raw
_raw:
	ret

MI_ENTRY_POINT(___ulock_wait2)
SYSCALL_NONAME(ulock_wait2, 5, raw)
ret

#endif
