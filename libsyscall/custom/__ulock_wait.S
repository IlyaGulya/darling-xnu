#define __SYSCALL_32BIT_ARG_BYTES 16
#include "SYS.h"

#ifndef SYS_ulock_wait
#error "SYS_ulock_wait not defined. The header files libsyscall is building against do not match syscalls.master."
#endif

/*
 * See libsyscall/custom/__ulock_wake.S: the private ulock syscalls return their raw negated errno
 * instead of going through cerror. A wait is read the same way -- libplatform's lock.c treats only
 * EINTR, EFAULT and EOWNERDEAD as non-fatal and cells every other value into
 * _os_unfair_lock_corruption_abort -- so cerror's -1 ("unexpected") must not be what arrives.
 *
 * With ULF_NO_ERRNO the emulated kernel reports through the raw value, exactly as
 * bsd/kern/sys_ulock.c's munge_retval does on Darwin ("*retval = -ret; ret = 0"); this stub is
 * where that value has to survive.
 */

#if defined(__i386__) || defined(__x86_64__)

LEAF(___ulock_wait, 0)
	movl	$ SYS_ulock_wait, %eax
	call	__darling_bsd_syscall
	ret

#elif defined(__arm64__)

	.globl _raw
_raw:
	ret

MI_ENTRY_POINT(___ulock_wait)
SYSCALL_NONAME(ulock_wait, 4, raw)
ret

#endif
