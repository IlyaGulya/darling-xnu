#define __SYSCALL_32BIT_ARG_BYTES 16
#include "SYS.h"

#ifndef SYS_ulock_wake
#error "SYS_ulock_wake not defined. The header files libsyscall is building against do not match syscalls.master."
#endif

/*
 * THE PRIVATE __ulock_wake MUST NOT ROUTE A FAILING CALL THROUGH cerror.
 *
 * Its consumers read the RAW negated errno in the return value and tolerate only a small set of
 * values. Darwin's own code is explicit about the set:
 *
 *   libplatform/src/os/lock.c        switch (-ret) { case EINTR: continue; case ENOENT: break;
 *                                    default: ud2 }              -- "ulock_wake failure"
 *   libdispatch/src/shims/lock.c     if (rc != 0 && rc != -ENOENT) DISPATCH_INTERNAL_CRASH
 *   libpthread/src/pthread_dependency.c  PTHREAD_INTERNAL_CRASH(-ret, "__ulock_wake() failed")
 *
 * cerror rewrites every small negative result into -1 with errno set, so each of those switches
 * classifies a perfectly ordinary ENOENT as an unexpected value and kills the process. MEASURED:
 * a real Xcode `ld` under Darling died with SIGILL in __os_unfair_lock_unlock_slow at the
 * `default:` arm of that switch, and the core dump recorded the saved return value as -1 while a
 * bounded probe in the emulation showed that same call producing -ENOENT.
 *
 * The contract that makes cerror harmless on Darwin is visible in this tree's kernel source:
 * bsd/kern/sys_ulock.c, munge_retval, "(flags & ULF_NO_ERRNO) && (ret != 0)" stores -ret into
 * *retval and returns 0 to the caller, so the stub's return value never carries the error there.
 * Darling's emulation delivers that value in the return instead, which is why the stub must hand
 * it back unchanged. Only the return channel differs; the value is the kernel's own.
 *
 * The public `ulock_wake` symbol, which takes errno, does not exist in this fork (syscalls.master
 * marks these NO_SYSCALL_STUB), so nothing depends on the cerror form.
 */

#if defined(__i386__) || defined(__x86_64__)

LEAF(___ulock_wake, 0)
	movl	$ SYS_ulock_wake, %eax
	call	__darling_bsd_syscall
	ret

#elif defined(__arm64__)

/*
 * Same contract on arm64: return the emulated value unchanged. `raw` is the local target below,
 * the moral equivalent of cerror without the errno rewrite.
 */
	.globl _raw
_raw:
	ret

MI_ENTRY_POINT(___ulock_wake)
SYSCALL_NONAME(ulock_wake, 3, raw)
ret

#endif
