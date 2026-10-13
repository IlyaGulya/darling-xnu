#include <darling/emulation/xnu_syscall/bsd/impl/psynch/ulock_wake.h>

#include <sys/errno.h>
#include <stdbool.h>
#include <limits.h>

#include <darling/emulation/xnu_syscall/bsd/impl/psynch/ulock_wait.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

#include <darlingserver/rpc.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/linux_premigration/resources/dserver-ring.h>

// The emulation that existed before the kernel-side queue, kept as the BOOTSTRAP fallback (see
// sys_ulock_wake below).
static long
ulock_wake_futex(uint32_t operation, void* addr, uint64_t wake_value)
{
	int ret, op;

	op = operation & XNU_UL_OPCODE_MASK;
	if (op != XNU_UL_COMPARE_AND_WAIT && op != XNU_UL_UNFAIR_LOCK)
		return -EINVAL;

	int value;
	if (operation & XNU_ULF_WAKE_ALL)
		value = INT_MAX;
	else if (operation & XNU_ULF_WAKE_THREAD)
		value = INT_MAX; // incorrect
	else
		value = 1;

	ret = LINUX_SYSCALL(__NR_futex, addr, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, value);

	if (ret < 0)
		ret = errno_linux_to_bsd(ret);
	else
		ret = 0; // callers of ulock_wake expect 0 on success

	return ret;
}

long sys_ulock_wake(uint32_t operation, void* addr, uint64_t wake_value)
{
#ifdef VARIANT_DYLD
	// PRE-MIGRATION LOADER IMAGE (dyld): see sys_ulock_wait. This image's socket hook is
	// mach_driver_get_fd(), which aborts under the hard socket gate instead of returning an error, and
	// ulock has no management-plane op, so the loader takes the host futex directly. The server queue
	// remains the steady-state path for the post-migration libsystem_kernel image.
	//
	// THIS PATH IS OTHERWISE INVISIBLE, and that is the point of logging it: this wake rings the HOST
	// futex only, so it can never release a waiter parked in the SERVER queue. Bounded (per image); the
	// word address is what lets a wait and a wake be matched by hand.
	{
		static int dyld_ulock_reported = 0;
		if (dyld_ulock_reported < 16) {
			++dyld_ulock_reported;
			__simple_fprintf(2, "[ulock-dyld op=wake pid=%d tid=%d addr=%p wake=%llu]\n",
			                 (int)LINUX_SYSCALL(__NR_getpid), (int)LINUX_SYSCALL(__NR_gettid),
			                 addr, (unsigned long long)wake_value);
		}
	}
	return ulock_wake_futex(operation, addr, wake_value);
#else
	// dar-lf4b: a fork child must not use its parent's inherited lane state; see sys_ulock_wait. Until the
	// child has its own lane, take the host futex instead of entering the ring/plane path.
	if (__dserver_ring_postfork_child_pending())
	{
		return ulock_wake_futex(operation, addr, wake_value);
	}

	uint32_t retval = 0;
	// DIAGNOSTIC (bounded): every ulock wake RPC with its WORD ADDRESS and thread. A wake that never
	// appears here is a wake the server never received, whatever the lock layer decided.
	{
		static int ulk_rpc_reported = 0;
		if (ulk_rpc_reported < 256) {
			++ulk_rpc_reported;
			__simple_fprintf(2, "[ulk rpc=wake tid=%d op=0x%x addr=%p wake=%llu]\n",
			                 (int)LINUX_SYSCALL(__NR_gettid), (unsigned)operation, addr,
			                 (unsigned long long)wake_value);
		}
	}
	int ret = dserver_rpc_ulock_wake(operation, (uint64_t)(uintptr_t)addr, wake_value, &retval);

	if (ret == -LINUX_EINTR)
	{
		return -EINTR;
	}

	if (ret < 0)
	{
		// Same bootstrap reasoning as sys_ulock_wait: the server is not reachable in every phase, and a
		// transport failure must not abort the guest. Fall back to the host futex; it is the degraded
		// path, and the queue in the server remains the primary one.
		//
		// dar-lf4b diagnostic (bounded): this is the one path where a wake does NOT reach the server, so
		// a waiter parked in the server-side queue cannot be released by this call. If it fires in a
		// contended run, it is a stranded-waiter source.
		static int wake_fallback_reported = 0;
		if (wake_fallback_reported < 8) {
			++wake_fallback_reported;
			__simple_fprintf(2, "[ulock-wake-fallback] pid=%d tid=%d ret=%d\n",
				(int)LINUX_SYSCALL(__NR_getpid), (int)LINUX_SYSCALL(__NR_gettid), ret);
		}
		return ulock_wake_futex(operation, addr, wake_value);
	}

	if (ret == 0)
	{
		/*
		 * ALSO RING THE HOST FUTEX, BECAUSE A WAIT MAY HAVE PARKED THERE INSTEAD.
		 *
		 * The pair is undecided at wait time: sys_ulock_wait parks on the server queue when the RPC
		 * reaches the server and on the host futex when it does not (transport failure), and this call
		 * has no way to know which of the two a given word used. A wake that only rings the server
		 * queue therefore leaves a fallback waiter parked forever -- the measured stranded waiter:
		 * `ld` hung with its main thread in futex_wait_queue (Linux syscall 202) on a word holding 29,
		 * while the wake for that word took the server path and reported success, and the run never
		 * finished.
		 *
		 * A futex wake is safe here in exactly the way a lost wake is not: it is matched on the address
		 * and the wait count, it is a no-op when nobody is parked on that address, and every ulock wait
		 * in the tree is a re-check loop, so a wake a partially-parked word did not need costs one
		 * futex syscall and wakes nothing incorrectly. The server queue stays the primary path; this
		 * call only makes the fallback queue reachable by a wake that did reach the server.
		 */
		(void)ulock_wake_futex(operation, addr, wake_value);

		// On success ulock_wake returns 0; with ULF_NO_ERRNO an error is
		// instead reported as a raw negated errno in *retval (as in
		// ulock_wait).
		return (int32_t)retval;
	}

	// A genuine errno (EINVAL, ENOENT, ESRCH, ...). Return the negated BSD
	// errno so the generated syscall wrapper routes it through cerror.
	return -ret;
#endif
}
