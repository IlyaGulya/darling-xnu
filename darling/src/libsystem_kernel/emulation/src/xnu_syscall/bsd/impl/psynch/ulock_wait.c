#include <darling/emulation/xnu_syscall/bsd/impl/psynch/ulock_wait.h>

#include <sys/errno.h>
#include <stdbool.h>
#include <stddef.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

#include <darlingserver/rpc.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/linux_premigration/resources/dserver-ring.h>

struct timespec
{
	long tv_sec;
	long tv_nsec;
};

// The emulation that existed before the kernel-side queue, kept as the BOOTSTRAP fallback (see
// sys_ulock_wait below). timeout is in us.
static long
ulock_wait_futex(uint32_t operation, void* addr, uint64_t value, uint32_t timeout)
{
	int ret, op;
	struct timespec ts;

	if (timeout > 0)
	{
		ts.tv_sec = timeout / (1000*1000);
		ts.tv_nsec = (timeout % (1000*1000)) * 1000;
	}

	op = operation & XNU_UL_OPCODE_MASK;
	if (op != XNU_UL_COMPARE_AND_WAIT && op != XNU_UL_UNFAIR_LOCK)
		return -EINVAL;

	// Retry on EINTR instead of returning it: under a fork/exec signal storm futex(FUTEX_WAIT) is woken
	// early with -EINTR while a thread holds e.g. the malloc magazine os_unfair_lock, and the caller's
	// slow path treats some errno values as lock corruption.
	do {
		ret = LINUX_SYSCALL(__NR_futex, addr, FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
			value, (timeout != 0) ? &ts : NULL);
	} while (ret == -LINUX_EINTR && timeout == 0);

	// futex(FUTEX_WAIT) cannot report how many threads are still waiting, so report the conservative
	// "someone may be waiting", which keeps the caller on the slow path.
	if (ret == 0 || ret == -LINUX_EAGAIN)
		ret = 1;

	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}

// timeout is in us
long sys_ulock_wait(uint32_t operation, void* addr, uint64_t value, uint32_t timeout)
{
#ifdef VARIANT_DYLD
	// PRE-MIGRATION LOADER IMAGE (dyld): the process has not been migrated into the Darling runtime
	// yet, so there is no published ring lane and the per-thread datagram socket is retired. In this
	// image `dserver_rpc_hooks_get_socket()` is `mach_driver_get_fd()`, which does not RETURN a
	// transport failure -- under the hard socket gate it prints `[rpc-socket-DENIED ... image=dyld]`
	// and __simple_abort()s the process, so a caller-side fallback can never run. Unlike
	// pthread_canceled/pthread_kill/thread_self_trap, ulock has no management-plane op to move to, so
	// the loader decides the phase LOCALLY and takes the host futex directly. The server queue remains
	// the steady-state path for the post-migration libsystem_kernel image (the #else branch).
	//
	// THIS PATH IS OTHERWISE INVISIBLE, and that matters: a wait here parks on the HOST futex while the
	// post-migration image parks in the SERVER queue, so a wait and its paired wake can land on different
	// queues and strand. Bounded (per image) so a contended run cannot flood; the word address is what
	// lets a wait and a wake be matched by hand.
	{
		static int dyld_ulock_reported = 0;
		if (dyld_ulock_reported < 16) {
			++dyld_ulock_reported;
			__simple_fprintf(2, "[ulock-dyld op=wait pid=%d tid=%d addr=%p value=%llu]\n",
			                 (int)LINUX_SYSCALL(__NR_getpid), (int)LINUX_SYSCALL(__NR_gettid),
			                 addr, (unsigned long long)value);
		}
	}
	return ulock_wait_futex(operation, addr, value, timeout);
#else
	// dar-lf4b: a fork child must not drive the server-side ulock queue from its inherited lane state.
	// Its lock words are COW-private copies, so the parent's unlock can never release it through any
	// transport; blocking is the whole requirement (Darwin blocks too). A fork child therefore takes the
	// host futex for the ulock family -- the pre-queue emulation behaviour -- while every other RPC still
	// uses the child's own lane. See __dserver_ring_postfork_child_pending().
	if (__dserver_ring_postfork_child_pending())
	{
		// One line per fork child: the decision is otherwise invisible, and it is what makes a child
		// block instead of trapping on its first queue call.
		static int fork_child_reported = 0;
		if (!fork_child_reported) {
			fork_child_reported = 1;
			__simple_fprintf(2, "[ulock-forkchild] pid=%d tid=%d: fork child takes the host futex for ulock\n",
				(int)LINUX_SYSCALL(__NR_getpid), (int)LINUX_SYSCALL(__NR_gettid));
		}
		return ulock_wait_futex(operation, addr, value, timeout);
	}

	uint32_t retval = 0;
	// DIAGNOSTIC (bounded): every ulock RPC with its WORD ADDRESS and thread, so it can be matched
	// against the server's ledger points and against the word values the lock layer prints.
	{
		static int ulk_rpc_reported = 0;
		if (ulk_rpc_reported < 256) {
			++ulk_rpc_reported;
			__simple_fprintf(2, "[ulk rpc=wait tid=%d op=0x%x addr=%p value=%llu timeout=%u]\n",
			                 (int)LINUX_SYSCALL(__NR_gettid), (unsigned)operation, addr,
			                 (unsigned long long)value, (unsigned)timeout);
		}
	}
	int ret = dserver_rpc_ulock_wait(operation, (uint64_t)(uintptr_t)addr, value, timeout, &retval);

	if (ret == -LINUX_EINTR)
	{
		// The guest thread received a signal while (or before) issuing the
		// call. Darwin's ulock_wait is a THREAD_ABORTSAFE wait and reports the
		// interruption as EINTR (or as a raw -EINTR for ULF_NO_ERRNO), so the
		// caller gets exactly that; the retry is the caller's decision.
		return -EINTR;
	}

	if (ret < 0)
	{
		// The queue lives in the server, but the server is not reachable in every phase: the very early
		// loader has no published ring lane, and any transport failure would otherwise reach the abort
		// below. Turning a bootstrap detail into a dead process is not acceptable, so fall back to the
		// host futex this emulation used before the queue existed. The fallback is conservative in the
		// same way the old code was (it reports 1 instead of the remaining depth), so the lock above it
		// stays on the slow path, and it is only ever the degraded path.
		return ulock_wait_futex(operation, addr, value, timeout);
	}

	if (ret == 0)
	{
		// On success Darwin's ulock_wait reports the number of waiters still
		// queued in *retval (0 for the waiter that empties the queue). With
		// ULF_NO_ERRNO the kernel returns a wait error as a raw negated errno
		// in *retval -- preserving that raw-negated-errno shape here is what
		// os_unfair_lock's `switch (-ret)` slow path relies on.
		//
		// dar-gwn.6: os_unfair_lock passes ULF_NO_ERRNO and treats only
		// EINTR/EFAULT/EOWNERDEAD as non-fatal; anything else (including a
		// cerror'd -1) falls into _os_unfair_lock_corruption_abort -> ud2.
		// Because the negated errno now travels in *retval, it never passes
		// through cerror and reaches the caller intact.
		return (int32_t)retval;
	}

	// A genuine errno (EINVAL, ETIMEDOUT, ...). Return the negated BSD errno so
	// the generated syscall wrapper routes it through cerror.
	return -ret;
#endif
}
