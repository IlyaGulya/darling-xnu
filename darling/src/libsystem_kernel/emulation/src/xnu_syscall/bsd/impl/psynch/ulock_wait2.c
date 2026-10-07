#include <darling/emulation/xnu_syscall/bsd/impl/psynch/ulock_wait2.h>

#include <sys/errno.h>
#include <stdbool.h>
#include <stddef.h>

#include <darling/emulation/xnu_syscall/bsd/impl/psynch/ulock_wait.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

#include <darlingserver/rpc.h>
#include <darling/emulation/linux_premigration/resources/dserver-ring.h>

struct timespec
{
	long tv_sec;
	long tv_nsec;
};

// The emulation that existed before the kernel-side queue, kept as the BOOTSTRAP fallback (see
// sys_ulock_wait2 below). timeout is in ns (ulock_wait2 takes a 64-bit nanosecond timeout).
static long
ulock_wait2_futex(uint32_t operation, void* addr, uint64_t value, uint64_t timeout)
{
	int ret, op;
	struct timespec ts;

	if (timeout > 0)
	{
		ts.tv_sec = timeout / 1000000000ull;
		ts.tv_nsec = timeout % 1000000000ull;
	}

	op = operation & XNU_UL_OPCODE_MASK;
	if (op != XNU_UL_COMPARE_AND_WAIT && op != XNU_UL_UNFAIR_LOCK)
		return -EINVAL;

	// Retry on EINTR instead of returning it, exactly as the pre-queue emulation did.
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

// timeout is in ns (ulock_wait2 takes a 64-bit nanosecond timeout)
long sys_ulock_wait2(uint32_t operation, void* addr, uint64_t value, uint64_t timeout, uint64_t value2)
{
#ifdef VARIANT_DYLD
	// PRE-MIGRATION LOADER IMAGE (dyld): see sys_ulock_wait. There is no usable transport in this
	// phase -- no published ring lane and the per-thread socket is retired -- and the socket hook
	// (mach_driver_get_fd) aborts the process under the hard socket gate rather than returning an
	// error, so the loader takes the host futex directly. The server queue remains the steady-state
	// path for the post-migration libsystem_kernel image.
	(void)value2;
	return ulock_wait2_futex(operation, addr, value, timeout);
#else
	// dar-lf4b: a fork child must not use its parent's inherited lane state; see sys_ulock_wait. Until the
	// child has its own lane, take the host futex instead of entering the ring/plane path.
	if (__dserver_ring_postfork_child_pending())
	{
		return ulock_wait2_futex(operation, addr, value, timeout);
	}

	uint32_t retval = 0;
	int ret = dserver_rpc_ulock_wait2(operation, (uint64_t)(uintptr_t)addr, value, timeout, value2, &retval);

	if (ret == -LINUX_EINTR)
	{
		// As in sys_ulock_wait: an interrupted wait reports EINTR (or a raw
		// -EINTR for ULF_NO_ERRNO) rather than retrying internally.
		return -EINTR;
	}

	if (ret < 0)
	{
		// Same bootstrap reasoning as sys_ulock_wait: a transport failure must not abort the guest,
		// so fall back to the host futex (the degraded path). The server queue stays primary.
		return ulock_wait2_futex(operation, addr, value, timeout);
	}

	if (ret == 0)
	{
		// The remaining-queue-depth return (or a raw negated errno for
		// ULF_NO_ERRNO) travels in *retval; see sys_ulock_wait.
		return (int32_t)retval;
	}

	return -ret;
#endif
}
