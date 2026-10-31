#include <darling/emulation/xnu_syscall/bsd/impl/mman/madvise.h>

#include <sys/errno.h>

#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

long sys_madvise(void* addr, unsigned long len, int advice)
{
	int linux_advice;
	int ret;

	/* Only these Darwin advice values have an implemented Linux equivalent.
	 * Success for unsupported MADV_ZERO would falsely promise erased storage.
	 * The vendored XNU lacks it; newer Apple XNU requires VM-map checks that
	 * cannot be replaced by a successful no-op or an unchecked memset. The
	 * darlinghq/darling-next and VibeDarling implementations also lack it. */
	switch (advice) {
		case 0: /* MADV_NORMAL */
			linux_advice = 0;
			break;
		case 1: /* MADV_RANDOM */
			linux_advice = 1;
			break;
		case 2: /* MADV_SEQUENTIAL */
			linux_advice = 2;
			break;
		case 3: /* MADV_WILLNEED */
			linux_advice = 3;
			break;
		case 4: /* MADV_DONTNEED */
			linux_advice = 4;
			break;
		default:
			return -EINVAL;
	}

	ret = LINUX_SYSCALL(__NR_madvise, addr, len, linux_advice);

	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}
