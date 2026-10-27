#include <darling/emulation/xnu_syscall/bsd/impl/unistd/dup2.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <sys/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/fcntl/fcntl.h>
#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/common/guarded/table.h>
#ifdef EUNION
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#endif

extern void kqueue_dup(int oldfd, int newfd) WEAK_IMPORT;

long sys_dup2(int fd_from, int fd_to)
{
	int ret;

	if (guard_table_check(fd_to, guard_flag_prevent_close)
			|| guard_table_check(fd_from, guard_flag_prevent_close))
		return -EBADF;
#ifdef EUNION
	struct eunion_fd_duplicate duplicate = {0};
	ret = vchroot_fd_duplicate_prepare(&duplicate, fd_from, fd_to);
	if (ret < 0) return errno_linux_to_bsd(ret);
#endif

	#if defined(__NR_dup2)
		ret = LINUX_SYSCALL2(__NR_dup2, fd_from, fd_to);
	#else		
		// It's not clear if 0 is offically a valid flag argument.
		// But we don't really have a choice.
		ret = LINUX_SYSCALL(__NR_dup3, fd_from, fd_to, 0);

		if (ret == -LINUX_EINVAL && fd_from == fd_to) {
#ifdef __NR_fcntl64
			ret = LINUX_SYSCALL(__NR_fcntl64, fd_from, LINUX_F_GETFD, 0);
#else
			ret = LINUX_SYSCALL(__NR_fcntl, fd_from, LINUX_F_GETFD, 0);
#endif
			if (ret >= 0)
				ret = fd_to;
		}
	#endif
#ifdef EUNION
	vchroot_fd_duplicate_finish(&duplicate, ret);
#endif
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);
	else if (fd_from != fd_to) {
		if (kqueue_dup)
			kqueue_dup(fd_from, fd_to);
	}

	return ret;
}
