#include <darling/emulation/xnu_syscall/bsd/impl/unistd/dup.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <sys/errno.h>
#include <darling/emulation/common/guarded/table.h>
#ifdef EUNION
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#endif

void WEAK_IMPORT kqueue_dup(int oldfd, int newfd);

long sys_dup(int fd)
{
	int ret;
	if (guard_table_check(fd, guard_flag_prevent_close))
		return -EBADF;
#ifdef EUNION
	struct eunion_fd_duplicate duplicate = {0};
	ret = vchroot_fd_duplicate_prepare(&duplicate, fd, -1);
	if (ret < 0) return errno_linux_to_bsd(ret);
#endif

	ret = LINUX_SYSCALL1(__NR_dup, fd);
#ifdef EUNION
	vchroot_fd_duplicate_finish(&duplicate, ret);
#endif
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);
	else
	{
		if (kqueue_dup)
			kqueue_dup(fd, ret);
	}

	return ret;
}
