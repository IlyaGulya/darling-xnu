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

	ret = LINUX_SYSCALL1(__NR_dup, fd);
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);
	else
	{
	#ifdef EUNION
		int state_ret = vchroot_dir_dup(fd, ret);
		if (state_ret < 0) {
			LINUX_SYSCALL1(__NR_close, ret);
			return errno_linux_to_bsd(state_ret);
		}
	#endif
		if (kqueue_dup)
			kqueue_dup(fd, ret);
	}

	return ret;
}
