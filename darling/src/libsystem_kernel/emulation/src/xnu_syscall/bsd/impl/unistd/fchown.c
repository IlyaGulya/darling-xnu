#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchown.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>

long sys_fchown(int fd, int uid, int gid)
{
	int ret;
	int wfd = fd;
#ifdef EUNION
	struct eunion_fd_mutation mutation = {0};
	ret = vchroot_fd_mutation_prepare(&mutation, fd, EUNION_INTENT_METADATA_WRITE, &wfd);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
#endif

#ifdef __NR_fchown32
	ret = LINUX_SYSCALL3(__NR_fchown32, wfd, uid, gid);
#else
	ret = LINUX_SYSCALL3(__NR_fchown, wfd, uid, gid);
#endif
#ifdef EUNION
	int finished = vchroot_fd_mutation_finish(&mutation, ret);
	if (finished < 0)
		ret = finished;
#endif
	return ret < 0 ? errno_linux_to_bsd(ret) : ret;
}
