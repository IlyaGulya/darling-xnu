#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchmod.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>

long sys_fchmod(int fd, int mode)
{
	int ret;

#ifdef EUNION
	struct eunion_fd_mutation mutation = {0};
	int effect_fd;
	ret = vchroot_fd_mutation_prepare(&mutation, fd, EUNION_INTENT_METADATA_WRITE, &effect_fd);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	ret = LINUX_SYSCALL2(__NR_fchmod, effect_fd, mode);
	int finished = vchroot_fd_mutation_finish(&mutation, ret);
	if (finished < 0)
		ret = finished;
#else
	ret = LINUX_SYSCALL2(__NR_fchmod, fd, mode);
#endif
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}
