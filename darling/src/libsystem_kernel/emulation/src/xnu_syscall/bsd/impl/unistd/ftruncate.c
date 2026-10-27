#include <darling/emulation/xnu_syscall/bsd/impl/unistd/ftruncate.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>

long sys_ftruncate(int fd, long long length)
{
	int ret;
	int effect_fd = fd;

#ifdef EUNION
	struct eunion_fd_mutation mutation = {0};
	ret = vchroot_fd_mutation_prepare(&mutation, fd, EUNION_INTENT_CONTENT_WRITE, &effect_fd);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
#endif
#ifdef __NR_ftruncate64
	ret = LINUX_SYSCALL(__NR_ftruncate64, effect_fd, LL_ARG(length));
#else
	ret = LINUX_SYSCALL(__NR_ftruncate, effect_fd, LL_ARG(length));
#endif
#ifdef EUNION
	int finished = vchroot_fd_mutation_finish(&mutation, ret);
	if (finished < 0)
		ret = finished;
#endif
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}
