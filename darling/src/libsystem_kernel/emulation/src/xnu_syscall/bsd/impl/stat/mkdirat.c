#include <darling/emulation/xnu_syscall/bsd/impl/stat/mkdirat.h>

#include <sys/errno.h>
#include <string.h>

#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/other/mach/lkm.h>

long sys_mkdirat(int fd, const char* path, unsigned int mode)
{
	if (!path)
		return -EFAULT;
	struct vchroot_expand_args vc;
	size_t length = strnlen(path, sizeof(vc.path));
	if (length == sizeof(vc.path))
		return -ENAMETOOLONG;
	memcpy(vc.path, path, length + 1);
	vc.flags = 0;
	vc.dfd = atfd(fd);
	int ret;
#ifdef EUNION
	struct eunion_mutation mutation = {0};
	mutation.flags = EUNION_MUTATION_DIRECTORY;
	enum eunion_effect effect;
	ret = vchroot_mutation_plan(&mutation, &vc, EUNION_INTENT_CREATE_EXCLUSIVE);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	ret = vchroot_mutation_prepare(&mutation, &vc, &effect);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	ret = effect == EUNION_EFFECT_NATIVE_REQUIRED
		? LINUX_SYSCALL(__NR_mkdirat, vc.dfd, vc.path, mode) : 0;
	int finished = vchroot_mutation_finish(&mutation, ret);
	if (finished < 0)
		return errno_linux_to_bsd(finished);
#else
	ret = vchroot_expand(&vc);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	ret = LINUX_SYSCALL(__NR_mkdirat, vc.dfd, vc.path, mode);
#endif
	return ret < 0 ? errno_linux_to_bsd(ret) : ret;
}
