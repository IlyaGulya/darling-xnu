#include <darling/emulation/xnu_syscall/bsd/impl/unistd/symlinkat.h>

#include <sys/errno.h>
#include <string.h>

#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>

long sys_symlinkat(const char* path, int fd, const char* link)
{
	int ret;
	struct vchroot_expand_args vc;

	if (!path || !link)
		return -EFAULT;
	if (strnlen(path, sizeof(vc.path)) == sizeof(vc.path))
		return -ENAMETOOLONG;
	size_t length = strnlen(link, sizeof(vc.path));
	if (length == sizeof(vc.path))
		return -ENAMETOOLONG;
	memcpy(vc.path, link, length + 1);
	vc.flags = 0;
	vc.dfd = atfd(fd);
#ifdef EUNION
	struct eunion_mutation mutation = {0};
	enum eunion_effect effect;
	ret = vchroot_mutation_plan(&mutation, &vc, EUNION_INTENT_CREATE_EXCLUSIVE);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	ret = vchroot_mutation_prepare(&mutation, &vc, &effect);
#else
	ret = vchroot_expand(&vc);
#endif
	if (ret < 0)
		return errno_linux_to_bsd(ret);

#ifdef EUNION
	if (effect == EUNION_EFFECT_NATIVE_REQUIRED)
#endif
		ret = LINUX_SYSCALL(__NR_symlinkat, path, vc.dfd, vc.path);
#ifdef EUNION
	int finished = vchroot_mutation_finish(&mutation, ret);
	if (finished < 0)
		return errno_linux_to_bsd(finished);
#endif
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}
