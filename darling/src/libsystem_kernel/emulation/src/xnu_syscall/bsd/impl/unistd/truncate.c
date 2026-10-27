#include <darling/emulation/xnu_syscall/bsd/impl/unistd/truncate.h>

#include <sys/errno.h>
#include <string.h>
#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>

long sys_truncate(const char* path, long long length)
{
	int ret;
	struct vchroot_expand_args vc;

	vc.flags = VCHROOT_FOLLOW;
	vc.dfd = get_perthread_wd();

	if (!path)
		return -EFAULT;
	if (length < 0)
		return -EINVAL;

	size_t path_length = strnlen(path, sizeof(vc.path));
	if (path_length == sizeof(vc.path))
		return -ENAMETOOLONG;
	memcpy(vc.path, path, path_length + 1);
#ifdef EUNION
	struct eunion_mutation mutation = {0};
	enum eunion_effect effect;
	ret = vchroot_mutation_plan(&mutation, &vc, EUNION_INTENT_CONTENT_WRITE);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	ret = vchroot_mutation_prepare(&mutation, &vc, &effect);
#else
	ret = vchroot_expand(&vc);
#endif
	if (ret < 0)
		return errno_linux_to_bsd(ret);

#ifdef EUNION
	if (effect == EUNION_EFFECT_COMPLETE)
		ret = 0;
	else if (mutation.target_fd >= 0)
	{
#ifdef __NR_ftruncate64
		ret = LINUX_SYSCALL(__NR_ftruncate64, mutation.target_fd, LL_ARG(length));
#else
		ret = LINUX_SYSCALL(__NR_ftruncate, mutation.target_fd, LL_ARG(length));
#endif
	}
	else
#endif
	{
#ifdef __NR_truncate64
	ret = LINUX_SYSCALL(__NR_truncate64, vc.path, LL_ARG(length));
#else
	ret = LINUX_SYSCALL(__NR_truncate, vc.path, LL_ARG(length));
#endif
	}
#ifdef EUNION
	int finished = vchroot_mutation_finish(&mutation, ret);
	if (finished < 0)
		return errno_linux_to_bsd(finished);
#endif
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}
