#include <darling/emulation/xnu_syscall/bsd/impl/unistd/chmod_extended.h>

#include <sys/errno.h>
#include <string.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>

long sys_chmod_extended(const char* path, int uid, int gid, int mode, void* xsec)
{
	int ret;

	struct vchroot_expand_args vc;
	vc.flags = VCHROOT_FOLLOW;
	vc.dfd = get_perthread_wd();

	if (!path)
		return -EFAULT;

	size_t length = strnlen(path, sizeof(vc.path));
	if (length == sizeof(vc.path))
		return -ENAMETOOLONG;
	memcpy(vc.path, path, length + 1);
#ifdef EUNION
	struct eunion_mutation mutation = {0};
	enum eunion_effect effect;
	ret = vchroot_mutation_plan(&mutation, &vc, EUNION_INTENT_METADATA_WRITE);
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
		ret = LINUX_SYSCALL(__NR_fchmod, mutation.target_fd, mode);
		if (ret == 0)
			ret = LINUX_SYSCALL(__NR_fchown, mutation.target_fd, uid, gid);
	}
	else
#endif
	{
#if defined(__NR_chmod)
		ret = LINUX_SYSCALL(__NR_chmod, vc.path, mode);
#else
		ret = LINUX_SYSCALL(__NR_fchmodat, vc.dfd, vc.path, mode, 0);
#endif
		if (ret == 0)
		{
#if defined(__NR_chown)
			ret = LINUX_SYSCALL(__NR_chown, vc.path, uid, gid);
#else
			ret = LINUX_SYSCALL(__NR_fchownat, vc.dfd, vc.path, uid, gid, 0);
#endif
		}
	}
#ifdef EUNION
	int finished = vchroot_mutation_finish(&mutation, ret);
	if (finished < 0)
		return errno_linux_to_bsd(finished);
#endif
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	return ret;
}
