#include <darling/emulation/xnu_syscall/bsd/impl/time/utimes.h>

#include <sys/errno.h>
#include <string.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>

long sys_utimes(const char* path, struct bsd_timeval* tv)
{
	int ret;
	struct { long sec, nsec; } times[2];
	if (tv) {
		if (tv[0].tv_usec < 0 || tv[0].tv_usec >= 1000000 ||
			tv[1].tv_usec < 0 || tv[1].tv_usec >= 1000000)
			return -EINVAL;
		times[0].sec = tv[0].tv_sec;
		times[0].nsec = tv[0].tv_usec * 1000;
		times[1].sec = tv[1].tv_sec;
		times[1].nsec = tv[1].tv_usec * 1000;
	}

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
	ret = 0;
	if (effect == EUNION_EFFECT_NATIVE_REQUIRED)
		ret = mutation.target_fd >= 0
			? LINUX_SYSCALL(__NR_utimensat, mutation.target_fd, 0, (tv ? times : 0), 0)
			: LINUX_SYSCALL(__NR_utimensat, vc.dfd, vc.path, (tv ? times : 0),
				((mutation.flags & EUNION_MUTATION_PINNED_PATH) ? 0 : LINUX_AT_SYMLINK_NOFOLLOW));
	int finished = vchroot_mutation_finish(&mutation, ret);
	if (finished < 0)
		return errno_linux_to_bsd(finished);
#else
	ret = LINUX_SYSCALL(__NR_utimensat, vc.dfd, vc.path, (tv ? times : 0), 0);
#endif
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}
