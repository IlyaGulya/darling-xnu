#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchmodat.h>

#include <sys/stat.h>
#include <sys/errno.h>
#include <string.h>
#include <stdio.h>

#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/conversion/fcntl/open.h>

#ifndef LINUX_AT_EMPTY_PATH
	#define LINUX_AT_EMPTY_PATH 0x1000
#endif
#ifndef LINUX_O_PATH
	#define LINUX_O_PATH 0x200000
#endif

#ifndef __NR_fstatat64
	#define __NR_fstatat64 __NR_newfstatat
#endif

int do_linux_fchmodat(int fd, const char* path, int mode, int flag)
{
	if (flag == 0)
		return LINUX_SYSCALL(__NR_fchmodat, fd, path, mode);

	/* Pin the nofollow object before testing its type. A stat followed by a
	 * pathname chmod could otherwise follow a replacement symlink into lower. */
	int pinned = LINUX_SYSCALL(__NR_openat, fd, path,
		LINUX_O_PATH | LINUX_O_NOFOLLOW | LINUX_O_CLOEXEC, 0);
	if (pinned < 0)
		return pinned;
	struct linux_stat st;
	int ret = LINUX_SYSCALL(__NR_fstatat64, pinned, "", &st, LINUX_AT_EMPTY_PATH);
	if (ret == 0 && !S_ISLNK(st.st_mode)) {
		char authority[64];
		int length = snprintf(authority, sizeof(authority), "/proc/self/fd/%d", pinned);
		ret = length < 0 || (size_t)length >= sizeof(authority) ? -ENAMETOOLONG
			: LINUX_SYSCALL(__NR_fchmodat, LINUX_AT_FDCWD, authority, mode);
	}
	/* Linux cannot change symlink modes; preserve the existing Darwin
	 * compatibility behavior without ever following the symlink's target. */
	LINUX_SYSCALL(__NR_close, pinned);
	return ret;
}

long sys_fchmodat(int fd, const char* path, int mode, int flag)
{
	if (!path)
		return -EFAULT;
	if (flag & ~BSD_AT_SYMLINK_NOFOLLOW)
		return -EINVAL;
	struct vchroot_expand_args vc;
	size_t length = strnlen(path, sizeof(vc.path));
	if (length == sizeof(vc.path))
		return -ENAMETOOLONG;
	memcpy(vc.path, path, length + 1);
	vc.flags = (flag & BSD_AT_SYMLINK_NOFOLLOW) ? 0 : VCHROOT_FOLLOW;
	vc.dfd = atfd(fd);
	int ret;
#ifdef EUNION
	struct eunion_mutation mutation = {0};
	enum eunion_effect effect;
	ret = vchroot_mutation_plan(&mutation, &vc, EUNION_INTENT_METADATA_WRITE);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	ret = vchroot_mutation_prepare(&mutation, &vc, &effect);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	ret = 0;
	if (effect == EUNION_EFFECT_NATIVE_REQUIRED)
		ret = mutation.target_fd >= 0
			? LINUX_SYSCALL(__NR_fchmod, mutation.target_fd, mode)
			: do_linux_fchmodat(vc.dfd, vc.path, mode,
				(mutation.flags & EUNION_MUTATION_PINNED_PATH) ? 0 : LINUX_AT_SYMLINK_NOFOLLOW);
	int finished = vchroot_mutation_finish(&mutation, ret);
	if (finished < 0)
		return errno_linux_to_bsd(finished);
#else
	ret = vchroot_expand(&vc);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	ret = do_linux_fchmodat(vc.dfd, vc.path, mode, atflags_bsd_to_linux(flag));
#endif
	return ret < 0 ? errno_linux_to_bsd(ret) : ret;
}
