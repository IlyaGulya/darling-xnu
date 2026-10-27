#include <darling/emulation/xnu_syscall/bsd/impl/xattr/getxattr.h>

#include <sys/errno.h>
#include <string.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/xattr_names.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

long sys_getxattr(const char* path, const char* name, char* value,
		unsigned long size, unsigned int pos, int options)
{
	int ret;
	char linux_name[XATTR_LINUX_NAME_MAX];

	if (!name)
		return -EFAULT;
	if (options & ~XATTR_GUEST_NOFOLLOW)
		return -EINVAL;

	if (pos != 0)
		return -ERANGE;

	if (xattr_linux_name(name, linux_name, sizeof(linux_name)) != 0)
		return -ENAMETOOLONG;

#ifdef EUNION
	// E-UNION marker isolation: the union's overlay-private markers (user.union.*)
	// must be invisible to the guest -- a getxattr of one returns ENOATTR exactly
	// as if the attribute did not exist, so the guest cannot probe the union's
	// internal whiteout/opaque bookkeeping.
	if (vchroot_xattr_is_marker(linux_name))
		return -ENOATTR;
#endif

	struct vchroot_expand_args vc;
	vc.flags = (options & XATTR_GUEST_NOFOLLOW) ? 0 : VCHROOT_FOLLOW;
	vc.dfd = get_perthread_wd();

	if (!path)
		return -EFAULT;
	if (strlen(path) >= sizeof(vc.path))
		return -ENAMETOOLONG;

	strcpy(vc.path, path);
	ret = vchroot_expand(&vc);

	if (ret < 0)
		return errno_linux_to_bsd(ret);

	/* Expansion has already applied guest final-follow policy. */
	ret = LINUX_SYSCALL(__NR_lgetxattr, vc.path, linux_name, value, size);

	return xattr_native_result(ret);
}
