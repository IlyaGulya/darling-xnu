#include <darling/emulation/xnu_syscall/bsd/impl/xattr/setxattr.h>

#include <sys/errno.h>
#include <string.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/xattr_names.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

long sys_setxattr(const char* path, const char* name, const void* value,
		unsigned long size, unsigned int pos, int options)
{
	long ret;
	char linux_name[XATTR_LINUX_NAME_MAX];
	struct vchroot_expand_args vc;
	int native_flags = xattr_linux_set_flags(options);

	if (!name || !path)
		return -EFAULT;
	if (pos != 0)
		return -ERANGE;
	if (native_flags < 0)
		return -EINVAL;
	if (xattr_linux_name(name, linux_name, sizeof(linux_name)) != 0)
		return -ENAMETOOLONG;
#ifdef EUNION
	if (vchroot_xattr_is_marker(linux_name))
		return -EPERM;
#endif
	if (strlen(path) >= sizeof(vc.path))
		return -ENAMETOOLONG;
	vc.flags = (options & XATTR_GUEST_NOFOLLOW) ? 0 : VCHROOT_FOLLOW;
	vc.dfd = get_perthread_wd();
	strcpy(vc.path, path);

#ifdef EUNION
	struct eunion_mutation tx = {0};
	enum eunion_effect effect;
	ret = vchroot_mutation_plan(&tx, &vc, EUNION_INTENT_METADATA_WRITE);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	ret = vchroot_mutation_prepare(&tx, &vc, &effect);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	if (effect == EUNION_EFFECT_NATIVE_REQUIRED)
	{
		if (tx.target_fd >= 0)
			ret = LINUX_SYSCALL(__NR_fsetxattr, tx.target_fd, linux_name, value, size, native_flags);
		else if (tx.flags & EUNION_MUTATION_PINNED_PATH)
			/* Follow only the retained procfs inode, not a guest symlink. */
			ret = LINUX_SYSCALL(__NR_setxattr, vc.path, linux_name, value, size, native_flags);
		else
			ret = LINUX_SYSCALL(__NR_lsetxattr, vc.path, linux_name, value, size, native_flags);
	}
	else
		ret = effect == EUNION_EFFECT_COMPLETE ? 0 : -EIO;
	int finished = vchroot_mutation_finish(&tx, ret);
	if (finished < 0)
		ret = finished;
#else
	ret = vchroot_expand(&vc);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	ret = LINUX_SYSCALL(__NR_lsetxattr, vc.path, linux_name, value, size, native_flags);
#endif
	return xattr_native_result(ret);
}
