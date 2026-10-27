#include <darling/emulation/xnu_syscall/bsd/impl/xattr/removexattr.h>

#include <sys/errno.h>
#include <string.h>
#include <sys/stat.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/xattr_names.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

#ifdef EUNION
static long xattr_remove_pinned_symlink(int pin_fd, const char* linux_name)
{
	char authority[64];
	__simple_sprintf(authority, "/proc/self/fd/%d", pin_fd);
	long result = LINUX_SYSCALL(__NR_removexattr, authority, linux_name);
	if (result != -LINUX_EPERM || strncmp(linux_name, "user.", 5) != 0)
		return result;

	/*
	 * Linux v6.8 fs/xattr.c rejects user.* symlink writes before looking up
	 * the attribute; a native read instead reports ENODATA. Darwin supports
	 * symlink xattrs (bsd/sys/xattr.h) and returns ENOATTR for absence.
	 *
	 * Authorization must still be proved on this retained inode:
	 * faccessat2 with AT_EACCESS invokes inode_permission using current fs
	 * credentials, checking immutable/unmapped ownership, DAC and security
	 * permissions (Linux v6.8 fs/open.c:do_faccessat, fs/namei.c).
	 * Empty-path lookup does not follow the symlink's target.
	 *
	 * Linux may_write_xattr also rejects append-only inodes, but that is
	 * NOT a Darwin xattr authorization denial: vn_removexattr requests only
	 * WRITE_EXTATTRIBUTES (bsd/vfs/vfs_xattr.c:299), which is explicitly
	 * append-allowed in vfs_subr.c:8685-8693; vnode_immutable:7818-7824
	 * consequently excludes APPEND while retaining IMMUTABLE protection.
	 * No filesystem/attribute-mask inference or metadata probe is needed.
	 *
	 * Unknown, unsupported or denied proof preserves the original EPERM.
	 */
	struct linux_stat st;
#ifdef __NR_fstat64
	long status = LINUX_SYSCALL(__NR_fstat64, pin_fd, &st);
#else
	long status = LINUX_SYSCALL(__NR_fstat, pin_fd, &st);
#endif
	if (status < 0 || !S_ISLNK(st.st_mode))
		return result;
	status = LINUX_SYSCALL(__NR_faccessat2, pin_fd, "", 2 /* W_OK */,
		LINUX_AT_EMPTY_PATH | LINUX_AT_EACCESS);
	if (status != 0)
		return result;
	status = LINUX_SYSCALL(__NR_getxattr, authority, linux_name, NULL, 0);
	return status == -LINUX_ENODATA ? status : result;
}
#endif

long sys_removexattr(const char* path, const char* name, int options)
{
	long ret;
	char linux_name[XATTR_LINUX_NAME_MAX];
	struct vchroot_expand_args vc;

	if (!name || !path)
		return -EFAULT;
	if (options & ~XATTR_GUEST_NOFOLLOW)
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
			ret = LINUX_SYSCALL(__NR_fremovexattr, tx.target_fd, linux_name);
		else if (tx.pin_fd >= 0 && S_ISLNK(tx.mode))
			ret = xattr_remove_pinned_symlink(tx.pin_fd, linux_name);
		else if (tx.flags & EUNION_MUTATION_PINNED_PATH)
			/* Follow only the retained procfs inode, not a guest symlink. */
			ret = LINUX_SYSCALL(__NR_removexattr, vc.path, linux_name);
		else
			ret = LINUX_SYSCALL(__NR_lremovexattr, vc.path, linux_name);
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
	ret = LINUX_SYSCALL(__NR_lremovexattr, vc.path, linux_name);
#endif
	return xattr_native_result(ret);
}
