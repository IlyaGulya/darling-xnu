#include <darling/emulation/xnu_syscall/bsd/impl/xattr/listxattr.h>

#include <sys/errno.h>
#include <string.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/xattr_names.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>

long sys_listxattr(const char* path, char* namebuf, unsigned long size, int options)
{
	struct vchroot_expand_args vc;
	long ret;

	if (!path || (size != 0 && !namebuf))
		return -EFAULT;
	if (options & ~XATTR_GUEST_NOFOLLOW)
		return -EINVAL;
	if (strlen(path) >= sizeof(vc.path))
		return -ENAMETOOLONG;
	vc.flags = (options & XATTR_GUEST_NOFOLLOW) ? 0 : VCHROOT_FOLLOW;
	vc.dfd = get_perthread_wd();
	strcpy(vc.path, path);
	ret = vchroot_expand(&vc);
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	/* Resolve once; never follow a host replacement after guest resolution. */
	ret = LINUX_SYSCALL(__NR_llistxattr, vc.path, NULL, 0);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	if (ret == 0)
		return 0;
	/* Linux limits the aggregate native listing to 64 KiB. */
	if (ret > 65536)
		return -E2BIG;
	size_t capacity = (size_t)ret;
	char* native = size >= capacity ? namebuf : __builtin_alloca(capacity);
	ret = LINUX_SYSCALL(__NR_llistxattr, vc.path, native, capacity);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	ret = xattr_guest_list(native, (size_t)ret, namebuf, size);
	if (ret == -1)
		return -ERANGE;
	if (ret == -2)
		return -EIO;
	return ret;
}
