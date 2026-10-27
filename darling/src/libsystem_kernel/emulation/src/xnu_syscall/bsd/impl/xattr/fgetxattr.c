#include <darling/emulation/xnu_syscall/bsd/impl/xattr/fgetxattr.h>

#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xattr_names.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>

long sys_fgetxattr(int fd, const char* name, char* value,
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
	if (vchroot_xattr_is_marker(linux_name))
		return -ENOATTR;
#endif

	ret = LINUX_SYSCALL(__NR_fgetxattr, fd, linux_name, value, size);

	return xattr_native_result(ret);
}
