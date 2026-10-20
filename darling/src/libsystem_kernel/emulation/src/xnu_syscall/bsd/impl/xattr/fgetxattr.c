#include <darling/emulation/xnu_syscall/bsd/impl/xattr/fgetxattr.h>

#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xattr_names.h>

long sys_fgetxattr(int fd, const char* name, char* value,
		unsigned long size, unsigned int pos, int options)
{
	int ret;
	char linux_name[XATTR_LINUX_NAME_MAX];
	
	if (pos != 0)
		return -ERANGE;

	if (xattr_linux_name(name, linux_name, sizeof(linux_name)) != 0)
		return -ENAMETOOLONG;

	ret = LINUX_SYSCALL(__NR_fgetxattr, fd, linux_name, value, size);

	if (ret < 0)
		return errno_linux_to_bsd(ret);

	return ret;
}
