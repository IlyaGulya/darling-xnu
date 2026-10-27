#include <darling/emulation/xnu_syscall/bsd/impl/xattr/fsetxattr.h>

#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/xattr_names.h>

long sys_fsetxattr(int fd, const char* name, const void* value,
		unsigned long size, unsigned int pos, int options)
{
	long ret;
	char linux_name[XATTR_LINUX_NAME_MAX];
	int native_flags = xattr_linux_set_flags(options);

	if (!name)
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
	struct eunion_fd_mutation tx = {0};
	int effect_fd;
	ret = vchroot_fd_mutation_prepare(&tx, fd, EUNION_INTENT_METADATA_WRITE, &effect_fd);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	ret = LINUX_SYSCALL(__NR_fsetxattr, effect_fd, linux_name, value, size, native_flags);
	int finished = vchroot_fd_mutation_finish(&tx, ret);
	if (finished < 0)
		ret = finished;
#else
	ret = LINUX_SYSCALL(__NR_fsetxattr, fd, linux_name, value, size, native_flags);
#endif
	return xattr_native_result(ret);
}
