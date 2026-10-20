#include <darling/emulation/xnu_syscall/bsd/impl/xattr/fremovexattr.h>

#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/xattr_names.h>

long sys_fremovexattr(int fd, const char* name, int options)
{
	int ret;
	char linux_name[XATTR_LINUX_NAME_MAX];
	if (xattr_linux_name(name, linux_name, sizeof(linux_name)) != 0)
		return -ENAMETOOLONG;

#ifdef EUNION
	// E-UNION: copy up a lower-only object and remove the xattr from a fresh fd on
	// the upper copy, never the shared template.
	int wfd = vchroot_fd_for_meta_write(fd);
	if (wfd < 0)
		return errno_linux_to_bsd(wfd);
	ret = LINUX_SYSCALL(__NR_fremovexattr, wfd, linux_name);
	if (wfd != fd)
		LINUX_SYSCALL(__NR_close, wfd);
#else
	ret = LINUX_SYSCALL(__NR_fremovexattr, fd, linux_name);
#endif

	if (ret < 0)
		return errno_linux_to_bsd(ret);

	return ret;
}
