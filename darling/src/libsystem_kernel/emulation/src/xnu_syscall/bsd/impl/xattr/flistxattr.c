#include <darling/emulation/xnu_syscall/bsd/impl/xattr/flistxattr.h>

#include <sys/errno.h>
#include <sys/stat.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/fcntl/fcntl.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xattr_names.h>

#ifndef LINUX_O_PATH
#define LINUX_O_PATH 0x200000
#endif
#ifdef __NR_fstat64
#define XATTR_STAT_CALL __NR_fstat64
#else
#define XATTR_STAT_CALL __NR_fstat
#endif


long sys_flistxattr(int fd, char* namebuf, unsigned long size, int options)
{
	long ret;
	char procfd[64];
	int symbolic = 0;

	if (size != 0 && !namebuf)
		return -EFAULT;
	if (options & ~XATTR_GUEST_NOFOLLOW)
		return -EINVAL;
	ret = LINUX_SYSCALL(__NR_flistxattr, fd, NULL, 0);
	if (ret == -LINUX_EBADF)
	{
		/* O_SYMLINK is O_PATH|O_NOFOLLOW on Linux. A proc-fd magic
		 * lookup follows the retained inode itself, even after unlink;
		 * recovering its textual pathname would inspect a replacement. */
		long flags = LINUX_SYSCALL(__NR_fcntl, fd, LINUX_F_GETFL, 0);
		if (flags < 0)
			return errno_linux_to_bsd(flags);
		if ((flags & (LINUX_O_PATH | LINUX_O_NOFOLLOW)) !=
			(LINUX_O_PATH | LINUX_O_NOFOLLOW))
			return errno_linux_to_bsd(ret);
		struct linux_stat st;
		long status = LINUX_SYSCALL(XATTR_STAT_CALL, fd, &st);
		if (status < 0)
			return errno_linux_to_bsd(status);
		if (!S_ISLNK(st.st_mode))
			return errno_linux_to_bsd(ret);
		__simple_sprintf(procfd, "/proc/self/fd/%d", fd);
		symbolic = 1;
		ret = LINUX_SYSCALL(__NR_listxattr, procfd, NULL, 0);
	}
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	if (ret == 0)
		return 0;
	if (ret > 65536)
		return -E2BIG;
	size_t capacity = (size_t)ret;
	char* native = size >= capacity ? namebuf : __builtin_alloca(capacity);
	ret = symbolic ? LINUX_SYSCALL(__NR_listxattr, procfd, native, capacity) :
		LINUX_SYSCALL(__NR_flistxattr, fd, native, capacity);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	ret = xattr_guest_list(native, (size_t)ret, namebuf, size);
	if (ret == -1)
		return -ERANGE;
	if (ret == -2)
		return -EIO;
	return ret;
}
