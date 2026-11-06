#define _DARWIN_NO_64_BIT_INODE
#include <sys/stat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstat.h>

#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <linux_premigration/image_device.h>

long sys_fstat(int fd, struct stat* stat)
{
	int ret;
	struct linux_stat lstat;

#ifdef __NR_fstat64
	ret = LINUX_SYSCALL(__NR_fstat64, fd, &lstat);
#else
	ret = LINUX_SYSCALL(__NR_fstat, fd, &lstat);
#endif

	if (ret < 0)
		return errno_linux_to_bsd(ret);

	image_device_stat_fd(fd, &lstat);
	IMAGE_DEVICE_STAT_COPYOUT(&lstat, stat, struct stat, stat_linux_to_bsd);
	stat_linux_to_bsd(&lstat, stat);

	return 0;
}

long sys_fstat64(int fd, struct stat64* stat)
{
	int ret;
	struct linux_stat lstat;

#ifdef __NR_fstat64
	ret = LINUX_SYSCALL(__NR_fstat64, fd, &lstat);
#else
	ret = LINUX_SYSCALL(__NR_fstat, fd, &lstat);
#endif

	if (ret < 0)
		return errno_linux_to_bsd(ret);

	image_device_stat_fd(fd, &lstat);
	IMAGE_DEVICE_STAT_COPYOUT(&lstat, stat, struct stat64, stat_linux_to_bsd64);
	stat_linux_to_bsd64(&lstat, stat);

	return 0;
}
