#include <darling/emulation/xnu_syscall/bsd/impl/unistd/lseek.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#ifdef EUNION
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#endif

long long sys_lseek(int fd, long long offset, int whence)
{
	long long ret;
#ifdef EUNION
	if (vchroot_dir_seek(fd, offset, whence, &ret))
		return ret < 0 ? errno_linux_to_bsd(ret) : ret;
#endif

#ifdef __NR__llseek
	/* Linux i386 _llseek takes high and low words, in that order. Cast
	 * before shifting so the high word is not discarded (or shifted by
	 * the width of unsigned int). Keep the full result in roff.
	 */
	long long roff;
	ret = LINUX_SYSCALL(__NR__llseek, fd, (unsigned int)((unsigned long long)offset >> 32),
			(unsigned int)offset, &roff, whence);

	if (ret >= 0)
		ret = roff;
#else
	ret = LINUX_SYSCALL(__NR_lseek, fd, offset, whence);
#endif
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}
