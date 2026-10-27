#include <darling/emulation/xnu_syscall/bsd/impl/time/futimes.h>

#include <stddef.h>
#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>


long sys_futimes(int fd, struct bsd_timeval* tv)
{
	int ret;
	/* utimensat consumes timespec, not timeval. Validate before copy-up so
	 * rejected input cannot alter the visible inode or its descriptor binding. */
	struct { long tv_sec, tv_nsec; } times[2];
	void* timestamps = NULL;
	if (tv) {
		if (tv[0].tv_usec < 0 || tv[0].tv_usec >= 1000000 ||
			tv[1].tv_usec < 0 || tv[1].tv_usec >= 1000000)
			return -EINVAL;
		times[0].tv_sec = (long)tv[0].tv_sec;
		times[0].tv_nsec = (long)tv[0].tv_usec * 1000;
		times[1].tv_sec = (long)tv[1].tv_sec;
		times[1].tv_nsec = (long)tv[1].tv_usec * 1000;
		timestamps = times;
	}

#ifdef EUNION
	struct eunion_fd_mutation mutation = {0};
	int effect_fd;
	ret = vchroot_fd_mutation_prepare(&mutation, fd, EUNION_INTENT_METADATA_WRITE, &effect_fd);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	ret = LINUX_SYSCALL(__NR_utimensat, effect_fd, NULL, timestamps, 0);
	int finished = vchroot_fd_mutation_finish(&mutation, ret);
	if (finished < 0)
		ret = finished;
#else
	ret = LINUX_SYSCALL(__NR_utimensat, fd, NULL, timestamps, 0);
#endif
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}
