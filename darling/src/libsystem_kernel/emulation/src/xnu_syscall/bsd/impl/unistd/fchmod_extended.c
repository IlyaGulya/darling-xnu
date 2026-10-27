#include <darling/emulation/xnu_syscall/bsd/impl/unistd/fchmod_extended.h>

#include <sys/types.h>
#include <sys/kauth.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>

long sys_fchmod_extended(int fd, int uid, int gid, int mode, void* xsec)
{
	int ret;

	// apparently, these are supposed to go through successfully
	if (uid == KAUTH_UID_NONE || gid == KAUTH_GID_NONE || mode == -1) {
		return 0;
	}

#ifdef EUNION
	struct eunion_fd_mutation mutation = {0};
	int wfd;
	ret = vchroot_fd_mutation_prepare(&mutation, fd, EUNION_INTENT_METADATA_WRITE, &wfd);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	ret = LINUX_SYSCALL2(__NR_fchmod, wfd, mode);
	if (ret >= 0)
		ret = LINUX_SYSCALL(__NR_fchown, wfd, uid, gid);
	int finished = vchroot_fd_mutation_finish(&mutation, ret);
	if (finished < 0)
		ret = finished;
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	return ret;
#else
	ret = LINUX_SYSCALL2(__NR_fchmod, fd, mode);
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	ret = LINUX_SYSCALL(__NR_fchown, fd, uid, gid);
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	return ret;
#endif
}
