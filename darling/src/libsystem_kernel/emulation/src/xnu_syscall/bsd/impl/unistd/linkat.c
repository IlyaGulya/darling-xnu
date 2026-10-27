#include <sys/errno.h>
#include <string.h>

#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/link.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>


long sys_linkat(int fd, const char* path, int fdlink, const char* link, int flag)
{
	if (!path || !link)
		return -EFAULT;
	if (flag & ~BSD_AT_SYMLINK_FOLLOW)
		return -EINVAL;
	struct vchroot_expand_args source, destination;
	size_t length = strnlen(path, sizeof(source.path));
	size_t link_length = strnlen(link, sizeof(destination.path));
	if (length == sizeof(source.path) || link_length == sizeof(destination.path))
		return -ENAMETOOLONG;
	memcpy(source.path, path, length + 1);
	memcpy(destination.path, link, link_length + 1);
	source.flags = (flag & BSD_AT_SYMLINK_FOLLOW) ? VCHROOT_FOLLOW : 0;
	source.dfd = atfd(fd);
	destination.flags = 0;
	destination.dfd = atfd(fdlink);
	int ret;
#ifdef EUNION
	struct eunion_mutation source_mutation = {0}, destination_mutation = {0};
	enum eunion_effect source_effect, destination_effect;
	ret = vchroot_mutation_plan(&source_mutation, &source, EUNION_INTENT_LINK_SOURCE);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	ret = vchroot_mutation_plan(&destination_mutation, &destination,
		EUNION_INTENT_LINK_DESTINATION);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	source_mutation.peer = &destination_mutation;
	destination_mutation.peer = &source_mutation;
	ret = vchroot_mutation_prepare(&source_mutation, &source, &source_effect);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	ret = vchroot_mutation_prepare(&destination_mutation, &destination, &destination_effect);
	if (ret < 0) {
		int aborted = vchroot_mutation_finish(&source_mutation, ret);
		return errno_linux_to_bsd(aborted < 0 ? aborted : ret);
	}
	/* Guest following has already selected the source object. Native linking
	 * must never follow a guest-absolute symlink a second time. */
	ret = source_effect == EUNION_EFFECT_NATIVE_REQUIRED &&
		destination_effect == EUNION_EFFECT_NATIVE_REQUIRED
		? LINUX_SYSCALL(__NR_linkat, source.dfd, source.path,
			destination.dfd, destination.path, 0) : -EIO;
	int finished = vchroot_mutation_finish(&destination_mutation, ret);
	int source_finished = vchroot_mutation_finish(&source_mutation,
		finished < 0 ? finished : ret);
	if (finished < 0)
		return errno_linux_to_bsd(finished);
	if (source_finished < 0)
		return errno_linux_to_bsd(source_finished);
#else
	ret = vchroot_expand(&source);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	ret = vchroot_expand(&destination);
	if (ret < 0)
		return errno_linux_to_bsd(ret);
	ret = LINUX_SYSCALL(__NR_linkat, source.dfd, source.path,
		destination.dfd, destination.path, atflags_bsd_to_linux(flag));
#endif
	return ret < 0 ? errno_linux_to_bsd(ret) : ret;
}
