#include <darling/emulation/xnu_syscall/bsd/impl/unistd/renameat.h>

#include <sys/errno.h>
#include <string.h>

#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>

long sys_renameat(int oldfd, const char* oldpath, int newfd, const char* newpath)
{
	if (!oldpath || !newpath) return -EFAULT;
	struct vchroot_expand_args source = { .dfd = atfd(oldfd), .flags = 0 };
	struct vchroot_expand_args destination = { .dfd = atfd(newfd), .flags = 0 };
	if (strlen(oldpath) >= sizeof(source.path) || strlen(newpath) >= sizeof(destination.path))
		return -ENAMETOOLONG;
	strcpy(source.path, oldpath);
	strcpy(destination.path, newpath);
#ifdef EUNION
	struct eunion_mutation from = {0}, to = {0};
	enum eunion_effect source_effect, destination_effect;
	int status = vchroot_mutation_plan(&from, &source, EUNION_INTENT_RENAME_SOURCE);
	if (status < 0) return errno_linux_to_bsd(status);
	status = vchroot_mutation_plan(&to, &destination, EUNION_INTENT_RENAME_DESTINATION);
	if (status < 0) return errno_linux_to_bsd(status);
	from.peer = &to; to.peer = &from;
	status = vchroot_mutation_prepare(&from, &source, &source_effect);
	if (status < 0) return errno_linux_to_bsd(status);
	status = vchroot_mutation_prepare(&to, &destination, &destination_effect);
	if (status < 0) {
		int cleanup = vchroot_mutation_finish(&from, status);
		return errno_linux_to_bsd(cleanup < 0 ? cleanup : status);
	}
	long result;
	if (source_effect != destination_effect) result = -LINUX_EINVAL;
	else if (source_effect == EUNION_EFFECT_COMPLETE) result = 0;
	else result = LINUX_SYSCALL(__NR_renameat, source.dfd, source.path, destination.dfd, destination.path);
	int target_status = vchroot_mutation_finish(&to, result);
	int source_status = vchroot_mutation_finish(&from, target_status < 0 ? target_status : result);
	if (target_status < 0) return errno_linux_to_bsd(target_status);
	if (source_status < 0) return errno_linux_to_bsd(source_status);
#else
	int status = vchroot_expand(&source);
	if (status < 0) return errno_linux_to_bsd(status);
	status = vchroot_expand(&destination);
	if (status < 0) return errno_linux_to_bsd(status);
	long result = LINUX_SYSCALL(__NR_renameat, source.dfd, source.path, destination.dfd, destination.path);
#endif
	return result < 0 ? errno_linux_to_bsd(result) : result;
}
