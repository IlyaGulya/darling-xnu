#include <darling/emulation/xnu_syscall/bsd/impl/stat/rmdir.h>

#include <sys/errno.h>
#include <string.h>

#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/other/mach/lkm.h>

#define LINUX_AT_REMOVEDIR	0x200

long sys_rmdir(const char* path)
{
	if (!path) return -EFAULT;
	struct vchroot_expand_args args = { .dfd = get_perthread_wd(), .flags = 0 };
	if (strlen(path) >= sizeof(args.path)) return -ENAMETOOLONG;
	strcpy(args.path, path);
#ifdef EUNION
	struct eunion_mutation mutation = {0};
	enum eunion_effect effect;
	int status = vchroot_mutation_plan(&mutation, &args, EUNION_INTENT_REMOVE_DIRECTORY);
	if (status < 0) return errno_linux_to_bsd(status);
	status = vchroot_mutation_prepare(&mutation, &args, &effect);
	if (status < 0) return errno_linux_to_bsd(status);
	long result = effect == EUNION_EFFECT_NATIVE_REQUIRED
		? LINUX_SYSCALL(__NR_unlinkat, args.dfd, args.path, LINUX_AT_REMOVEDIR) : 0;
	status = vchroot_mutation_finish(&mutation, result);
	if (status < 0) return errno_linux_to_bsd(status);
#else
	int status = vchroot_expand(&args);
	if (status < 0) return errno_linux_to_bsd(status);
	long result = LINUX_SYSCALL(__NR_unlinkat, args.dfd, args.path, LINUX_AT_REMOVEDIR);
#endif
	return result < 0 ? errno_linux_to_bsd(result) : result;
}
