#include <darling/emulation/xnu_syscall/bsd/impl/unistd/unlinkat.h>

#include <sys/errno.h>
#include <string.h>

#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>


long sys_unlinkat(int fd, const char* path, int flag)
{
	if (!path) return -EFAULT;
	if (flag & ~(BSD_AT_REMOVEDIR | BSD_AT_REMOVEDIR_DATALESS)) return -EINVAL;
	struct vchroot_expand_args args = { .dfd = atfd(fd), .flags = 0 };
	if (strlen(path) >= sizeof(args.path)) return -ENAMETOOLONG;
	strcpy(args.path, path);
	int native_flags = flag & (BSD_AT_REMOVEDIR | BSD_AT_REMOVEDIR_DATALESS) ? LINUX_AT_REMOVEDIR : 0;
#ifdef EUNION
	struct eunion_mutation mutation = {0};
	enum eunion_effect effect;
	int status = vchroot_mutation_plan(&mutation, &args,
		native_flags ? EUNION_INTENT_REMOVE_DIRECTORY : EUNION_INTENT_REMOVE_FILE);
	if (status < 0) return errno_linux_to_bsd(status);
	status = vchroot_mutation_prepare(&mutation, &args, &effect);
	if (status < 0) return errno_linux_to_bsd(status);
	long result = effect == EUNION_EFFECT_NATIVE_REQUIRED
		? LINUX_SYSCALL(__NR_unlinkat, args.dfd, args.path, native_flags) : 0;
	status = vchroot_mutation_finish(&mutation, result);
	if (status < 0) return errno_linux_to_bsd(status);
#else
	int status = vchroot_expand(&args);
	if (status < 0) return errno_linux_to_bsd(status);
	long result = LINUX_SYSCALL(__NR_unlinkat, args.dfd, args.path, native_flags);
#endif
	return result < 0 ? errno_linux_to_bsd(result) : result;
}
