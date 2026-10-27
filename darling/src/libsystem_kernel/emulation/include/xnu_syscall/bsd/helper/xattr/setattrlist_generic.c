#include <sys/errno.h>
#include <stddef.h>
#include <string.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

extern int do_linux_fchmodat(int fd, const char* path, int mode, int flag);

#define ATTR_BIT_MAP_COUNT 5

#define ATTR_CMN_MODTIME 0x400
#define ATTR_CMN_ACCTIME 0x1000
#define ATTR_CMN_ACCESSMASK 0x20000

#define COMMON_SUPPORTED (ATTR_CMN_MODTIME|ATTR_CMN_ACCTIME|ATTR_CMN_ACCESSMASK)

#define FSOPT_NOFOLLOW 1

#define LINUX_UTIME_OMIT	((1l << 30) - 2l)

struct timespec
{
	long tv_sec;
	long tv_nsec;
};

long
FUNC_NAME(int fd,

#if HAS_PATH
const char* path,
#endif

struct xnu_attrlist* alist, void *attributeBuffer, __SIZE_TYPE__ bufferSize, unsigned long options)
{
	if (!alist)
		return -EFAULT;
#if HAS_PATH
	if (!path)
		return -EFAULT;
#endif
	if (alist->bitmapcount < ATTR_BIT_MAP_COUNT ||
		(alist->commonattr & ~COMMON_SUPPORTED) ||
		alist->volattr || alist->dirattr || alist->fileattr || alist->forkattr)
		return -EINVAL;
	size_t required = 0;
	if (alist->commonattr & ATTR_CMN_MODTIME)
		required += sizeof(struct timespec);
	if (alist->commonattr & ATTR_CMN_ACCTIME)
		required += sizeof(struct timespec);
	if (alist->commonattr & ATTR_CMN_ACCESSMASK)
		required += sizeof(int);
	if (bufferSize < required)
		return -EINVAL;
	if (required && !attributeBuffer)
		return -EFAULT;
	if (!required)
		return 0;
	struct timespec times[2] = {
		{0, LINUX_UTIME_OMIT}, {0, LINUX_UTIME_OMIT}
	};
	char* next = attributeBuffer;
	if (alist->commonattr & ATTR_CMN_MODTIME) {
		memcpy(&times[1], next, sizeof(times[1]));
		next += sizeof(times[1]);
	}
	if (alist->commonattr & ATTR_CMN_ACCTIME) {
		memcpy(&times[0], next, sizeof(times[0]));
		next += sizeof(times[0]);
	}
	for (int i = 0; i < 2; i++)
		if (times[i].tv_nsec != LINUX_UTIME_OMIT &&
			(times[i].tv_nsec < 0 || times[i].tv_nsec >= 1000000000))
			return -EINVAL;
	int perms = 0;
	if (alist->commonattr & ATTR_CMN_ACCESSMASK)
		memcpy(&perms, next, sizeof(perms));

	int rv, effect_fd = fd;
#if HAS_PATH
	int linux_at_flag = (options & FSOPT_NOFOLLOW) ? LINUX_AT_SYMLINK_NOFOLLOW : 0;
	struct vchroot_expand_args vc;
	size_t length = strnlen(path, sizeof(vc.path));
	if (length == sizeof(vc.path))
		return -ENAMETOOLONG;
	memcpy(vc.path, path, length + 1);
	vc.flags = (options & FSOPT_NOFOLLOW) ? 0 : VCHROOT_FOLLOW;
	vc.dfd = atfd(fd);
#ifdef EUNION
	struct eunion_mutation mutation = {0};
	enum eunion_effect effect;
	rv = vchroot_mutation_plan(&mutation, &vc, EUNION_INTENT_METADATA_WRITE);
	if (rv < 0)
		return errno_linux_to_bsd(rv);
	rv = vchroot_mutation_prepare(&mutation, &vc, &effect);
	if (rv < 0)
		return errno_linux_to_bsd(rv);
	effect_fd = mutation.target_fd;
	linux_at_flag = (mutation.flags & EUNION_MUTATION_PINNED_PATH) ? 0 : LINUX_AT_SYMLINK_NOFOLLOW;
#else
	rv = vchroot_expand(&vc);
	if (rv < 0)
		return errno_linux_to_bsd(rv);
	effect_fd = -1;
#endif
#else
#ifdef EUNION
	struct eunion_fd_mutation mutation = {0};
	rv = vchroot_fd_mutation_prepare(&mutation, fd, EUNION_INTENT_METADATA_WRITE, &effect_fd);
	if (rv < 0)
		return errno_linux_to_bsd(rv);
#endif
#endif
	rv = 0;
#if HAS_PATH && defined(EUNION)
	if (effect == EUNION_EFFECT_COMPLETE)
		goto finish;
#endif
	if (alist->commonattr & (ATTR_CMN_MODTIME | ATTR_CMN_ACCTIME)) {
		if (effect_fd >= 0)
			rv = LINUX_SYSCALL(__NR_utimensat, effect_fd, 0, times, 0);
#if HAS_PATH
		else
			rv = LINUX_SYSCALL(__NR_utimensat, vc.dfd, vc.path, times, linux_at_flag);
#endif
	}
	if (rv >= 0 && (alist->commonattr & ATTR_CMN_ACCESSMASK)) {
		if (effect_fd >= 0)
			rv = LINUX_SYSCALL(__NR_fchmod, effect_fd, perms);
#if HAS_PATH
		else
			rv = do_linux_fchmodat(vc.dfd, vc.path, perms, linux_at_flag);
#endif
	}
#ifdef EUNION
#if HAS_PATH
finish:
	;
	int finished = vchroot_mutation_finish(&mutation, rv);
#else
	int finished = vchroot_fd_mutation_finish(&mutation, rv);
#endif
	if (finished < 0)
		return errno_linux_to_bsd(finished);
#endif
	return rv < 0 ? errno_linux_to_bsd(rv) : rv;
}
