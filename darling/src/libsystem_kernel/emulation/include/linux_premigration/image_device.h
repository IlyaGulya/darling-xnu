#ifndef DARLING_IMAGE_DEVICE_H
#define DARLING_IMAGE_DEVICE_H
#include <DADeviceProtocol.h>
#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/common/simple.h>
#include <string.h>

/* Recognition requires both the reserved inode and the producer's immutable
 * metadata. Ordinary inode operations perform no additional native syscall. */
static inline int image_device_candidate(const struct linux_stat* st)
{
	return (st->st_mode & 0170000) == 0100000 &&
		((uint64_t)st->st_ino & DA_DEVICE_INODE_MASK) == DA_DEVICE_INODE_MAGIC;
}
static inline int image_device_valid(const struct linux_stat* st, const struct DADeviceInfo* info)
{
	return info->version == DA_DEVICE_VERSION && info->deviceMinor &&
		info->deviceMinor <= 0xffffff &&
		(uint64_t)st->st_ino == (DA_DEVICE_INODE_MAGIC | info->deviceMinor) &&
		!(info->flags & ~(DA_DEVICE_READONLY | DA_DEVICE_WHOLE | DA_DEVICE_RAW | DA_DEVICE_EJECTED)) &&
		info->blockSize && !(info->blockSize & (info->blockSize - 1)) &&
		info->size <= INT64_MAX && info->size == (uint64_t)st->st_size &&
		info->size % info->blockSize == 0 && info->registryEntryID &&
		info->identity[0] && memchr(info->identity, 0, sizeof(info->identity));
}
static inline int image_device_fd_info(int fd, struct linux_stat* st, struct DADeviceInfo* info)
{
	if (!image_device_candidate(st)) return 0;
	long result = LINUX_SYSCALL(__NR_fgetxattr, fd, DA_DEVICE_XATTR, info, sizeof(*info));
	if (result == -9) { /* O_PATH descriptors do not support fgetxattr. */
		char proc[64];
		__simple_snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
		result = LINUX_SYSCALL(__NR_getxattr, proc, DA_DEVICE_XATTR, info, sizeof(*info));
	}
	return result == sizeof(*info) && image_device_valid(st, info);
}
static inline void image_device_stat_apply(struct linux_stat* st, const struct DADeviceInfo* info)
{
	st->st_mode = (st->st_mode & 07777) | ((info->flags & DA_DEVICE_RAW) ? 0020000 : 0060000);
	/* Darwin dev_t: 8-bit major, 24-bit minor, not Linux's split encoding. */
	st->st_rdev = (0xdaU << 24) | info->deviceMinor;
	st->st_blksize = info->blockSize;
}
static inline void image_device_stat_fd(int fd, struct linux_stat* st)
{
	struct DADeviceInfo info;
	if (image_device_fd_info(fd, st, &info)) image_device_stat_apply(st, &info);
}
static inline void image_device_stat_path(const char* path, struct linux_stat* st, int nofollow)
{
	if (!image_device_candidate(st)) return;
	struct DADeviceInfo info;
	long result = nofollow ? LINUX_SYSCALL(__NR_lgetxattr, path, DA_DEVICE_XATTR, &info, sizeof(info)) :
		LINUX_SYSCALL(__NR_getxattr, path, DA_DEVICE_XATTR, &info, sizeof(info));
	if (result == sizeof(info) && image_device_valid(st, &info)) image_device_stat_apply(st, &info);
}
/* Only emulated devices need this additional copyout: preserve the ordinary
 * inode stat fast path and let Linux fault-check device caller buffers. */
#define IMAGE_DEVICE_STAT_COPYOUT(native, output, type, convert) do { \
	if (((native)->st_rdev >> 24) == 0xdaU && \
		(((native)->st_mode & 0170000) == 0020000 || \
		 ((native)->st_mode & 0170000) == 0060000)) { \
		type temporary = {0}; \
		convert((native), &temporary); \
		struct { void* base; size_t length; } local = { &temporary, sizeof(temporary) }, \
			remote = { (output), sizeof(temporary) }; \
		long copied = LINUX_SYSCALL(__NR_process_vm_writev, LINUX_SYSCALL(__NR_getpid), \
			&local, 1, &remote, 1, 0); \
		return copied == sizeof(temporary) ? 0 : -14; \
	} \
} while (0)
#endif
