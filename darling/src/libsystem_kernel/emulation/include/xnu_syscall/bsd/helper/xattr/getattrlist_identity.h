#ifndef DARLING_GETATTRLIST_IDENTITY_H
#define DARLING_GETATTRLIST_IDENTITY_H

#include <stdint.h>
#include <string.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>

/* Linux UAPI statx layout; unlike stat, this reports whether birth time exists.
 * The vendored Linux syscall numbers include statx, but no result declaration.
 * Do not substitute ctime or a zero timestamp on filesystems without STATX_BTIME.
 */
struct darling_statx_time {
	int64_t seconds;
	uint32_t nanoseconds;
	int32_t reserved;
};

struct darling_statx_identity {
	uint32_t mask, block_size;
	uint64_t attributes;
	uint32_t link_count, uid, gid;
	uint16_t mode, reserved;
	uint64_t inode, size, blocks, attributes_mask;
	struct darling_statx_time access_time, birth_time, change_time, modify_time;
	uint32_t rdev_major, rdev_minor, dev_major, dev_minor;
	uint64_t mount_id;
	uint32_t direct_memory_alignment, direct_offset_alignment;
	uint64_t spare[12];
};

#define DARLING_STATX_INO   0x100
#define DARLING_STATX_BTIME 0x800

static int darling_uuid_hex(unsigned char value)
{
	if (value >= '0' && value <= '9') return value - '0';
	if (value >= 'a' && value <= 'f') return value - 'a' + 10;
	if (value >= 'A' && value <= 'F') return value - 'A' + 10;
	return -1;
}

static int darling_getattr_uuid(const char* text, unsigned char uuid[16])
{
	unsigned int input = 0;
	for (unsigned int i = 0; i < 16; ++i) {
		if (i == 4 || i == 6 || i == 8 || i == 10) {
			if (text[input++] != '-') return 0;
		}
		int high = darling_uuid_hex((unsigned char)text[input++]);
		if (high < 0) return 0;
		int low = darling_uuid_hex((unsigned char)text[input++]);
		if (low < 0) return 0;
		uuid[i] = (unsigned char)((high << 4) | low);
	}
	return text[input] == '\0';
}

/* udev publishes the actual block filesystem UUID and label, readable without
 * opening a raw device or adding host privileges. Linux statfs' fsid is not a
 * UUID. Unknown/non-block filesystems remain unsupported rather than receiving
 * a path-derived or random identity. These are native metadata opens, not guest
 * sys_open calls: a filesystem callback must not re-enter union admission.
 */
static int darling_getattr_volume_identity(uint32_t major, uint32_t minor,
	unsigned char uuid[16], char* name, size_t name_capacity)
{
	char path[64];
	__simple_snprintf(path, sizeof(path), "/run/udev/data/b%u:%u", major, minor);
	int fd = LINUX_SYSCALL(__NR_openat, -100, path, 02000000 | 0400000, 0);
	if (fd < 0) return 0;
	struct linux_stat metadata;
#if defined(__NR_fstat64)
	long rv = LINUX_SYSCALL(__NR_fstat64, fd, &metadata);
#else
	long rv = LINUX_SYSCALL(__NR_fstat, fd, &metadata);
#endif
	if (rv < 0 || metadata.st_uid != 0 || (metadata.st_mode & 0170000) != 0100000) {
		close_internal(fd);
		return 0;
	}
	struct simple_readline_buf input;
	__simple_readline_init(&input);
	char line[1024];
	int found = 0;
	int label_valid = 1;
	name[0] = '\0';
	while (__simple_readline(fd, &input, line, sizeof(line))) {
		if (strncmp(line, "E:ID_FS_UUID=", 13) == 0) {
			found = darling_getattr_uuid(line + 13, uuid);
		} else if (strncmp(line, "E:ID_FS_LABEL_ENC=", 18) == 0) {
			const char* p = line + 18;
			size_t length = 0;
			while (*p && length + 1 < name_capacity) {
				if (p[0] == '\\' && p[1] == 'x' && p[2] && p[3]) {
					int high = darling_uuid_hex((unsigned char)p[2]);
					int low = darling_uuid_hex((unsigned char)p[3]);
					if (high >= 0 && low >= 0) {
						name[length++] = (char)((high << 4) | low);
						p += 4;
						continue;
					}
				}
				name[length++] = *p++;
			}
			if (*p) label_valid = 0;
			name[length] = '\0';
		}
	}
	close_internal(fd);
	return found && label_valid;
}

#endif
