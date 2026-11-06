#include <darling/emulation/xnu_syscall/bsd/impl/misc/fsgetpath.h>

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <sys/errno.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/conversion/dirent/getdirentries.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/xnu_syscall/bsd/helper/misc/fdpath.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>

struct fsgetpath_open_how {
	uint64_t flags, mode, resolve;
};

static int fsgetpath_open_child(int parent, const char* name, int directory)
{
	struct fsgetpath_open_how how = {
		.flags = 02000000 | 0400000 | (directory ? 0200000 : 010000000),
		.resolve = 0x1 | 0x4 | 0x8, /* NO_XDEV | NO_SYMLINKS | BENEATH */
	};
	return LINUX_SYSCALL(__NR_openat2, parent, name, &how, sizeof(how));
}

static long fsgetpath_rewind(int fd, uint64_t offset)
{
#if defined(__i386__)
	uint64_t result;
	return LINUX_SYSCALL(__NR__llseek, fd, (uint32_t)(offset >> 32),
		(uint32_t)offset, &result, 0);
#else
	return LINUX_SYSCALL(__NR_lseek, fd, offset, 0);
#endif
}

/* A lexical unexpand can name a hidden lower object as its visible replacement.
 * Resolve the returned guest spelling again and compare native identity. */
static long fsgetpath_visible(int fd, const struct linux_stat* identity,
	char* out, size_t size)
{
	long rv = fdpath(fd, out, size);
	if (rv < 0) return rv;
	struct vchroot_expand_args args = { .flags = VCHROOT_FOLLOW, .dfd = -100 };
	size_t length = strnlen(out, sizeof(args.path));
	if (length == sizeof(args.path)) return -36; /* Linux ENAMETOOLONG */
	memcpy(args.path, out, length + 1);
	rv = vchroot_expand(&args);
	if (rv < 0) return rv;
	int visible = LINUX_SYSCALL(__NR_openat, args.dfd, args.path,
		02000000 | 010000000, 0); /* CLOEXEC | O_PATH; no guest admission */
	if (visible < 0) return visible;
	struct linux_stat actual;
#if defined(__NR_fstat64)
	rv = LINUX_SYSCALL(__NR_fstat64, visible, &actual);
#else
	rv = LINUX_SYSCALL(__NR_fstat, visible, &actual);
#endif
	close_internal(visible);
	if (rv < 0) return rv;
	if (actual.st_dev != identity->st_dev || actual.st_ino != identity->st_ino)
		return -95; /* Linux EOPNOTSUPP: no genuine guest spelling here. */
	return (long)length + 1;
}

/*
 * Linux open_by_handle_at requires CAP_DAC_READ_SEARCH, which ordinary Darling
 * processes do not acquire. Use an unprivileged, mount-bounded identity search
 * instead of manufacturing handles or changing host capabilities. No symlink or
 * child mount is entered; native directory FDs never acquire guest admission.
 * Public callers need not be bookmarks. A resource/search limit is EAGAIN,
 * never false ENOENT.
 */
static long fsgetpath_search(int root, uint64_t object, char* out, size_t size)
{
	int directories[128];
	unsigned int depth = 0;
	uint64_t visited = 0;
	long unavailable = 0;
	directories[0] = root;
	struct linux_stat initial;
#if defined(__NR_fstat64)
	long rv = LINUX_SYSCALL(__NR_fstat64, root, &initial);
#else
	long rv = LINUX_SYSCALL(__NR_fstat, root, &initial);
#endif
	if (rv < 0) return rv;
	if (initial.st_ino == object) {
		rv = fsgetpath_visible(root, &initial, out, size);
		if (rv >= 0) return rv;
		unavailable = rv;
	}

	char entries[4096];
	for (;;) {
		long count = LINUX_SYSCALL(__NR_getdents64, directories[depth],
			entries, sizeof(entries));
		if (count < 0) { rv = count; break; }
		if (count == 0) {
			if (depth == 0) { rv = unavailable ? unavailable : -2; break; }
			close_internal(directories[depth--]);
			continue;
		}
		int descended = 0;
		for (long offset = 0; offset < count;) {
			struct linux_dirent64* entry = (struct linux_dirent64*)(entries + offset);
			if (entry->d_reclen < offsetof(struct linux_dirent64, d_name) + 1 ||
				entry->d_reclen > count - offset) {
				rv = -5; /* Linux EIO */
				goto finished;
			}
			offset += entry->d_reclen;
			if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
			if (++visited > 1000000) { rv = -11; goto finished; }
			if (entry->d_ino == object) {
				int candidate = fsgetpath_open_child(directories[depth], entry->d_name, 0);
				if (candidate >= 0) {
					struct linux_stat actual;
#if defined(__NR_fstat64)
					rv = LINUX_SYSCALL(__NR_fstat64, candidate, &actual);
#else
					rv = LINUX_SYSCALL(__NR_fstat, candidate, &actual);
#endif
					if (rv >= 0 && actual.st_dev == initial.st_dev &&
						actual.st_ino == object) {
						rv = fsgetpath_visible(candidate, &actual, out, size);
						if (rv >= 0) {
							close_internal(candidate);
							goto finished;
						}
						unavailable = rv;
					} else if (rv < 0) {
						unavailable = rv;
					}
					close_internal(candidate);
				}
				if (candidate == -24 || candidate == -23 || candidate == -12) {
					rv = -11; /* Linux EAGAIN: traversal was incomplete. */
					goto finished;
				}
				if (candidate < 0 && candidate != -2 && candidate != -18 &&
					candidate != -40 && candidate != -20) unavailable = candidate;
			}
			if (entry->d_type != 4 && entry->d_type != 0) continue;
			int child = fsgetpath_open_child(directories[depth], entry->d_name, 1);
			if (child < 0) {
				if (child == -24 || child == -23 || child == -12) {
					rv = -11;
					goto finished;
				}
				if (child != -2 && child != -18 && child != -40 && child != -20)
					unavailable = child;
				if (child == -38) { rv = child; goto finished; }
				continue;
			}
			if (depth + 1 == sizeof(directories) / sizeof(directories[0])) {
				close_internal(child);
				rv = -11;
				goto finished;
			}
			rv = fsgetpath_rewind(directories[depth], entry->d_off);
			if (rv < 0) {
				close_internal(child);
				goto finished;
			}
			directories[++depth] = child;
			descended = 1;
			break;
		}
		if (descended) continue;
	}
finished:
	while (depth) close_internal(directories[depth--]);
	return rv;
}

static int fsgetpath_mount_field(char* field)
{
	char* output = field;
	for (char* input = field; *input;) {
		if (input[0] == '\\' && input[1] >= '0' && input[1] <= '7' &&
			input[2] >= '0' && input[2] <= '7' && input[3] >= '0' && input[3] <= '7') {
			*output++ = (char)((input[1] - '0') * 64 + (input[2] - '0') * 8 + input[3] - '0');
			input += 4;
		} else {
			*output++ = *input++;
		}
	}
	*output = '\0';
	return output - field;
}

long sys_fsgetpath(const char* buf, unsigned long size, void* fsid, unsigned long long objid)
{
	if (!buf || !fsid) return -EFAULT;
	if (!size) return -ERANGE;
	int mounts = LINUX_SYSCALL(__NR_openat, -100, "/proc/self/mounts", 02000000, 0);
	if (mounts < 0) return errno_linux_to_bsd(mounts);
	struct simple_readline_buf input;
	__simple_readline_init(&input);
	char line[8192];
	long result = -ENODEV;
	int roots[128];
	unsigned int root_count = 0;
	uint64_t device = 0;
	while (__simple_readline(mounts, &input, line, sizeof(line))) {
		char* state;
		if (!strtok_r(line, " ", &state)) continue;
		char* path = strtok_r(NULL, " ", &state);
		if (!path) continue;
		fsgetpath_mount_field(path);
		int root = LINUX_SYSCALL(__NR_openat, -100, path, 02000000 | 0200000 | 0400000, 0);
		if (root < 0) {
			if (root == -24 || root == -23 || root == -12) {
				result = -EAGAIN;
				goto finished;
			}
			continue;
		}
		struct linux_statfs64 volume;
#if defined(__NR_fstatfs64)
		long rv = LINUX_SYSCALL(__NR_fstatfs64, root, sizeof(volume), &volume);
#else
		long rv = LINUX_SYSCALL(__NR_fstatfs, root, &volume);
#endif
		if (rv >= 0 && !memcmp(&volume.f_fsid, fsid, sizeof(volume.f_fsid))) {
			struct linux_stat identity;
#if defined(__NR_fstat64)
			rv = LINUX_SYSCALL(__NR_fstat64, root, &identity);
#else
			rv = LINUX_SYSCALL(__NR_fstat, root, &identity);
#endif
			if (rv < 0) {
				result = errno_linux_to_bsd(rv);
				close_internal(root);
				goto finished;
			}
			/* f_fsid is public and unchanged. st_dev only detects ambiguity:
			 * bind aliases of one native filesystem are not collisions. */
			if (root_count && device != identity.st_dev) {
				result = -ENOTSUP;
				close_internal(root);
				goto finished;
			}
			if (root_count == sizeof(roots) / sizeof(roots[0])) {
				result = -EAGAIN;
				close_internal(root);
				goto finished;
			}
			device = identity.st_dev;
			roots[root_count++] = root;
			continue;
		}
		close_internal(root);
	}
	/* Census every accessible matching mount before traversing any of them.
	 * A bind mount can expose only a subtree, so a miss is not authoritative
	 * until all same-device roots have been searched. */
	if (root_count) result = -ENOENT;
	for (unsigned int index = 0; index < root_count; ++index) {
		long rv = fsgetpath_search(roots[index], objid, (char*)buf, size);
		if (rv >= 0) {
			result = rv;
			break;
		}
		if (rv == -24 || rv == -23 || rv == -12) rv = -11;
		if (rv == -11 || (rv != -2 && result != -EAGAIN))
			result = errno_linux_to_bsd(rv);
	}
finished:
	while (root_count) close_internal(roots[--root_count]);
	close_internal(mounts);
	return result;
}
