#include <darling/emulation/xnu_syscall/bsd/impl/misc/clonefile.h>

#include <sys/errno.h>
#include <string.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/guarded/table.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/fcntl/fcntl.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/conversion/mman/duct_mman.h>
#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/linux_premigration/elfcalls_wrapper.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/openat.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>

#define CLONE_NOFOLLOW 0x0001
#define CLONE_NOOWNERCOPY 0x0002
#define LINUX_FICLONE 0x40049409
#define LINUX_O_TMPFILE (020000000 | LINUX_O_DIRECTORY)
#define LINUX_O_PATH 010000000
#define LINUX_S_IFMT 0170000
#define LINUX_S_IFREG 0100000
#define LINUX_S_IFDIR 0040000
#define LINUX_S_IFLNK 0120000

/* Linux reflinks support regular files, not recursive directory or symlink
 * clones. Unsupported object/filesystem capabilities remain ENOTSUP: there is
 * no byte-copy substitute. An unnamed inode keeps data and metadata failures
 * invisible; linkat publishes the completed clone without replacing a name.
 *
 * FICLONE and metadata ordering follow the sibling clone implementation, but
 * all private descriptors use the loader's retained-fd ownership and managed
 * destinations use the ordinary namespace transaction, not native guest paths.
 */
static int clone_retain_fd(int fd)
{
	if (fd < 0)
		return fd;
	int retained = __dserver_adopt_union_fd(fd, 0);
	if (retained < 0)
		LINUX_SYSCALL(__NR_close, fd);
	return retained;
}

static long clone_stat(int fd, struct linux_stat* st)
{
#ifdef __NR_fstat64
	return LINUX_SYSCALL(__NR_fstat64, fd, st);
#else
	return LINUX_SYSCALL(__NR_fstat, fd, st);
#endif
}

static long clone_buffer_map(size_t size, char** buffer)
{
#ifdef __NR_mmap2
	const int call = __NR_mmap2;
#else
	const int call = __NR_mmap;
#endif
	long result = LINUX_SYSCALL(call, 0, size,
		LINUX_PROT_READ | LINUX_PROT_WRITE,
		LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS, -1, 0);
	if ((unsigned long)result > (unsigned long)-4096)
		return result;
	*buffer = (char*)result;
	return 0;
}

static long clone_xattrs(int source, int target)
{
	char names_scratch[4096], value_scratch[1024];
	char* names = names_scratch;
	char* value = value_scratch;
	size_t names_capacity = sizeof(names_scratch);
	size_t value_capacity = sizeof(value_scratch);
	long result = 0;
	long count = LINUX_SYSCALL(__NR_flistxattr, source, names, names_capacity);
	if (count == -LINUX_ERANGE) {
		count = LINUX_SYSCALL(__NR_flistxattr, source, 0, 0);
		if (count < 0) { result = count; goto done; }
		if ((size_t)count > names_capacity) {
			names_capacity = (size_t)count;
			result = clone_buffer_map(names_capacity, &names);
			if (result < 0) goto done;
		}
		count = LINUX_SYSCALL(__NR_flistxattr, source, names, names_capacity);
	}
	if (count < 0) { result = count; goto done; }

	/* A parent's default POSIX ACL must not survive when the source has none.
	 * ENODATA means absent; EOPNOTSUPP means this filesystem has no ACL xattrs.
	 */
	result = LINUX_SYSCALL(__NR_fremovexattr, target, "system.posix_acl_access");
	if (result < 0 && result != -LINUX_ENODATA && result != -LINUX_EOPNOTSUPP)
		goto done;
	result = 0;
	for (long offset = 0; offset < count;) {
		const char* name = names + offset;
		size_t length = strnlen(name, (size_t)(count - offset));
		if (!length || length == (size_t)(count - offset)) {
			result = -LINUX_EIO;
			goto done;
		}
		offset += length + 1;
		/* Like setid bits, Linux file capabilities must not grant privilege
		 * to a new guest file. Overlay-private markers are not file metadata.
		 */
		if (!strcmp(name, "security.capability"))
			continue;
#ifdef EUNION
		if (vchroot_xattr_is_marker(name))
			continue;
#endif
		long size = LINUX_SYSCALL(__NR_fgetxattr, source, name, value, value_capacity);
		if (size == -LINUX_ERANGE) {
			size = LINUX_SYSCALL(__NR_fgetxattr, source, name, 0, 0);
			if (size < 0) { result = size; goto done; }
			if ((size_t)size > value_capacity) {
				char* larger;
				result = clone_buffer_map((size_t)size, &larger);
				if (result < 0) goto done;
				if (value != value_scratch)
					LINUX_SYSCALL(__NR_munmap, value, value_capacity);
				value = larger;
				value_capacity = (size_t)size;
			}
			size = LINUX_SYSCALL(__NR_fgetxattr, source, name, value, value_capacity);
		}
		if (size < 0) { result = size; goto done; }
		result = LINUX_SYSCALL(__NR_fsetxattr, target, name, value, size, 0);
		if (result < 0) goto done;
	}
done:
	if (value != value_scratch)
		LINUX_SYSCALL(__NR_munmap, value, value_capacity);
	if (names != names_scratch)
		LINUX_SYSCALL(__NR_munmap, names, names_capacity);
	return result;
}

static long clone_metadata(int source, int target, const struct linux_stat* st,
	uint32_t flags)
{
	long result;
	/* Unprivileged clones have normal creation ownership, as does
	 * CLONE_NOOWNERCOPY. Never turn a failed requested chown into success.
	 */
	if (!(flags & CLONE_NOOWNERCOPY)) {
#ifdef __NR_geteuid32
		long uid = LINUX_SYSCALL(__NR_geteuid32);
#else
		long uid = LINUX_SYSCALL(__NR_geteuid);
#endif
		if (uid < 0) return uid;
		if (uid == 0) {
#ifdef __NR_fchown32
			result = LINUX_SYSCALL(__NR_fchown32, target, st->st_uid, st->st_gid);
#else
			result = LINUX_SYSCALL(__NR_fchown, target, st->st_uid, st->st_gid);
#endif
			if (result < 0) return result;
		}
	}
	result = clone_xattrs(source, target);
	if (result < 0) return result;
	result = LINUX_SYSCALL(__NR_fchmod, target, st->st_mode & 01777);
	if (result < 0) return result;
#ifdef __NR_utimensat_time64
	struct { int64_t tv_sec; int64_t tv_nsec; } times[2] = {
		{ (int64_t)st->st_atime, (int64_t)st->st_atime_nsec },
		{ (int64_t)st->st_mtime, (int64_t)st->st_mtime_nsec },
	};
	return LINUX_SYSCALL(__NR_utimensat_time64, target, 0, times, 0);
#else
	struct { long tv_sec; long tv_nsec; } times[2] = {
		{ (long)st->st_atime, (long)st->st_atime_nsec },
		{ (long)st->st_mtime, (long)st->st_mtime_nsec },
	};
	return LINUX_SYSCALL(__NR_utimensat, target, 0, times, 0);
#endif
}

/* Split an already-resolved native spelling and retain its directory. Managed
 * namespace callers already own that directory and pass its retained fd.
 */
static int clone_parent(struct vchroot_expand_args* destination, char** leaf)
{
	char* slash = strrchr(destination->path, '/');
	if (!slash) {
		*leaf = destination->path;
		return clone_retain_fd(LINUX_SYSCALL(__NR_openat, destination->dfd, ".",
			LINUX_O_PATH | LINUX_O_DIRECTORY | LINUX_O_CLOEXEC, 0));
	}
	*leaf = slash + 1;
	if (!**leaf)
		return -LINUX_ENOENT;
	char saved = *slash;
	*slash = 0;
	int parent = clone_retain_fd(LINUX_SYSCALL(__NR_openat, destination->dfd,
		slash == destination->path ? "/" : destination->path,
		LINUX_O_PATH | LINUX_O_DIRECTORY | LINUX_O_CLOEXEC, 0));
	*slash = saved;
	return parent;
}

static long clone_to(int source, int dest_fd, const char* dest_path, uint32_t flags)
{
	struct linux_stat st, parent_st, existing;
	long result = clone_stat(source, &st);
	if (result < 0)
		return errno_linux_to_bsd(result);
	unsigned int type = st.st_mode & LINUX_S_IFMT;
	if (type != LINUX_S_IFREG)
		return type == LINUX_S_IFDIR || type == LINUX_S_IFLNK ? -ENOTSUP : -EINVAL;

	struct vchroot_expand_args destination;
	size_t length = strnlen(dest_path, sizeof(destination.path));
	if (!length)
		return -ENOENT;
	if (length == sizeof(destination.path))
		return -ENAMETOOLONG;
	memcpy(destination.path, dest_path, length + 1);
	destination.flags = 0;
	destination.dfd = atfd(dest_fd);
	int parent = -1, target = -1, own_parent = 0;
	char* leaf;
#ifdef EUNION
	struct eunion_mutation mutation = {0};
	enum eunion_effect effect;
	result = vchroot_mutation_plan(&mutation, &destination, EUNION_INTENT_CREATE_EXCLUSIVE);
	if (result < 0)
		return errno_linux_to_bsd(result);
	result = vchroot_mutation_prepare(&mutation, &destination, &effect);
	if (result < 0)
		return errno_linux_to_bsd(result);
	if (effect != EUNION_EFFECT_NATIVE_REQUIRED) {
		result = -LINUX_EIO;
		goto done;
	}
	if (mutation.managed) {
		parent = mutation.parent_fd;
		leaf = mutation.leaf;
		if (mutation.flags & EUNION_MUTATION_TRAILING_SLASH) {
			result = -LINUX_ENOENT;
			goto done;
		}
	}
#else
	result = vchroot_expand(&destination);
	if (result < 0)
		return errno_linux_to_bsd(result);
#endif
	if (parent < 0) {
		parent = clone_parent(&destination, &leaf);
		if (parent < 0) { result = parent; goto done; }
		own_parent = 1;
	}
#ifdef __NR_fstatat64
	result = LINUX_SYSCALL(__NR_fstatat64, parent, leaf, &existing, LINUX_AT_SYMLINK_NOFOLLOW);
#else
	result = LINUX_SYSCALL(__NR_newfstatat, parent, leaf, &existing, LINUX_AT_SYMLINK_NOFOLLOW);
#endif
	if (result == 0) { result = -LINUX_EEXIST; goto done; }
	if (result != -LINUX_ENOENT) goto done;
	result = clone_stat(parent, &parent_st);
	if (result < 0) goto done;
	if (st.st_dev != parent_st.st_dev) { result = -LINUX_EXDEV; goto done; }

	target = clone_retain_fd(LINUX_SYSCALL(__NR_openat, parent, ".",
		LINUX_O_TMPFILE | LINUX_O_RDWR | LINUX_O_CLOEXEC | LINUX_O_LARGEFILE, 0600));
	if (target < 0) { result = target; goto done; }
	result = LINUX_SYSCALL(__NR_ioctl, target, LINUX_FICLONE, source);
	/* An unrecognized Linux ioctl is an unsupported clone capability, not
	 * a Darwin terminal error. Preserve all other native errors verbatim.
	 */
	if (result == -LINUX_ENOTTY)
		result = -LINUX_EOPNOTSUPP;
	if (result < 0) goto done;
	result = clone_metadata(source, target, &st, flags);
	if (result < 0) goto done;
	char authority[64];
	__simple_snprintf(authority, sizeof(authority), "/proc/self/fd/%d", target);
	/* The owned procfd route also works without CAP_DAC_READ_SEARCH, unlike
	 * linkat(AT_EMPTY_PATH). The source is our inode, never a guest symlink.
	 */
	result = LINUX_SYSCALL(__NR_linkat, LINUX_AT_FDCWD, authority,
		parent, leaf, LINUX_AT_SYMLINK_FOLLOW);
done:
	/* Like the kernel's final fput, descriptor teardown must not overwrite
	 * the clone/publication result. An unlinked temporary inode is rollback.
	 */
	if (target >= 0)
		__dserver_release_union_fd(target);
	if (own_parent)
		__dserver_release_union_fd(parent);
#ifdef EUNION
	{
		int finished = vchroot_mutation_finish(&mutation, result);
		if (finished < 0) result = finished;
	}
#endif
	/* UNIX03 distinguishes Darwin ENOTSUP from EOPNOTSUPP. Clone capability
	 * failures use ENOTSUP, including unsupported temporary inodes/xattrs.
	 */
	if (result == -LINUX_EOPNOTSUPP)
		return -ENOTSUP;
	return result < 0 ? errno_linux_to_bsd(result) : result;
}

long sys_clonefileat(int src_fd, const char* src_path, int dest_fd, const char* dest_path, uint32_t flags)
{
	if (!src_path || !dest_path)
		return -EFAULT;
	if (flags & ~(CLONE_NOFOLLOW | CLONE_NOOWNERCOPY))
		return -EINVAL;
	/* The normal guest open owns symlink resolution and namespace admission.
	 * O_SYMLINK pins a nofollow source, rather than following it on the host.
	 */
	int source = sys_openat_nocancel(src_fd, src_path,
		BSD_O_RDONLY | BSD_O_NONBLOCK | BSD_O_CLOEXEC |
		((flags & CLONE_NOFOLLOW) ? BSD_O_SYMLINK : 0), 0);
	if (source < 0)
		return source;
	long result = sys_fclonefileat(source, dest_fd, dest_path, flags);
	sys_close_nocancel(source);
	return result;
}

long sys_fclonefileat(int src_fd, int dest_fd, const char* dest_path, uint32_t flags)
{
	if (!dest_path)
		return -EFAULT;
	if (flags & ~(CLONE_NOFOLLOW | CLONE_NOOWNERCOPY))
		return -EINVAL;
	if (guard_table_check(src_fd, guard_flag_prevent_close))
		return -EBADF;
	int source = clone_retain_fd(LINUX_SYSCALL(__NR_fcntl, src_fd, LINUX_F_DUPFD_CLOEXEC, 0));
	if (source < 0)
		return errno_linux_to_bsd(source);
	long result = clone_to(source, dest_fd, dest_path, flags);
	__dserver_release_union_fd(source);
	return result;
}
