
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/conversion/common_at.h>
#include <DADeviceProtocol.h>
#ifdef EUNION
#include <linux_premigration/eunion_resolver.h>
#include <darling/emulation/common/signal_atomic.h>
#endif
#ifdef TEST
#	include <unistd.h>
#	include <sys/stat.h>
#	include <sys/syscall.h>
#	include <stdio.h>
#	include <stdbool.h>
#	include <stdlib.h>
#	include <string.h>
#	include <strings.h>
#	include <errno.h>
#	include <dirent.h>
#	include <fcntl.h>
#	include <darling/emulation/conversion/errno.h>
#	include <stdint.h>
#	include <sys/mman.h>

#	undef LINUX_SYSCALL
#	define LINUX_SYSCALL(...) ({ int __rv = syscall(__VA_ARGS__); if (__rv == -1) __rv = -errno; __rv; })
#	define LINUX_ENOENT ENOENT
#	define LINUX_EEXIST EEXIST
#	define LINUX_ELOOP ELOOP
#	define LINUX_ENAMETOOLONG ENAMETOOLONG
#	define LINUX_EPERM EPERM
#	define LINUX_EBADF EBADF
#	define LINUX_ESTALE ESTALE
#	define LINUX_F_GETFL F_GETFL
#	define LINUX_O_CLOEXEC O_CLOEXEC

#	define LINUX_S_IFMT S_IFMT
#	define LINUX_S_IFLNK S_IFLNK

#	define LINUX_O_RDONLY O_RDONLY
#	define LINUX_O_WRONLY O_WRONLY

int __simple_sprintf(char*, const char*, ...) __attribute__((format(printf, 2, 3)));
int __simple_snprintf(char*, size_t, const char*, ...) __attribute__((format(printf, 3, 4)));
#	define linux_dirent64 dirent
typedef struct stat stat_t;
#else
#	include <stdbool.h>
#   include <stddef.h>

#	include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#	include <darling/emulation/common/base.h>
#	include <darling/emulation/other/mach/lkm.h>
#	include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#	include <darling/emulation/common/simple.h>
#	include <darling/emulation/conversion/dirent/getdirentries.h>
#	include <darling/emulation/conversion/errno.h>
#	include <darling/emulation/conversion/fcntl/open.h>
#	include <darling/emulation/conversion/fcntl/fcntl.h>
#	include <darling/emulation/conversion/duct_errno.h>
#	include <darling/emulation/conversion/mman/duct_mman.h>
#	include <darling/emulation/conversion/stat/common.h>
#	include <linux_premigration/image_device.h>
#	include <darling/emulation/xnu_syscall/bsd/impl/dirent/getdirentries.h>
#	include <string.h>

#include <darlingserver/rpc.h>
#include <darling/emulation/linux_premigration/resources/dserver-ring.h>

typedef struct linux_stat stat_t;

#define LINUX_S_IFMT 00170000
#define LINUX_S_IFLNK 0120000

#define __simple_printf(...)
// #define __simple_printf __simple_kprintf // For bug hunting

#endif

static bool next_component(const char* from, const char** end);
static int image_device_name(const char* name);

static char prefix_path[4096] = {0}; // MUST NOT end with '/'
static int prefix_path_len = -1;
static int image_device_namespace_active;

/* Startup validated this immutable lifecycle record before guest execution.
 * Read only its mode prefix, using native calls safe in dyld before libc. */
static void init_image_device_namespace(void)
{
	image_device_namespace_active = 0;
#ifndef TEST
	static const char suffix[] = "/.darling-prefix-state-v2";
	static const char expected[] =
		"DARLING_PREFIX_STATE_V2\nschema_version=2\nruntime_mode=rootless-eunion\n";
	char path[4096], mode[sizeof(expected) - 1];
	if (prefix_path_len <= 0 ||
		(size_t)prefix_path_len + sizeof(suffix) > sizeof(path))
		return;
	memcpy(path, prefix_path, prefix_path_len);
	memcpy(path + prefix_path_len, suffix, sizeof(suffix));
	int fd = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, path,
		LINUX_O_RDONLY | LINUX_O_CLOEXEC | LINUX_O_NOFOLLOW, 0);
	if (fd < 0) return;
	int length = LINUX_SYSCALL(__NR_read, fd, mode, sizeof(mode));
	LINUX_SYSCALL(__NR_close, fd);
	image_device_namespace_active =
		length == sizeof(mode) && !memcmp(mode, expected, sizeof(mode));
#endif
}

#include <darlingserver/rpc-supplement.h>
#ifndef TEST
#include <darling/emulation/linux_premigration/elfcalls_wrapper.h>
#endif

#ifdef EUNION
/* The loader owns reserved native numbers across dyld and libsystem_kernel.
 * Ownership transfers only on successful adoption. TEST has no guest loader;
 * its raw native descriptors are not evidence of runtime guard coverage. */
#ifdef TEST
static int eunion_test_fail_retain_fd;
#endif
static int eunion_retain_fd(int fd, int inherit)
{
	if (fd < 0) return fd;
#ifdef TEST
	(void)inherit;
	if (eunion_test_fail_retain_fd > 0) {
		eunion_test_fail_retain_fd--;
		LINUX_SYSCALL(__NR_close, fd);
		return -EMFILE;
	}
	return fd;
#else
	int retained = __dserver_adopt_union_fd(fd, inherit ? 1u : 0u);
	if (retained < 0) LINUX_SYSCALL(__NR_close, fd);
	return retained;
#endif
}
static int eunion_release_fd(int fd)
{
	if (fd < 0) return 0;
#ifdef TEST
	return LINUX_SYSCALL(__NR_close, fd);
#else
	return __dserver_release_union_fd(fd);
#endif
}
#endif

#ifndef TEST
static void init_vchroot_path(void);
#endif

// Shared procfs fd spelling; do not detranslate until the caller has decided
// whether the descriptor refers to an upper, lower, or unmanaged inode.
static int vchroot_read_fd_path(int fd, char* path, int cap)
{
#ifndef TEST
	if (prefix_path_len == -1)
		init_vchroot_path();
#endif
	char proc[50];
	__simple_sprintf(proc, "/proc/self/fd/%d", fd);
#if defined(__NR_readlink)
	int length = LINUX_SYSCALL(__NR_readlink, proc, path, cap);
#else
	int length = LINUX_SYSCALL(__NR_readlinkat, LINUX_AT_FDCWD, proc, path, cap);
#endif
	if (length < 0)
		return length;
	if (length >= cap)
		return -LINUX_ENAMETOOLONG;
	path[length] = '\0';
	return length;
}

// The guest spelling of the native host root: what vchroot_fdpath()/vchroot_unexpand() hand back
// for an object that lives OUTSIDE both union layers (the /Volumes/SystemRoot escape hatch). It is
// a real absolute guest path, but it names no union path -- no upper and no lower root corresponds
// to it -- so upper/lower merge semantics must never be applied to it.
//
// ADDING A HATCH IS A THREE-SITE CHANGE. A new hatch prefix must be taught to ALL of:
//   1. this literal, the single spelling every predicate compares against;
//   2. the resolver's rewrite, vchroot_run() below: the exact-tail-length test plus the
//      eunion_ascii_ncasecmp() comparison against EXIT_PATH that switches the context to the real
//      host root when the hatch is resolved rather than translated;
//   3. the guest-visible consumers that special-case the hatch, currently
//      src/xnu_syscall/bsd/helper/ioctl/filio.c (F_GETPATH strips EXIT_PATH back off the reported
//      path so darling's clients never see it).
// A hatch that reaches only one site leaves the other two addressing paths that do not exist.
static const char EXIT_PATH[] = "/Volumes/SystemRoot";

#ifdef EUNION
// ============================ E-UNION provenance ============================
// The E-UNION code in this file (all #ifdef EUNION blocks: union resolve,
// copy-up, whiteout/opaque, readdir-merge, template protection) is new C written
// for Darling and is covered by this file's existing license. No third-party
// source code is copied or translated in. The union/copy-up/whiteout/merge
// ALGORITHMS are independently reimplemented from concepts in:
//   * gVisor overlay (Apache-2.0) -- https://github.com/google/gvisor
//       pkg/sentry/fsimpl/overlay/{copy_up,directory,overlay}.go. gVisor is Go;
//       this is C over raw Linux syscalls with a different cross-process
//       atomicity model, i.e. an independent reimplementation of the idea, not a
//       derivative of gVisor's code. Cited inline below for auditability.
//   * Linux overlayfs docs (Documentation/filesystems/overlayfs.rst) -- semantics.
// PRoot (GPL-2, https://github.com/proot-me/proot) was reviewed but NO PRoot code
// or design is used here; the path engine is Darling's own vchroot.
// ===========================================================================
//
// E-UNION (dar-test-infra-sp5.8.4.4): shared read-only system template that
// the writable per-prefix layer (prefix_path) is unioned over. When a guest
// path is absent in prefix_path it falls back to libexec_path. Empty/unset
// (len <= 0) disables the union and the resolver behaves exactly as before.
static char libexec_path[4096] = {0}; // MUST NOT end with '/'
static int libexec_path_len = -1;

static void set_libexec_path(const char* p)
{
	if (!p || !*p)
	{
		libexec_path[0] = '\0';
		libexec_path_len = 0;
		return;
	}
	strcpy(libexec_path, p);
	libexec_path_len = (int)strlen(libexec_path);
}
#define HAVE_LIBEXEC_SETTER 1

// The shared template path baked in at build time (== darlingserver's
// LIBEXEC_PATH). Provided to the emulation build as a compile definition; the
// fallback below keeps the hermetic unit build (which sets the template itself)
// and any build that forgets the define from breaking.
#ifndef EUNION_LIBEXEC_PATH
#define EUNION_LIBEXEC_PATH ""
#endif

static int eunion_lstat(const char* host, stat_t* st); // defined below

// Activate the union for this prefix iff the server provisioned it in E-UNION
// mode, signalled by the presence of the copy-up staging dir `$prefix/.union-work`
// (the server creates it instead of copying the 7GB template). If the marker is
// absent (route 1 / copy-mode), the template path is left unset so libexec_path_len
// stays <= 0 and every E-UNION code path is inert -- behaviour identical to
// baseline. `prefix` must already be set in prefix_path. Idempotent.
static void eunion_init_from_prefix(void)
{
	if (libexec_path_len > 0) // already initialised
		return;
	if (prefix_path_len <= 0)
		return;

	char marker[4096];
	int n = prefix_path_len;
	if (n + (int)sizeof("/.union-work") > (int)sizeof(marker))
		return;
	memcpy(marker, prefix_path, n);
	strcpy(marker + n, "/.union-work");

	stat_t st;
	if (eunion_lstat(marker, &st) != 0)
		return; // not provisioned for union -> stay inert (copy-mode)

	set_libexec_path(EUNION_LIBEXEC_PATH);
}

// Is this guest path the EXIT_PATH escape hatch rather than a union-managed path? Every caller that
// resolves an fd to a guest path must ask, because vchroot_fdpath() reports an fd that is outside
// both union layers with SUCCESS and an EXIT_PATH/<host path> result. Applying upper/lower semantics
// to such a path resolves it to <prefix>/Volumes/SystemRoot/... and
// <libexec>/Volumes/SystemRoot/..., which exist under neither root, so the union sees an empty
// directory where the caller expects the real one.
static int vchroot_is_exit_path(const char* guest)
{
	int el = (int)sizeof(EXIT_PATH) - 1;
	return strncmp(guest, EXIT_PATH, el) == 0 && (guest[el] == '\0' || guest[el] == '/');
}

// -------- E-UNION copy-on-write ------------------------------------------
//
// When a guest path that exists only in the read-only lower template is about
// to be mutated (open-for-write, truncate, chmod, rename source, create child,
// ...), it must first be materialized ("copied up") into the writable upper
// layer so the shared template is never modified. Modeled on gVisor overlay
// copy_up.go, with the cross-process safety the gVisor in-process copyMu lacks:
//
//   * recursive parent copy-up first (a lower-only parent dir is recreated up);
//   * copy into UPPER/.union-work/<tid>.<seq> fully (data+mode), then atomic
//     rename() into place -- so a concurrent reader never sees a half file;
//   * winner-takes-all: a rename/EEXIST race just means someone else copied it
//     up first, which is success (idempotent).
//
// This is the shared CoW core that both the pure-union and hardlink layering
// strategies build on (see the bead).

#ifndef LINUX_O_WRONLY
#define LINUX_O_WRONLY 01
#endif
#ifndef LINUX_O_CREAT
#define LINUX_O_CREAT 0100
#endif
#ifndef LINUX_O_EXCL
#define LINUX_O_EXCL 0200
#endif
#ifndef LINUX_EINVAL
#define LINUX_EINVAL 22
#endif
#ifndef LINUX_ENOTDIR
#define LINUX_ENOTDIR 20
#endif
#ifndef LINUX_EXDEV
#define LINUX_EXDEV 18
#endif
#ifndef LINUX_EIO
#define LINUX_EIO 5
#endif
#ifndef LINUX_EMFILE
#define LINUX_EMFILE 24
#endif
#ifndef LINUX_EOVERFLOW
#define LINUX_EOVERFLOW 75
#endif
#ifdef TEST
extern int eunion_test_fail_xattr;
#endif
#ifndef LINUX_S_IFDIR
#define LINUX_S_IFDIR 0040000
#endif
#ifndef LINUX_S_IFREG
#define LINUX_S_IFREG 0100000
#endif

extern int __simple_sprintf(char* str, const char* fmt, ...);

static int eunion_guest_path_safe(const char* guest)
{
	int depth = 0;
	const char* cursor;

	if (!guest || guest[0] != '/')
		return -LINUX_EINVAL;
	for (cursor = guest; *cursor; )
	{
		const char* end;
		int length;
		while (*cursor == '/')
			cursor++;
		if (!*cursor)
			break;
		end = cursor;
		while (*end && *end != '/')
			end++;
		length = (int)(end - cursor);
		if (length == 1 && cursor[0] == '.')
		{
			cursor = end;
			continue;
		}
		if (length == 2 && cursor[0] == '.' && cursor[1] == '.')
		{
			if (depth == 0)
				return -LINUX_EINVAL;
			depth--;
		}
		else
			depth++;
		cursor = end;
	}
	return 0;
}

// Build the host path for `guest` (a guest-absolute path, no symlink follow)
// under `root` (prefix_path or libexec_path). Returns length, or -1 on overflow.
static int eunion_host_path(const char* root, int root_len, const char* guest, char* out, int cap)
{
	/* A root base must not end in '/': component expansion appends exactly
	 * one separator, and namespace admission consumes canonical guest names. */
	int glen = root_len > 0 && guest[0] == '/' && !guest[1] ? 0 : (int)strlen(guest);
	if (eunion_guest_path_safe(guest) < 0)
		return -1;
	if (root_len + glen + 1 > cap)
		return -1;
	memcpy(out, root, root_len);
	memcpy(out + root_len, guest, glen);
	out[root_len + glen] = '\0';
	return root_len + glen;
}

static int eunion_lstat(const char* host, stat_t* st)
{
	/* stat_t is Linux stat64 on i386, not the legacy __NR_lstat layout. */
	#if defined(__NR_lstat64) && !defined(TEST)
		return LINUX_SYSCALL(__NR_lstat64, host, st);
	#elif defined(__NR_lstat)
		return LINUX_SYSCALL(__NR_lstat, host, st);
	#elif defined(__NR_newfstatat)
		return LINUX_SYSCALL(__NR_newfstatat, LINUX_AT_FDCWD, host, st, LINUX_AT_SYMLINK_NOFOLLOW);
	#else
		return LINUX_SYSCALL(__NR_fstatat64, LINUX_AT_FDCWD, host, st, LINUX_AT_SYMLINK_NOFOLLOW);
	#endif
}

static int eunion_mkdir(const char* host, unsigned int mode)
{
	#if defined(__NR_mkdir)
		return LINUX_SYSCALL(__NR_mkdir, host, mode);
	#else
		return LINUX_SYSCALL(__NR_mkdirat, LINUX_AT_FDCWD, host, mode);
	#endif
}

// Ensure every parent component of guest path `guest` exists in the upper
// layer, recreating lower-only dirs with their lower mode. `guest` includes the
// leaf; only its ancestors are created here.
static int eunion_mkparents_upper(const char* guest)
{
	char up[4096], lo[4096];
	// walk components, creating each ancestor dir in the upper layer
	int i = 0;
	while (guest[i] == '/') i++;
	for (;;)
	{
		// find end of this component
		while (guest[i] && guest[i] != '/') i++;
		if (guest[i] == '\0')
			break; // reached the leaf; nothing more to create
		// ancestor guest path = guest[0..i)
		char anc[4096];
		memcpy(anc, guest, i);
		anc[i] = '\0';

		if (eunion_host_path(prefix_path, prefix_path_len, anc, up, sizeof(up)) < 0)
			return -LINUX_ENAMETOOLONG;

		stat_t st;
		if (eunion_lstat(up, &st) == 0)
		{
			// already in upper; descend
		}
		else
		{
			// take the lower mode if available, else default 0755
			unsigned int mode = 0755;
			if (eunion_host_path(libexec_path, libexec_path_len, anc, lo, sizeof(lo)) >= 0)
			{
				stat_t ls;
				if (eunion_lstat(lo, &ls) == 0)
					mode = ls.st_mode & 07777;
			}
			int r = eunion_mkdir(up, mode);
			if (r < 0 && r != -LINUX_EEXIST)
				return r;
		}

		while (guest[i] == '/') i++;
	}
	return 0;
}

#ifndef LINUX_ERANGE
#define LINUX_ERANGE 34
#endif
#ifndef LINUX_ENOSYS
#define LINUX_ENOSYS 38
#endif
#ifndef LINUX_O_NOFOLLOW
#define LINUX_O_NOFOLLOW 0400000
#endif
#ifndef LINUX_O_PATH
#define LINUX_O_PATH 010000000
#endif
#ifndef LINUX_AT_REMOVEDIR
#define LINUX_AT_REMOVEDIR 0x200
#endif

// Copy-up buffers use native mappings, not the guest allocator. Small native
// xattr lists and values stay on the stack; mappings are only the overflow path.
static int eunion_copy_buffer_map(size_t size, char** buffer)
{
#ifdef TEST
	void* mapping = mmap(0, size, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (mapping == MAP_FAILED)
		return -errno;
#else
#ifdef __NR_mmap2
	const int mmap_call = __NR_mmap2;
#else
	const int mmap_call = __NR_mmap;
#endif
	void* mapping = (void*)LINUX_SYSCALL(mmap_call, 0, size,
		LINUX_PROT_READ | LINUX_PROT_WRITE,
		LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS, -1, 0);
	if ((unsigned long)mapping > (unsigned long)-4096)
		return (int)(long)mapping;
#endif
	*buffer = mapping;
	return 0;
}

// Copy extended attributes from src fd to dst fd on copy-up (user.* carry app
// metadata). We DROP security.capability: a file capability is setuid-equivalent,
// and a copy-up must not smuggle privilege into the writable prefix (overlay's
// userxattr mode and gVisor both clear it on a data copy-up). Overlay-private
// markers (our user.union.*) are never present on a lower-layer source, so they
// need no filtering. Any other metadata failure aborts publication: a partial
// metadata copy is not a valid replacement for the lower object.
static int eunion_copy_xattrs(int sfd, int dfd)
{
#if defined(__NR_flistxattr) && defined(__NR_fgetxattr) && defined(__NR_fsetxattr)
	char names_scratch[4096], value_scratch[1024];
	char* names = names_scratch;
	char* value = value_scratch;
	size_t names_size = sizeof(names_scratch), value_size = sizeof(value_scratch);
	int rv = 0;
	int ln = LINUX_SYSCALL(__NR_flistxattr, sfd, names, names_size);
	if (ln == -LINUX_ERANGE)
	{
		ln = LINUX_SYSCALL(__NR_flistxattr, sfd, 0, 0);
		if (ln < 0) { rv = ln; goto done; }
		if ((size_t)ln > names_size)
		{
			names_size = (size_t)ln;
			rv = eunion_copy_buffer_map(names_size, &names);
			if (rv < 0) goto done;
		}
		ln = LINUX_SYSCALL(__NR_flistxattr, sfd, names, names_size);
	}
	if (ln < 0) { rv = ln; goto done; }
	for (int off = 0; off < ln;)
	{
		const char* name = names + off;
		int nlen = 0;
		while (off + nlen < ln && name[nlen])
			nlen++;
		if (off + nlen == ln) { rv = -LINUX_EIO; goto done; }
		off += nlen + 1;
		if (!nlen || strcmp(name, "security.capability") == 0)
			continue;
		int vn = LINUX_SYSCALL(__NR_fgetxattr, sfd, name, value, value_size);
		if (vn == -LINUX_ERANGE)
		{
			vn = LINUX_SYSCALL(__NR_fgetxattr, sfd, name, 0, 0);
			if (vn < 0) { rv = vn; goto done; }
			if ((size_t)vn > value_size)
			{
				char* larger;
				rv = eunion_copy_buffer_map((size_t)vn, &larger);
				if (rv < 0) goto done;
				if (value != value_scratch)
					LINUX_SYSCALL(__NR_munmap, value, value_size);
				value = larger;
				value_size = (size_t)vn;
			}
			vn = LINUX_SYSCALL(__NR_fgetxattr, sfd, name, value, value_size);
		}
		if (vn < 0) { rv = vn; goto done; }
		rv = LINUX_SYSCALL(__NR_fsetxattr, dfd, name, value, vn, 0);
		if (rv < 0) goto done;
	}
done:
	if (value != value_scratch)
		LINUX_SYSCALL(__NR_munmap, value, value_size);
	if (names != names_scratch)
		LINUX_SYSCALL(__NR_munmap, names, names_size);
	return rv;
#else
	(void)sfd; (void)dfd;
	return -LINUX_ENOSYS;
#endif
}

// Copy-up snapshots timestamps from the same opened inode as data and xattrs.
// The host stat (TEST) exposes timespecs; the Linux ABI exposes flat fields.
static void eunion_stat_mtime(const stat_t* st, long* sec, long* nsec)
{
#ifdef TEST
	*sec  = (long) st->st_mtim.tv_sec;
	*nsec = (long) st->st_mtim.tv_nsec;
#else
	*sec  = (long) st->st_mtime;
	*nsec = (long) st->st_mtime_nsec;
#endif
}

static void eunion_stat_atime(const stat_t* st, long* sec, long* nsec)
{
#ifdef TEST
	*sec  = (long) st->st_atim.tv_sec;
	*nsec = (long) st->st_atim.tv_nsec;
#else
	*sec  = (long) st->st_atime;
	*nsec = (long) st->st_atime_nsec;
#endif
}

enum eunion_copy_state
{
	EUNION_COPY_PREPARED,
	EUNION_COPY_STAGED,
	EUNION_COPY_PUBLISHED,
	EUNION_COPY_WINNER,
	EUNION_COPY_ABORTED,
};

struct eunion_copy_stage
{
	enum eunion_copy_state state;
	int directory;
	char path[4096];
};

static int eunion_copy_stage_prepare(struct eunion_copy_stage* stage, int directory)
{
	stage->state = EUNION_COPY_PREPARED;
	stage->directory = directory;
	char work[4096];
	int n = __simple_snprintf(work, sizeof(work), "%s/.union-work", prefix_path);
	if (n < 0 || n >= (int)sizeof(work))
		return -LINUX_ENAMETOOLONG;
	int rv = eunion_mkdir(work, 0700);
	if (rv < 0 && rv != -LINUX_EEXIST)
		return rv;
	static unsigned long seq = 0;
	int tid = LINUX_SYSCALL(__NR_gettid);
	if (tid < 0)
		return tid;
	unsigned long serial = __atomic_fetch_add(&seq, 1, __ATOMIC_RELAXED);
	n = __simple_snprintf(stage->path, sizeof(stage->path),
		"%s/cu.%d.%lu", work, tid, serial);
	if (n < 0 || n >= (int)sizeof(stage->path))
		return -LINUX_ENAMETOOLONG;
	return 0;
}

static int eunion_copy_stage_abort(struct eunion_copy_stage* stage, int error)
{
	if (stage->state == EUNION_COPY_STAGED || stage->state == EUNION_COPY_WINNER)
	{
		int cleanup = LINUX_SYSCALL(__NR_unlinkat, LINUX_AT_FDCWD,
			stage->path, stage->directory ? LINUX_AT_REMOVEDIR : 0);
		if (cleanup < 0 && error == 0)
			error = cleanup;
	}
	stage->state = EUNION_COPY_ABORTED;
	return error;
}

static int eunion_copy_stage_publish(struct eunion_copy_stage* stage, const char* destination)
{
	if (stage->state != EUNION_COPY_STAGED)
		return -LINUX_EINVAL;
#ifdef TEST
	// Deterministic scheduler seam; absent entirely from shipping code.
	extern void (*eunion_test_before_publish)(const char* destination);
	if (eunion_test_before_publish)
		eunion_test_before_publish(destination);
#endif
	// Linux RENAME_NOREPLACE: only the actual EEXIST result is a concurrent
	// winner. Never turn an unrelated publication error into apparent success.
	enum { EUNION_RENAME_NOREPLACE = 1 };
	int rv = LINUX_SYSCALL(__NR_renameat2, LINUX_AT_FDCWD, stage->path,
		LINUX_AT_FDCWD, destination, EUNION_RENAME_NOREPLACE);
	if (rv == 0)
	{
		stage->state = EUNION_COPY_PUBLISHED;
		return 0;
	}
	if (rv == -LINUX_EEXIST)
	{
		stage->state = EUNION_COPY_WINNER;
		int cleanup = LINUX_SYSCALL(__NR_unlinkat, LINUX_AT_FDCWD,
			stage->path, stage->directory ? LINUX_AT_REMOVEDIR : 0);
		if (cleanup == 0)
			return 0;
		stage->state = EUNION_COPY_ABORTED;
		return cleanup;
	}
	return eunion_copy_stage_abort(stage, rv);
}

static int eunion_copy_times(int fd, const char* path, int flags, const stat_t* source)
{
#if defined(__NR_utimensat)
	struct { long tv_sec; long tv_nsec; } ts[2];
	eunion_stat_atime(source, &ts[0].tv_sec, &ts[0].tv_nsec);
	eunion_stat_mtime(source, &ts[1].tv_sec, &ts[1].tv_nsec);
	return LINUX_SYSCALL(__NR_utimensat, fd, path, ts, flags);
#else
	(void)fd; (void)path; (void)flags; (void)source;
	return -LINUX_ENOSYS;
#endif
}

static int eunion_copy_metadata(int sfd, int dfd, const stat_t* source, unsigned int mode)
{
	int rv;
	// Retain the unprivileged ownership policy: foreign ownership may be
	// refused with EPERM. Other native failures are not successful copy-up.
#if defined(__NR_fchown32)
	rv = LINUX_SYSCALL(__NR_fchown32, dfd, source->st_uid, source->st_gid);
#elif defined(__NR_fchown)
	rv = LINUX_SYSCALL(__NR_fchown, dfd, source->st_uid, source->st_gid);
#else
	rv = -LINUX_ENOSYS;
#endif
	if (rv < 0 && rv != -LINUX_EPERM)
		return rv;
	// chown can clear setid; set the final mode afterwards. Regular copies
	// always strip setid, and all chmod failures abort before publication.
	rv = LINUX_SYSCALL(__NR_fchmod, dfd, mode);
	if (rv < 0)
		return rv;
#ifdef TEST
	if (eunion_test_fail_xattr > 0)
	{
		eunion_test_fail_xattr--;
		return -LINUX_EIO;
	}
#endif
	rv = eunion_copy_xattrs(sfd, dfd);
	if (rv < 0)
		return rv;
	return eunion_copy_times(dfd, (const char*)0, 0, source);
}

// The caller owns sfd, already opened through the pinned lower inode. No
// pathname is reopened here: data, metadata and xattrs share that identity.
static int eunion_copy_regular_owned(int sfd, const char* dst_host, const stat_t* src_st,
	int* published)
{
	if (published)
		*published = 0;
	struct eunion_copy_stage stage;
	int rv = eunion_copy_stage_prepare(&stage, 0);
	if (rv < 0)
		return rv;
	int dfd = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, stage.path,
		LINUX_O_WRONLY | LINUX_O_CREAT | LINUX_O_EXCL | LINUX_O_CLOEXEC, 0600);
	if (dfd < 0)
		return eunion_copy_stage_abort(&stage, dfd);
	stage.state = EUNION_COPY_STAGED;
	dfd = eunion_retain_fd(dfd, 0);
	if (dfd < 0)
		return eunion_copy_stage_abort(&stage, dfd);
	char buf[65536];
	for (;;)
	{
		int n = LINUX_SYSCALL(__NR_read, sfd, buf, sizeof(buf));
		if (n < 0) { rv = n; goto done; }
		if (n == 0) break;
		int off = 0;
		while (off < n)
		{
			int w = LINUX_SYSCALL(__NR_write, dfd, buf + off, n - off);
			if (w <= 0) { rv = w < 0 ? w : -LINUX_EIO; goto done; }
			off += w;
		}
	}
	rv = eunion_copy_metadata(sfd, dfd, src_st, src_st->st_mode & 0777);
done:
	{
		int close_result = eunion_release_fd(dfd);
		if (rv == 0 && close_result < 0)
			rv = close_result;
	}
	if (rv < 0)
		return eunion_copy_stage_abort(&stage, rv);
	rv = eunion_copy_stage_publish(&stage, dst_host);
	if (published && stage.state == EUNION_COPY_PUBLISHED)
		*published = 1;
	return rv;
}

static int eunion_copy_regular(int sfd, const char* dst_host, const stat_t* src_st)
{
	return eunion_copy_regular_owned(sfd, dst_host, src_st, 0);
}

// Copy up `guest` (a guest-absolute path) from the lower template into the
// upper layer if it lives only in the lower layer. Returns 0 if the object is
// (now) present in the upper layer, a negative Linux errno otherwise.
static int eunion_copyup_owned(const char* guest, int* published)
{
	if (published)
		*published = 0;
	if (libexec_path_len <= 0 || prefix_path_len < 0)
		return -LINUX_ENOENT;

	char up[4096], lo[4096];
	if (eunion_host_path(prefix_path, prefix_path_len, guest, up, sizeof(up)) < 0)
		return -LINUX_ENAMETOOLONG;
	stat_t upper;
	int rv = eunion_lstat(up, &upper);
	if (rv == 0)
		return 0;
	if (rv != -LINUX_ENOENT)
		return rv;
	if (eunion_host_path(libexec_path, libexec_path_len, guest, lo, sizeof(lo)) < 0)
		return -LINUX_ENAMETOOLONG;

	// O_PATH pins the nofollow source before deciding its type. Reopening the
	// procfs fd for data access cannot accidentally select a renamed replacement.
	int source = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, lo,
		LINUX_O_PATH | LINUX_O_NOFOLLOW | LINUX_O_CLOEXEC, 0);
	if (source < 0)
		return source;
	source = eunion_retain_fd(source, 0);
	if (source < 0)
		return source;
	stat_t lower;
#ifdef __NR_fstat64
	rv = LINUX_SYSCALL(__NR_fstat64, source, &lower);
#else
	rv = LINUX_SYSCALL(__NR_fstat, source, &lower);
#endif
	if (rv < 0)
		goto close_source;
	unsigned int fmt = lower.st_mode & LINUX_S_IFMT;
	if (fmt != LINUX_S_IFDIR && fmt != LINUX_S_IFREG && fmt != LINUX_S_IFLNK)
	{
		rv = -LINUX_EPERM;
		goto close_source;
	}
	rv = eunion_mkparents_upper(guest);
	if (rv < 0)
		goto close_source;

	if (fmt == LINUX_S_IFREG || fmt == LINUX_S_IFDIR)
	{
		char pinned[64];
		int n = __simple_snprintf(pinned, sizeof(pinned), "/proc/self/fd/%d", source);
		if (n < 0 || n >= (int)sizeof(pinned))
		{
			rv = -LINUX_ENAMETOOLONG;
			goto close_source;
		}
		int sfd = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, pinned,
			LINUX_O_RDONLY | LINUX_O_CLOEXEC, 0);
		if (sfd < 0) { rv = sfd; goto close_source; }
		sfd = eunion_retain_fd(sfd, 0);
		if (sfd < 0) { rv = sfd; goto close_source; }
		if (fmt == LINUX_S_IFREG)
			rv = eunion_copy_regular_owned(sfd, up, &lower, published);
		else
		{
			// Directories remain lazy merges, but their own metadata must be
			// complete before a directory becomes visible in the upper layer.
			struct eunion_copy_stage stage;
			rv = eunion_copy_stage_prepare(&stage, 1);
			if (rv == 0)
			{
				rv = eunion_mkdir(stage.path, 0700);
				if (rv == 0)
				{
					stage.state = EUNION_COPY_STAGED;
					int dfd = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD,
						stage.path, LINUX_O_RDONLY | LINUX_O_NOFOLLOW | LINUX_O_CLOEXEC, 0);
					dfd = eunion_retain_fd(dfd, 0);
					if (dfd < 0)
						rv = dfd;
					else
					{
						rv = eunion_copy_metadata(sfd, dfd, &lower, lower.st_mode & 07777);
						int close_result = eunion_release_fd(dfd);
						if (rv == 0 && close_result < 0)
							rv = close_result;
					}
				}
				rv = rv < 0 ? eunion_copy_stage_abort(&stage, rv) :
					eunion_copy_stage_publish(&stage, up);
				if (published && stage.state == EUNION_COPY_PUBLISHED)
					*published = 1;
			}
		}
		eunion_release_fd(sfd);
	}
	else
	{
		char link[4096];
		int n = LINUX_SYSCALL(__NR_readlinkat, source, "", link, sizeof(link));
		if (n < 0) { rv = n; goto close_source; }
		if (n >= (int)sizeof(link)) { rv = -LINUX_ENAMETOOLONG; goto close_source; }
		link[n] = '\0';
		struct eunion_copy_stage stage;
		rv = eunion_copy_stage_prepare(&stage, 0);
		if (rv < 0)
			goto close_source;
		rv = LINUX_SYSCALL(__NR_symlinkat, link, LINUX_AT_FDCWD, stage.path);
		if (rv == 0)
		{
			stage.state = EUNION_COPY_STAGED;
			rv = eunion_copy_times(LINUX_AT_FDCWD, stage.path,
				LINUX_AT_SYMLINK_NOFOLLOW, &lower);
		}
		rv = rv < 0 ? eunion_copy_stage_abort(&stage, rv) :
			eunion_copy_stage_publish(&stage, up);
		if (published && stage.state == EUNION_COPY_PUBLISHED)
			*published = 1;
	}
close_source:
	eunion_release_fd(source);
	return rv;
}

static int vchroot_copyup(const char* guest)
{
	return eunion_copyup_owned(guest, 0);
}

// Recursively copy up a guest subtree into the upper layer (node + ALL
// descendants). Plain vchroot_copyup() is LAZY for directories -- it recreates
// the dir empty and lets the resolver merge contents on demand. That laziness
// is correct for an in-place write, but WRONG for rename(): rename physically
// moves the upper directory and then whiteouts the source name, after which the
// lazy lower-merge no longer applies -- so any descendant left only in the
// template would vanish. rename of a lower-only dir must therefore deep-copy the
// whole subtree first. (gVisor copy_up.go F.3: copy-up src + all descendants
// before the host rename.)
#ifndef LINUX_O_DIRECTORY
#define LINUX_O_DIRECTORY 0200000
#endif
static int eunion_manage(const char* guest); // defined with the write-op helpers

static int vchroot_copyup_tree(const char* guest)
{
	if (!eunion_manage(guest))
		return 0;

	int r = vchroot_copyup(guest);
	if (r < 0)
		return (r == -LINUX_ENOENT) ? 0 : r;

	// only directories have descendants to recurse into
	char lo[4096];
	if (eunion_host_path(libexec_path, libexec_path_len, guest, lo, sizeof(lo)) < 0)
		return 0; // not in template: nothing more to pull up
	stat_t lst;
	if (eunion_lstat(lo, &lst) != 0)
		return 0;
	if ((lst.st_mode & LINUX_S_IFMT) != LINUX_S_IFDIR)
		return 0;

	int fd = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, lo,
		LINUX_O_RDONLY | LINUX_O_DIRECTORY, 0);
	if (fd < 0)
		return 0; // best-effort; the dir itself is already up
	fd = eunion_retain_fd(fd, 0);
	if (fd < 0)
		return fd;

	int glen = (int)strlen(guest);
	char dbuf[8192];
	for (;;)
	{
		int n = LINUX_SYSCALL(__NR_getdents64, fd, dbuf, sizeof(dbuf));
		if (n <= 0)
			break;
		int off = 0;
		while (off < n)
		{
			struct linux_dirent64* de = (struct linux_dirent64*)(dbuf + off);
			off += de->d_reclen;
			const char* nm = de->d_name;
			if (nm[0] == '.' && (nm[1] == '\0' || (nm[1] == '.' && nm[2] == '\0')))
				continue;
			// build child guest path = guest + "/" + name
			char child[4096];
			int nl = (int)strlen(nm);
			if (glen + 1 + nl + 1 > (int)sizeof(child))
				continue; // too long: skip (best-effort PoC)
			memcpy(child, guest, glen);
			int ci = glen;
			if (ci == 0 || child[ci-1] != '/')
				child[ci++] = '/';
			memcpy(child + ci, nm, nl + 1);
			int cr = vchroot_copyup_tree(child);
			if (cr < 0) { eunion_release_fd(fd); return cr; }
		}
	}
	return eunion_release_fd(fd);
}

// -------- E-UNION whiteout + opaque markers ------------------------------
//
// The translator runs as uid 0 INSIDE the container but is NOT real host root,
// so the overlayfs/gVisor default encodings are unavailable to us:
//   * char-dev(0,0) whiteouts need CAP_MKNOD;
//   * trusted.overlay.* xattrs need CAP_SYS_ADMIN.
// gVisor hit the same wall and falls back to user.overlay.* (its `userxattr`
// mode). We do the same, unprivileged:
//   * whiteout = an empty placeholder REGULAR file at the upper path carrying
//     the xattr `user.union.whiteout=y`. A guest path whose upper object is a
//     whiteout reads as ENOENT and does NOT fall through to the lower layer.
//   * opaque  = the xattr `user.union.opaque=y` on an upper directory; its
//     lower namesake is not merged in.
// user.* xattrs are settable by the file owner without privilege on ext4.

static const char EUNION_WH_XATTR[]     = "user.union.whiteout";
static const char EUNION_OPAQUE_XATTR[] = "user.union.opaque";

#ifdef TEST
int eunion_test_fail_whiteout;
int eunion_test_fail_xattr;
void (*eunion_test_before_publish)(const char* destination);
#endif

// E-UNION reserves the `user.union.` xattr namespace for its own overlay-private
// markers (whiteout/opaque). The guest must never be able to FORGE a marker (a
// setxattr/removexattr that would fabricate or clear a whiteout/opaque and so
// resurrect a deleted name or unhide a lower subtree), nor OBSERVE one (a
// getxattr/listxattr that would leak the union's internal bookkeeping). The
// syscall-emulation xattr sites call this predicate to reject (set/remove ->
// EPERM) or hide (get -> ENOATTR, list -> filtered) any name in the namespace.
// Returns 1 if `name` is in the reserved `user.union.` namespace, else 0.
static const char EUNION_MARKER_NS[] = "user.union.";
int vchroot_xattr_is_marker(const char* name)
{
	if (!name)
		return 0;
	// Reserved iff the name begins with the full "user.union." namespace prefix
	// (the trailing dot is significant: "user.unionX" is a distinct guest-legal
	// name, NOT a marker). strncmp over the prefix length tests exactly that
	// boundary -- a bare "user.union" or "user.unionX" both differ before or at
	// the dot and so are not matched.
	int nslen = (int)sizeof(EUNION_MARKER_NS) - 1; // strlen("user.union.")
	return strncmp(name, EUNION_MARKER_NS, nslen) == 0;
}

#ifndef LINUX_O_DIRECTORY
#define LINUX_O_DIRECTORY 0200000
#endif

// returns 1 if host path `host` carries xattr `name` == "y", else 0
static int eunion_has_marker(const char* host, const char* name)
{
	char val[4];
	#if defined(__NR_lgetxattr)
		int n = LINUX_SYSCALL(__NR_lgetxattr, host, name, val, sizeof(val));
	#else
		int n = LINUX_SYSCALL(__NR_getxattr, host, name, val, sizeof(val));
	#endif
	return (n >= 1 && val[0] == 'y');
}

static int eunion_resolver_path_status(void* context, const char* host)
{
	stat_t st;
	(void)context;
	return eunion_lstat(host, &st);
}

static int eunion_resolver_marker_status(void* context, const char* host,
	const char* marker)
{
	(void)context;
	return eunion_has_marker(host, marker);
}

static int eunion_resolver_path_kind(void* context, const char* host)
{
	stat_t st;
	(void)context;
	int status = eunion_lstat(host, &st);
	if (status < 0)
		return status;
	return (st.st_mode & LINUX_S_IFMT) == LINUX_S_IFDIR
		? EUNION_RESOLVER_DIRECTORY
		: EUNION_RESOLVER_NON_DIRECTORY;
}

static struct eunion_resolver eunion_current_resolver(void)
{
	return (struct eunion_resolver) {
		.upper_root = prefix_path,
		.lower_root = libexec_path_len > 0 ? libexec_path : NULL,
		.whiteout_marker = EUNION_WH_XATTR,
		.opaque_marker = EUNION_OPAQUE_XATTR,
		.missing_status = -LINUX_ENOENT,
		.not_directory_status = -LINUX_ENOTDIR,
		.ops = {
			.path_status = eunion_resolver_path_status,
			.marker_status = eunion_resolver_marker_status,
			.path_kind = eunion_resolver_path_kind,
		},
	};
}

static int eunion_set_marker(const char* host, const char* name)
{
	#if defined(__NR_lsetxattr)
		return LINUX_SYSCALL(__NR_lsetxattr, host, name, "y", 1, 0);
	#else
		return LINUX_SYSCALL(__NR_setxattr, host, name, "y", 1, 0);
	#endif
}

// Is this a guest path we union-manage? (absolute, and a prefix is configured)
static int eunion_manage(const char* guest)
{
	return libexec_path_len > 0 && prefix_path_len >= 0
		&& guest && guest[0] == '/';
}


// Materialize a guest DIRECTORY path in the upper layer, following any symlink at
// the final component to its REAL target dir. A create lands at <parent>/<leaf>,
// and the kernel resolves the parent's symlinks before creating; so it is not
// enough to copy up a symlinked parent as a symlink -- the link's TARGET dir must
// also exist in the upper, or open(O_CREAT) follows the upper symlink into a
// directory that is absent from the upper layer and fails ENOENT. (Real example:
// /tmp -> private/tmp; `touch /tmp/x` copied up the /tmp symlink but never
// materialized private/tmp.) Resolves a chain of dir symlinks (bounded), copying
// up each link and finally its target real dir. Returns 0 on success (or if the
// path is absent in both layers -- the create will make it), negative on error.
static int eunion_copyup_dir_resolved(const char* dir)
{
	char cur[4096];
	int n = (int)strlen(dir);
	if (n + 1 > (int)sizeof(cur))
		return -LINUX_ENAMETOOLONG;
	memcpy(cur, dir, n + 1);

	// bound symlink chains (same limit as the resolver's MAX_SYMLINK_DEPTH, which
	// is defined later in the file).
	#define EUNION_MAX_DIR_SYMLINK_HOPS 10
	for (int hop = 0; hop <= EUNION_MAX_DIR_SYMLINK_HOPS; hop++)
	{
		// copy up this path component as-is (a symlink copies up as a symlink;
		// a real dir copies up as a dir). Absent-in-both -> the create makes it.
		int r = vchroot_copyup(cur);
		if (r < 0 && r != -LINUX_ENOENT)
			return r;

		// Copy-up has selected the effective upper object. A lower symlink may
		// be masked by an existing upper directory and must not redirect it.
		char up[4096];
		if (eunion_host_path(prefix_path, prefix_path_len, cur, up, sizeof(up)) < 0)
			return -LINUX_ENAMETOOLONG;
		stat_t ust;
		if (eunion_lstat(up, &ust) != 0)
			return 0; // absent in both layers: nothing more to resolve
		if ((ust.st_mode & LINUX_S_IFMT) != LINUX_S_IFLNK)
			return 0; // a real dir (or file): done

		// read the symlink target and rebase it to a guest-absolute dir path.
		char link[4096];
		#if defined(__NR_readlink)
			int ln = LINUX_SYSCALL(__NR_readlink, up, link, sizeof(link) - 1);
		#else
			int ln = LINUX_SYSCALL(__NR_readlinkat, LINUX_AT_FDCWD, up, link, sizeof(link) - 1);
		#endif
		if (ln < 0)
			return ln;
		link[ln] = '\0';

		char next[4096];
		if (link[0] == '/')
		{
			// absolute target: it is already a guest-absolute path
			if (ln + 1 > (int)sizeof(next))
				return -LINUX_ENAMETOOLONG;
			memcpy(next, link, ln + 1);
		}
		else
		{
			// relative target: resolve against cur's PARENT dir
			int slash = -1;
			for (int i = 0; cur[i]; i++)
				if (cur[i] == '/') slash = i;
			int base = (slash <= 0) ? 0 : slash; // keep leading '/'; "" if root-level
			if (base + 1 + ln + 1 > (int)sizeof(next))
				return -LINUX_ENAMETOOLONG;
			memcpy(next, cur, base);
			next[base] = '/';
			memcpy(next + base + 1, link, ln + 1);
		}
		if (eunion_guest_path_safe(next) < 0)
			return -LINUX_EINVAL;
		// loop to materialize the (possibly again-symlinked) target dir
		memcpy(cur, next, strlen(next) + 1);
	}
	return -LINUX_ELOOP; // too many symlink hops
}

// Copy the guest path's PARENT directory up into the writable upper layer. Used
// before a create/rename so the new entry lands in the upper, not the template.
// No-op success if there is no parent (root) or the path is unmanaged.
static int eunion_copyup_parent(const char* guest)
{
	if (!eunion_manage(guest))
		return 0;
	// find the last '/'
	int last = -1;
	for (int i = 0; guest[i]; i++)
		if (guest[i] == '/') last = i;
	if (last <= 0)
		return 0; // parent is "/" (root): always present in upper
	char parent[4096];
	if (last >= (int)sizeof(parent))
		return -LINUX_ENAMETOOLONG;
	memcpy(parent, guest, last);
	parent[last] = '\0';
	// Resolve symlinks at the parent so the link's REAL target dir is materialized
	// in the upper layer, not just a symlink pointing at an absent target (else a
	// create through the symlinked parent would ENOENT). eunion_copyup_dir_resolved
	// already treats absent-in-both as success (the create makes it).
	return eunion_copyup_dir_resolved(parent);
}

static void eunion_fd_namespace_changed(const struct eunion_mutation*);
static int vchroot_readdir_merge(const char* guest, char* out, int cap);
#include "eunion_mutation.inc"
#include "eunion_fd_state.inc"


// Growable name storage uses private mappings, not a guest allocator: fork
// inherits valid COW storage without depending on allocator or atfork locks.
// Keep the mapping length with the allocation, immutable after publication.
struct eunion_name_storage
{
	size_t length;
	char data[];
};

struct eunion_name_buffer
{
	char* data;
	size_t capacity;
	size_t used;
	int count;
	int growable;
};

static void eunion_name_storage_release(char* data)
{
	if (!data)
		return;
	struct eunion_name_storage* storage = (struct eunion_name_storage*)
		(data - __builtin_offsetof(struct eunion_name_storage, data));
	LINUX_SYSCALL(__NR_munmap, storage, storage->length);
}

static void eunion_name_buffer_release(struct eunion_name_buffer* buffer)
{
	char* data = buffer->growable ? buffer->data : 0;
	// Detach before unmapping so fork cannot inherit an unmapped owner.
	buffer->data = 0;
	buffer->capacity = buffer->used = 0;
	buffer->count = 0;
	eunion_name_storage_release(data);
}

static int eunion_name_buffer_grow(struct eunion_name_buffer* buffer, size_t required)
{
	if (!buffer->growable)
		return -LINUX_EOVERFLOW;
	size_t maximum = (size_t)-1 - sizeof(struct eunion_name_storage);
	if (required > maximum)
		return -LINUX_EOVERFLOW;
	size_t capacity = buffer->capacity ? buffer->capacity : 4096;
	while (capacity < required)
	{
		if (capacity > maximum / 2)
		{
			capacity = required;
			break;
		}
		capacity *= 2;
	}
	size_t length = sizeof(struct eunion_name_storage) + capacity;
	struct eunion_name_storage* storage;
#ifdef TEST
	// The TEST LINUX_SYSCALL wrapper returns int, which cannot hold a pointer.
	storage = mmap(0, length, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (storage == MAP_FAILED)
		return -errno;
#else
#ifdef __NR_mmap2
	const int mmap_call = __NR_mmap2;
#else
	const int mmap_call = __NR_mmap;
#endif
	storage = (void*)LINUX_SYSCALL(mmap_call, 0, length,
		LINUX_PROT_READ | LINUX_PROT_WRITE,
		LINUX_MAP_PRIVATE | LINUX_MAP_ANONYMOUS, -1, 0);
	if ((unsigned long)storage > (unsigned long)-4096)
		return (int)(long)storage;
#endif
	storage->length = length;
	if (buffer->used)
		memcpy(storage->data, buffer->data, buffer->used);
	char* previous = buffer->data;
	buffer->data = storage->data;
	buffer->capacity = capacity;
	eunion_name_storage_release(previous);
	return 0;
}

// Is `name` present in a NUL-separated set?
static int name_in_set(const struct eunion_name_buffer* buffer, const char* name)
{
	const char* p = buffer->data;
	for (int i = 0; i < buffer->count; i++)
	{
		if (strcmp(p, name) == 0)
			return 1;
		p += strlen(p) + 1;
	}
	return 0;
}

// Append without truncation: bounded buffers fail explicitly, owned buffers
// grow geometrically. A failed allocation leaves the previous buffer intact.
static int eunion_emit_name(struct eunion_name_buffer* buffer, const char* name)
{
	if (name_in_set(buffer, name))
		return 0;
	size_t nlen = strlen(name) + 1;
	if (buffer->count == __INT_MAX__ || buffer->used > (size_t)-1 - nlen)
		return -LINUX_EOVERFLOW;
	size_t required = buffer->used + nlen;
	if (required > buffer->capacity)
	{
		int result = eunion_name_buffer_grow(buffer, required);
		if (result < 0)
			return result;
	}
	memcpy(buffer->data + buffer->used, name, nlen);
	buffer->used = required;
	buffer->count++;
	return 1;
}

// Upper wins on name clash; physical whiteouts hide the lower namesake;
// an opaque upper directory is not merged with the lower.
static int eunion_readdir_merge(const char* guest,
		struct eunion_name_buffer* visible, struct eunion_name_buffer* hidden)
{
	if (prefix_path_len < 0)
		return -LINUX_ENOENT;

	int result = 0;
	char up[4096], lo[4096];
	if (eunion_host_path(prefix_path, prefix_path_len, guest, up, sizeof(up)) < 0)
		return -LINUX_ENAMETOOLONG;

	// 1. upper layer: emit non-whiteout names; record whiteout names so the
	//    lower namesake is suppressed (tracked in a separate seen-set).
	{
		int dfd = eunion_retain_fd(LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, up, LINUX_O_RDONLY | LINUX_O_DIRECTORY | LINUX_O_CLOEXEC, 0), 0);
		if (dfd >= 0)
		{
			char dirents[8192];
			int len;
			while ((len = LINUX_SYSCALL(__NR_getdents64, dfd, dirents, sizeof(dirents))) > 0)
			{
				int pos = 0;
				while (pos < len)
				{
					struct linux_dirent64* de = (struct linux_dirent64*) &dirents[pos];
					pos += de->d_reclen;
					const char* nm = de->d_name;
					if (nm[0] == '.' && (nm[1] == '\0' || (nm[1] == '.' && nm[2] == '\0')))
						continue;
					if (!strcmp(guest, "/") && !strcmp(nm, ".union-work")) continue;

					char child[4096];
					int hl = (int)strlen(up), nl = (int)strlen(nm);
					if (hl + 1 + nl + 1 > (int)sizeof(child))
					{
						result = -LINUX_ENAMETOOLONG;
						goto upper_done;
					}
					memcpy(child, up, hl); child[hl] = '/'; memcpy(child + hl + 1, nm, nl + 1);

					result = eunion_emit_name(
						eunion_has_marker(child, EUNION_WH_XATTR) ? hidden : visible, nm);
					if (result < 0)
						goto upper_done;
				}
			}
			result = len;
upper_done: ;
			int closed = eunion_release_fd(dfd);
			if (result >= 0 && closed < 0) result = closed;
			if (result < 0)
				return result;
		}
		else if (dfd != -LINUX_ENOENT && dfd != -LINUX_ENOTDIR)
			return dfd;

		// 2. opaque upper dir -> do not merge lower
		if (eunion_has_marker(up, EUNION_OPAQUE_XATTR))
			return visible->count;
	}

	// 3. lower layer: emit names not already visible (upper wins) and not
	//    whited-out.
	if (libexec_path_len > 0)
	{
		if (eunion_host_path(libexec_path, libexec_path_len, guest, lo, sizeof(lo)) < 0)
			return -LINUX_ENAMETOOLONG;
		int dfd = eunion_retain_fd(LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, lo, LINUX_O_RDONLY | LINUX_O_DIRECTORY | LINUX_O_CLOEXEC, 0), 0);
		if (dfd >= 0)
		{
			char dirents[8192];
			int len;
			while ((len = LINUX_SYSCALL(__NR_getdents64, dfd, dirents, sizeof(dirents))) > 0)
			{
				int pos = 0;
				while (pos < len)
				{
					struct linux_dirent64* de = (struct linux_dirent64*) &dirents[pos];
					pos += de->d_reclen;
					const char* nm = de->d_name;
					if (nm[0] == '.' && (nm[1] == '\0' || (nm[1] == '.' && nm[2] == '\0')))
						continue;
					if (!strcmp(guest, "/") && !strcmp(nm, ".union-work")) continue;
					// suppressed by a whiteout in the upper?
					if (name_in_set(hidden, nm))
						continue;
					result = eunion_emit_name(visible, nm);
					if (result < 0)
						goto lower_done;
				}
			}
			result = len;
lower_done: ;
			int closed = eunion_release_fd(dfd);
			if (result >= 0 && closed < 0) result = closed;
			if (result < 0)
				return result;
		}
		else if (dfd != -LINUX_ENOENT && dfd != -LINUX_ENOTDIR)
			return dfd;
	}

	return visible->count;
}

// Bounded API: no successful partial listing on capacity exhaustion.
//
// `guest` is a PATH, not an fd, so unlike vchroot_getdents_merge() this entry point can NEVER
// fall back to the kernel's raw listing: it holds no descriptor for the directory. Its caller
// must therefore never hand it an EXIT_PATH escape-hatch path. The union has no upper and no
// lower root for such a path, so the merge would find neither, return an empty listing with NO
// error, and the caller could not tell that apart from a genuinely empty directory -- the exact
// silent-empty failure an out-of-union directory caused on the fd-keyed path. Refuse the hatch
// loudly instead of lying: an out-of-union caller already holds the fd and must ask the kernel
// directly (vchroot_getdents_merge() / raw getdents64), where the raw pass-through applies.
static int vchroot_readdir_merge(const char* guest, char* out, int cap)
{
	if (!out || cap <= 0 || !guest)
		return -LINUX_EINVAL;
	if (vchroot_is_exit_path(guest))
		return -LINUX_EXDEV;
	struct eunion_name_buffer visible = { .data = out, .capacity = (size_t)cap };
	struct eunion_name_buffer hidden = { .growable = 1 };
	int result = eunion_readdir_merge(guest, &visible, &hidden);
	eunion_name_buffer_release(&hidden);
	return result;
}

#include "eunion_dir_state.inc"
#endif

// ASCII case-insensitive compare of the first n bytes, with NO dependency on a
// locale_t. The EXIT_PATH escape-hatch check used strncasecmp_l(..., LC_C_LOCALE)
// where LC_C_LOCALE is ((locale_t)NULL); glibc's strncasecmp_l DEREFERENCES the
// locale once the compared bytes match, so a NULL locale SEGVs precisely when the
// path equals EXIT_PATH. EXIT_PATH is a pure-ASCII literal, so the case-fold (kept
// because the prefix is matched case-insensitively, like HFS+) needs no locale at
// all -- fold ASCII A-Z here and avoid the deref entirely. Returns 0 on equal.
static int eunion_ascii_ncasecmp(const char* a, const char* b, __SIZE_TYPE__ n)
{
	for (__SIZE_TYPE__ i = 0; i < n; i++) {
		unsigned char ca = (unsigned char) a[i];
		unsigned char cb = (unsigned char) b[i];
		if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
		if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
		if (ca != cb)
			return (int) ca - (int) cb;
		if (ca == '\0')
			break; // both NUL at the same spot -> equal so far, stop
	}
	return 0;
}

#ifndef TEST
#ifdef VARIANT_DYLD
#define icase_enabled false
#else
#define icase_enabled true
#endif

#else
static bool icase_enabled = true;
#endif

static const int MAX_SYMLINK_DEPTH = 10;

struct context
{
	const char* current_root;
	int current_root_len;

	char current_path[4096];
	int current_path_len;

	int symlink_depth;
	bool unknown_component;
	bool follow;
};

static int vchroot_run(const char* path, struct context* ctxt);

#ifndef TEST
VISIBLE
#endif
int __darling_vchroot(int dfd)
{
	int rv;
	char buf[50];
	char path_snapshot[sizeof(prefix_path)];

	__simple_sprintf(buf, "/proc/self/fd/%d", dfd);

	#if defined(__NR_readlink)
		rv = LINUX_SYSCALL(__NR_readlink, buf, path_snapshot, sizeof(path_snapshot) - 1);
	#else
		rv = LINUX_SYSCALL(__NR_readlinkat, LINUX_AT_FDCWD, buf, path_snapshot, sizeof(path_snapshot) - 1);
	#endif
	if (rv < 0)
		return errno_linux_to_bsd(rv);

	int path_len = rv;
	path_snapshot[path_len] = '\0';

#ifndef TEST
	// The guest snapshots /proc/self/fd exactly once. The same bytes are sent
	// to the server and, only after RPC success, published locally. This removes
	// the old FD-transfer + second-read race under close/dup2 replacement.
	// perf#30 (directive sections 14/15/26): the vchroot setup is an early-lifecycle call, so its transport is
	// the PROCESS MANAGEMENT PLANE, not a per-thread socket. The pointer and size travel in the payload exactly
	// as the datagram body carries them, and the server runs the ORDINARY Vchroot Call, so the semantics have
	// one implementation and this is only an adapter. -1 means the request was not published or not completed,
	// in which case the datagram path below is the fallback (and it is safe: nothing was committed).
	{
		int planeStatus = __dserver_plane_request(DSERVER_PROCESS_CONTROL_OP_VCHROOT,
			(uint64_t)(uintptr_t)path_snapshot, (uint64_t)path_len + 1, 0,
			// the same mapping dserver_rpc_hooks_get_architecture() produces; computed locally because
			// including that header in this translation unit conflicts with its own memcpy declaration
			// (measured twice in this work, here and in fork.c).
#if defined(__x86_64__)
			(uint64_t)2u
#elif defined(__i386__)
			(uint64_t)1u
#elif defined(__aarch64__) || defined(__arm64__)
			(uint64_t)4u
#elif defined(__arm__)
			(uint64_t)3u
#else
			(uint64_t)0u
#endif
			);
		if (planeStatus != -1) {
			rv = errno_linux_to_bsd(planeStatus);
		} else {
			rv = errno_linux_to_bsd(dserver_rpc_vchroot(path_snapshot, (uint64_t)path_len + 1));
		}
	}
	if (rv != 0)
		return rv;
#endif

	memcpy(prefix_path, path_snapshot, (size_t)path_len + 1);
	prefix_path_len = path_len;
	init_image_device_namespace();

#ifdef EUNION
	eunion_init_from_prefix();
#endif

	return 0;
}

#ifndef TEST
VISIBLE
int __darling_vchroot_expand(const char* path, char* out)
{
	struct vchroot_expand_args a = {
		.dfd = -100,
		.flags = 0
	};

	strcpy(a.path, path);

	int rv = vchroot_expand(&a);

	strcpy(out, a.path);
	return rv;
}
#endif

#ifndef TEST
static void init_vchroot_path(void)
{
	uint64_t tmp_len;
	int code;
	// perf #18 D13 (dar-1il.8): warm post-attach site -- try the ring first (fixed 16B body, 8B
	// reply; the prefix path is delivered by the server's writeMemory on our /proc/mem). On any
	// transport miss fall back to UDS, preserving this site's exact result semantics. (The OTHER
	// vchroot_path caller, mldr.c:940, is in the mldr binary which has no ring -> always UDS.)
#ifndef TEST
	int t_code;
	if (__dserver_ring_vchroot_path((uint64_t)(uintptr_t)prefix_path, sizeof(prefix_path), &tmp_len, &t_code) == 0) {
		code = t_code;
	} else
#endif
	{
		code = dserver_rpc_vchroot_path(prefix_path, sizeof(prefix_path), &tmp_len);
	}
	if (code < 0) {
		__simple_printf("Failed to get vchroot path: %d\n", code);
		__simple_abort();
	}

	prefix_path_len = (int)tmp_len;
	init_image_device_namespace();

#ifdef EUNION
	eunion_init_from_prefix();
#endif

#ifndef TEST
	__simple_printf("init_vchroot_path: %s\n", prefix_path);
#endif
}
#endif

/* Only this reserved component grammar participates in the device namespace. */
static int image_device_name(const char* name)
{
	const char* p = name;
	if (*p == 'r') ++p;
	if (strncmp(p, "diskd", 5)) return 0;
	p += 5;
	for (int i = 0; i < 16; ++i, ++p)
		if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f'))) return 0;
	if (!*p) return 1;
	if (*p++ != 's' || *p < '1' || *p > '9') return 0;
	while (*p >= '0' && *p <= '9') ++p;
	return !*p;
}

int vchroot_expand(struct vchroot_expand_args* args)
{
	struct context ctxt;

#ifndef TEST
	if (prefix_path_len == -1)
		init_vchroot_path();
	__simple_printf("vchroot_expand(): input %s\n", args->path);
#endif

	ctxt.unknown_component = false;
	ctxt.symlink_depth = 0;
	ctxt.current_root = prefix_path;
	ctxt.current_root_len = prefix_path_len;
	ctxt.follow = !!(args->flags & VCHROOT_FOLLOW);

	const char* input_path = args->path;

	if (*input_path == '\0')
		return -LINUX_ENOENT;

	if (*input_path != '/')
	{
		char proc[50];
		if (args->dfd != -100) {
#ifdef EUNION
			stat_t directory;
			int status = eunion_native_fstat(args->dfd, &directory);
			if (status < 0) return status;
			if ((directory.st_mode & LINUX_S_IFMT) != LINUX_S_IFDIR)
				return -LINUX_ENOTDIR;
#endif
			__simple_sprintf(proc, "/proc/self/fd/%d", args->dfd);
		} else strcpy(proc, "/proc/self/cwd");
#if defined(__NR_readlink)
		int length = LINUX_SYSCALL(__NR_readlink, proc, ctxt.current_path, sizeof(ctxt.current_path) - 1);
#else
		int length = LINUX_SYSCALL(__NR_readlinkat, LINUX_AT_FDCWD, proc, ctxt.current_path, sizeof(ctxt.current_path) - 1);
#endif
		if (length < 0) return length;
		if (length >= (int)sizeof(ctxt.current_path) - 1) return -LINUX_ENAMETOOLONG;
		ctxt.current_path[length] = '\0';
#ifdef EUNION
		char guest[4096];
		int bound = args->dfd != -100 ? eunion_fd_bound_guest(args->dfd, guest, sizeof(guest)) : 0;
		if (bound < 0) return bound;
		struct eunion_resolver resolver = eunion_current_resolver();
		int mapped = bound > 0 ? 0 : eunion_guest_path_from_host(&resolver,
			ctxt.current_path, guest, sizeof(guest));
		if (mapped < 0) return -LINUX_ENAMETOOLONG;
		if (mapped == 0) {
			if (eunion_host_path(prefix_path, prefix_path_len, guest,
				ctxt.current_path, sizeof(ctxt.current_path)) < 0) return -LINUX_ENAMETOOLONG;
			length = (int)strlen(ctxt.current_path);
		} else {
			ctxt.current_root = "";
			ctxt.current_root_len = 0;
		}
#else
		if (length < ctxt.current_root_len || strncmp(ctxt.current_path, ctxt.current_root, ctxt.current_root_len)) {
			ctxt.current_root = "";
			ctxt.current_root_len = 0;
		}
#endif
		if (length == 1 && ctxt.current_path[0] == '/') length = 0;
		ctxt.current_path[length] = '\0';
		ctxt.current_path_len = length;
	}

	int rv = vchroot_run(input_path, &ctxt);
	if (ctxt.current_path_len > 0)
		strcpy(args->path, ctxt.current_path);
	else
		strcpy(args->path, "/");

#ifndef TEST
	__simple_printf("    vchroot_expand(): rv=%d, expanded to %s\n", rv, args->path);
#endif

	return rv;
}

static int vchroot_run(const char* input_path, struct context* ctxt)
{
	if (ctxt->symlink_depth > MAX_SYMLINK_DEPTH)
		return -LINUX_ELOOP;

#ifdef EUNION
	/* A relative base is canonical, but its upper spelling may not exist.
	 * Named components resolve their route below; elision must not skip it. */
	bool directory_unresolved = *input_path != '/';
#endif

	if (*input_path == '/')
	{
		strcpy(ctxt->current_path, ctxt->current_root);
		ctxt->current_path_len = strlen(ctxt->current_path);
		input_path++;
	}

	const char* end;
	while (next_component(input_path, &end))
	{
		const unsigned int len = end - input_path;

		if ((len == 1 && input_path[0] == '.') || len == 0) // . or nothing (//)
		{
			// nothing to do
		}
		else
		{
			// append /
			ctxt->current_path[ctxt->current_path_len++] = '/';
			ctxt->current_path[ctxt->current_path_len] = '\0';

			if (len == 2 && input_path[0] == '.' && input_path[1] == '.') // ..
			{
#ifdef EUNION
				directory_unresolved = true;
#endif
				// Returning back into the vchrooted area
				if (ctxt->current_path_len <= 1)
				{
					strcpy(ctxt->current_path, prefix_path);
					strcat(ctxt->current_path, EXIT_PATH);
					ctxt->current_path_len = prefix_path_len + sizeof(EXIT_PATH);

					ctxt->current_path[ctxt->current_path_len-1] = '/';
					ctxt->current_path[ctxt->current_path_len] = '\0';

					ctxt->current_root = prefix_path;
					ctxt->current_root_len = prefix_path_len;
				}

				// current_path always ends with a slash
				// p points before the last /
				char* p = ctxt->current_path + ctxt->current_path_len - 2;

				while (true)
				{
					if (*p == '/')
					{
						*p = '\0';
						ctxt->current_path_len = p - ctxt->current_path;

						// We cannot exit current_root via ..
						if (ctxt->current_path_len < ctxt->current_root_len)
							return -LINUX_ENOENT;
						break;
					}
					p--;
				}
			}
			else
			{
#ifdef EUNION
				directory_unresolved = false;
#endif
				if (len + ctxt->current_path_len + 2 > sizeof(ctxt->current_path))
					return -LINUX_ENOENT;
				
				// Append the component
				int prevlen = ctxt->current_path_len;

				memcpy(ctxt->current_path + ctxt->current_path_len, input_path, len);
				ctxt->current_path_len += len;
				ctxt->current_path[ctxt->current_path_len] = '\0';
				/* Route before looking up the leaf, including no-follow/stat
				 * callers. Root authority prevents host escapes from routing. */
				if (image_device_namespace_active && ctxt->current_root_len > 0 &&
					prevlen == ctxt->current_root_len + 5 &&
					!memcmp(ctxt->current_path + ctxt->current_root_len, "/dev/", 5) &&
					image_device_name(ctxt->current_path + prevlen)) {
					char name[256];
					if (len >= sizeof(name)) return -LINUX_ENAMETOOLONG;
					memcpy(name, ctxt->current_path + prevlen, len + 1);
					const char* identity = name + (name[0] == 'r' ? 6 : 5);
					const char* ns = DA_DEVICE_NAMESPACE;
					size_t nslen = strlen(ns);
					if (prefix_path_len + nslen + 17 + len >= sizeof(ctxt->current_path))
						return -LINUX_ENAMETOOLONG;
					memcpy(ctxt->current_path, prefix_path, prefix_path_len);
					memcpy(ctxt->current_path + prefix_path_len, ns, nslen);
					int base = prefix_path_len + nslen;
					memcpy(ctxt->current_path + base, identity, 16);
					ctxt->current_path[base + 16] = '/';
					prevlen = base + 17;
					memcpy(ctxt->current_path + prevlen, name, len + 1);
					ctxt->current_path_len = prevlen + len;
					ctxt->current_root = prefix_path;
					ctxt->current_root_len = prefix_path_len;
				}
#ifdef EUNION
				else if (image_device_namespace_active && ctxt->current_root_len > 0 &&
					prevlen == ctxt->current_root_len + 5 &&
					!memcmp(ctxt->current_path + ctxt->current_root_len, "/dev/", 5)) {
					/* Real prefix /dev dirfds preserve authority across exec. */
					memmove(ctxt->current_path, ctxt->current_path + ctxt->current_root_len,
						ctxt->current_path_len - ctxt->current_root_len + 1);
					ctxt->current_path_len -= ctxt->current_root_len;
					prevlen -= ctxt->current_root_len;
					ctxt->current_root = "";
					ctxt->current_root_len = 0;
				}
#endif

				// Only analyze the last path component if we haven't had an unresolvent ENOENT before
				if (!ctxt->unknown_component)
				{
					stat_t st;
					#if defined(__NR_lstat64) && !defined(TEST)
						int status = LINUX_SYSCALL(__NR_lstat64, ctxt->current_path, &st);
					#elif defined(__NR_lstat)
						int status = LINUX_SYSCALL(__NR_lstat, ctxt->current_path, &st);
					#else
						#if __NR_newfstatat
							int status = LINUX_SYSCALL(__NR_newfstatat, LINUX_AT_FDCWD, ctxt->current_path, &st, LINUX_AT_SYMLINK_NOFOLLOW);
						#else
							int status = LINUX_SYSCALL(__NR_fstatat64, LINUX_AT_FDCWD, ctxt->current_path, &st, LINUX_AT_SYMLINK_NOFOLLOW);
						#endif
					#endif

#ifdef EUNION
					// E-UNION per-component two-layer resolution (.7a). overlay/gVisor
					// consult BOTH layers at EVERY component. The pre-refactor code only
					// did so while still rooted at the upper layer and PERMANENTLY
					// committed current_root to the template after the first lower-only
					// component -- so every check below (whiteout, opaque, upper
					// presence) silently no-op'd once committed to lower, and a deeper
					// object living in the UPPER layer became invisible. Here we instead
					// recompute the canonical upper-wins-then-lower resolution for THIS
					// component regardless of which root earlier components landed on.
					//
					// Namespace authority, not lexical overlap with a layer root,
					// permits union routing. A host escape may traverse the prefix
					// itself to observe an upper-only name without lower fallback.
					if (ctxt->current_root_len > 0 && libexec_path_len > 0)
					{
						struct eunion_resolver resolver = eunion_current_resolver();
						char relbuf[4096];
						int guest_path_status = eunion_guest_path_from_host(
							&resolver, ctxt->current_path, relbuf, sizeof(relbuf));

						if (guest_path_status == 0)
						{
							/* Staging and the namespace-lock inode are internal
							 * authority, not guest-addressable files. */
							if (!strncmp(relbuf, "/.union-work", 12) &&
								(!relbuf[12] || relbuf[12] == '/')) return -LINUX_ENOENT;
							struct eunion_resolver_result resolution;
							int root_len;

							if (eunion_resolve_path(&resolver, relbuf, &resolution) != 0)
								return -LINUX_ENAMETOOLONG;
							if (resolution.layer == EUNION_RESOLVER_WHITEOUT)
								return -LINUX_ENOENT;
							if (resolution.layer == EUNION_RESOLVER_ERROR)
								return resolution.error;

							if (resolution.layer == EUNION_RESOLVER_LOWER)
							{
								ctxt->current_root = libexec_path;
								ctxt->current_root_len = libexec_path_len;
							}
							else
							{
								ctxt->current_root = prefix_path;
								ctxt->current_root_len = prefix_path_len;
							}
							root_len = (int)strlen(resolution.host_path);
							memcpy(ctxt->current_path, resolution.host_path, root_len + 1);
							ctxt->current_path_len = root_len;
							// The resolver result contains the complete candidate path,
							// while `prevlen` still points into the pre-resolution lower
							// path. Keep case-insensitive lookup anchored at the final
							// component after switching roots.
							prevlen = root_len - (int)len;
							status = resolution.layer == EUNION_RESOLVER_ERROR
								? resolution.error
								: resolution.layer == EUNION_RESOLVER_MISSING
									? -LINUX_ENOENT
									: eunion_lstat(resolution.host_path, &st);
						}
						else if (guest_path_status < 0)
							return -LINUX_ENAMETOOLONG;
					}
#endif

					if (icase_enabled && status == -LINUX_ENOENT)
					{
						// Case insensitive search

						// Examine the directory above
						ctxt->current_path[prevlen-1] = '\0';
						
						#if defined(__NR_open)
							int dfd = LINUX_SYSCALL(__NR_open, (prevlen > 1) ? ctxt->current_path : "/", LINUX_O_RDONLY);
						#else
							int dfd = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, (prevlen > 1) ? ctxt->current_path : "/", LINUX_O_RDONLY);
						#endif
						char dirents[4096]; // buffer space for struct linux_dirent64 entries
						int len;

						if (dfd < 0)
						{
							ctxt->unknown_component = true;
							goto done_getdents;
						}
						
						// Get a batch of directory entries
						while ((len = LINUX_SYSCALL(__NR_getdents64, dfd, dirents, sizeof(dirents))) > 0)
						{
							int pos = 0;

							// Iterate through directory entries
							while (pos < len)
							{
								struct linux_dirent64* de = (struct linux_dirent64*) &dirents[pos];
								if (strcasecmp(de->d_name, ctxt->current_path + prevlen) == 0)
								{
									// Fix up the case and be done with it
									strcpy(ctxt->current_path + prevlen, de->d_name);
									goto done_getdents;
								}
								pos += de->d_reclen;
							}
						}
						ctxt->unknown_component = true;
done_getdents:
						// Restore the / we removed a few lines above
						ctxt->current_path[prevlen-1] = '/';
						LINUX_SYSCALL(__NR_close, dfd);
						if (!ctxt->unknown_component)
						{
							// Case correction can reveal a symlink. Inspect the corrected
							// name before applying the normal guest follow policy below.
							#if defined(__NR_lstat64) && !defined(TEST)
								status = LINUX_SYSCALL(__NR_lstat64, ctxt->current_path, &st);
							#elif defined(__NR_lstat)
								status = LINUX_SYSCALL(__NR_lstat, ctxt->current_path, &st);
							#elif defined(__NR_newfstatat)
								status = LINUX_SYSCALL(__NR_newfstatat, LINUX_AT_FDCWD, ctxt->current_path, &st, LINUX_AT_SYMLINK_NOFOLLOW);
							#else
								status = LINUX_SYSCALL(__NR_fstatat64, LINUX_AT_FDCWD, ctxt->current_path, &st, LINUX_AT_SYMLINK_NOFOLLOW);
							#endif
						}
					}
					if (status == 0 && (st.st_mode & LINUX_S_IFMT) == LINUX_S_IFLNK)
					{
						// Follow symlink if follow is true or if we haven't reached the end of the input path yet
						/* Rootless prefixes expose ordinary host devices via a
						 * guest /dev escape symlink. Keep authority until a reserved
						 * image leaf can be routed instead of taking that escape. */
						if (image_device_namespace_active && ctxt->current_root_len > 0 &&
							ctxt->current_path_len == ctxt->current_root_len + 4 &&
							!strcmp(ctxt->current_path + ctxt->current_root_len, "/dev")) {
							const char* leaf = end;
							while (*leaf == '/' || (leaf[0] == '.' && leaf[1] == '/'))
								leaf += *leaf == '/' ? 1 : 2;
							if (image_device_name(leaf)) goto ignore_symlink;
						}
						if (ctxt->follow || *end)
						{
							char link[512];
							int rv;

							#if defined(__NR_readlink)
								rv = LINUX_SYSCALL(__NR_readlink, ctxt->current_path, link, sizeof(link) - 1);
							#else
								rv = LINUX_SYSCALL(__NR_readlinkat, LINUX_AT_FDCWD, ctxt->current_path, link, sizeof(link) - 1);
							#endif

							if (rv < 0)
								return rv;

							link[rv] = '\0';

							// https://github.com/darlinghq/darling/issues/916
							// Special procfs hack due to the presence of broken symlinks in /proc/xxx/fd/ used to
							// point to sockets, pipes or anonymous inodes.
							if (strncmp(ctxt->current_path, "/proc", 5) == 0)
							{
								if (strchr(link, ':') != 0)
								{
									goto ignore_symlink;
								}
							}

							// Remove the last component (because it will be substituted with symlink contents)
							if (link[0] != '/') // Only bother to do that if we know that the symlink is not absolute
							{
								ctxt->current_path_len = prevlen - 1; // kill the last slash as well
								ctxt->current_path[ctxt->current_path_len] = '\0';
							}

							// Symbolic link resolution
							const bool orig_follow = ctxt->follow;

							ctxt->follow = true;
							ctxt->symlink_depth++;

							// resolve absolute symlinks within the prefix
							//
							// however, DON'T resolve `/proc` symlinks within the prefix.
							// anything under `/proc` is from Linux's `/proc` since we bind-mount it, so we can special-case them because we want those to be Linux-root relative.
							// see https://github.com/darlinghq/darling/issues/1052 for the issue this works around.
							if (link[0] == '/' && !(strncmp(link, "/proc/", 6) == 0 || (rv == 5 && strncmp(link, "/proc", 5) == 0))) {
								ctxt->current_root = prefix_path;
								ctxt->current_root_len = prefix_path_len;
							}

							rv = vchroot_run(link, ctxt);

							ctxt->symlink_depth--;
							ctxt->follow = orig_follow;

							if (rv != 0)
								return rv;
						}
					}
				}

ignore_symlink:

				if (ctxt->current_root_len > 0 && ctxt->current_path_len - ctxt->current_root_len == sizeof(EXIT_PATH)-1)
				{
					// locale-free ASCII case-fold compare: the old strncasecmp_l(...,
					// LC_C_LOCALE=NULL) deref'd a NULL locale on glibc the instant the
					// bytes matched -- i.e. exactly here, when the escape hatch fires.
					if (eunion_ascii_ncasecmp(ctxt->current_path + ctxt->current_root_len, EXIT_PATH, sizeof(EXIT_PATH) - 1) == 0)
					{
						// Switch to the real system root
						ctxt->current_path[0] = '\0';
						ctxt->current_path_len = 0;
						ctxt->current_root = "";
						ctxt->current_root_len = 0;
					}
				}
			}
		}

		// Move on to the next component
		input_path = end;
		while (*input_path == '/')
			input_path++;
	}

#ifdef EUNION
	if (directory_unresolved && ctxt->current_root_len > 0 && libexec_path_len > 0)
	{
		struct eunion_resolver resolver = eunion_current_resolver();
		char guest[4096];
		int guest_path_status = eunion_guest_path_from_host(
			&resolver, ctxt->current_path, guest, sizeof(guest));
		if (guest_path_status < 0)
			return -LINUX_ENAMETOOLONG;
		if (guest_path_status == 0)
		{
			if (!strncmp(guest, "/.union-work", 12) &&
				(!guest[12] || guest[12] == '/')) return -LINUX_ENOENT;
			struct eunion_resolver_result resolution;
			if (eunion_resolve_path(&resolver, guest, &resolution) != 0)
				return -LINUX_ENAMETOOLONG;
			if (resolution.layer == EUNION_RESOLVER_WHITEOUT)
				return -LINUX_ENOENT;
			if (resolution.layer == EUNION_RESOLVER_ERROR)
				return resolution.error;
			if (resolution.layer == EUNION_RESOLVER_LOWER)
			{
				ctxt->current_root = libexec_path;
				ctxt->current_root_len = libexec_path_len;
			}
			else
			{
				ctxt->current_root = prefix_path;
				ctxt->current_root_len = prefix_path_len;
			}
			ctxt->current_path_len = (int)strlen(resolution.host_path);
			memcpy(ctxt->current_path, resolution.host_path, ctxt->current_path_len + 1);
		}
	}
#endif

	return 0;
}

static bool next_component(const char* from, const char** end)
{
	const char* pos = from;
	while (*pos != '/' && *pos)
		pos++;
	*end = pos;
	return *from;
}

// Resolve an open fd to the guest path the emulation should use for it. Returns 0 with
// args->path filled in, or a negative Linux errno.
//
// CONTRACT OF A SUCCESSFUL RESULT: args->path is ALWAYS '/'-prefixed, but it may name NO UNION
// PATH AT ALL. An fd that lives OUTSIDE both union layers (a native-host-root object, e.g. the
// directory behind /Volumes/SystemRoot/...) succeeds with the EXIT_PATH escape hatch: a real
// absolute guest path that corresponds to no upper and no lower root. Every caller that keys
// UNION semantics (copy-up, whiteout, readdir merge, getdents merge, template protection) on this
// result MUST therefore consult vchroot_is_exit_path() first: applying those semantics to the
// hatch silently addresses <prefix>/Volumes/SystemRoot/... and <libexec>/Volumes/SystemRoot/...,
// paths that exist under neither root, so the union reports an empty result for a real object
// Unmanaged descriptors retain this explicit host-escape representation.
int vchroot_fdpath(struct vchroot_fdpath_args* args)
{
#ifdef EUNION
	int bound = eunion_fd_bound_guest(args->fd, args->path, args->maxlen);
	if (bound < 0) return bound;
	if (bound > 0) goto image_device_fdpath;
#endif
	char link[4096];
	int rv = vchroot_read_fd_path(args->fd, link, sizeof(link));
	if (rv < 0)
		return rv;

#ifdef EUNION
	char guest_path[sizeof(link)];
	struct eunion_resolver resolver = eunion_current_resolver();
	int guest_path_status = eunion_guest_path_from_host(&resolver,
		link, guest_path, sizeof(guest_path));
	if (guest_path_status == 0)
	{
		if (args->maxlen <= strlen(guest_path))
			return -LINUX_ENAMETOOLONG;
		strcpy(args->path, guest_path);
	}
	else if (guest_path_status < 0)
		return -LINUX_ENAMETOOLONG;
	else
#endif
	if (rv >= prefix_path_len && strncmp(link, prefix_path, prefix_path_len) == 0)
	{
		if (args->maxlen-1 < rv - prefix_path_len)
			return -LINUX_ENAMETOOLONG;
		strcpy(args->path, link + prefix_path_len);

		if (args->path[0] == '\0')
			strcpy(args->path, "/");
	}
	else
	{
		if (args->maxlen < sizeof(EXIT_PATH) + rv)
			return -LINUX_ENAMETOOLONG;

		memcpy(args->path, EXIT_PATH, sizeof(EXIT_PATH) - 1);
		memcpy(args->path + sizeof(EXIT_PATH) - 1, link, rv+1);
	}

image_device_fdpath:
	;
#ifndef TEST
	/* Report the BSD namespace for real data nodes, including dup/inherited
	 * fds, without maintaining any parallel descriptor ownership table. */
	const char* ns = DA_DEVICE_NAMESPACE;
	size_t nslen = strlen(ns);
	if (image_device_namespace_active && !strncmp(args->path, ns, nslen) && strlen(args->path + nslen) > 17) {
		const char* name = args->path + nslen + 17;
		const char* identity = name + (name[0] == 'r' ? 6 : 5);
		if (args->path[nslen + 16] == '/' && image_device_name(name) &&
			!memcmp(args->path + nslen, identity, 16)) {
			stat_t st;
#ifdef __NR_fstat64
			int status = LINUX_SYSCALL(__NR_fstat64, args->fd, &st);
#else
			int status = LINUX_SYSCALL(__NR_fstat, args->fd, &st);
#endif
			struct DADeviceInfo info;
			if (!status && image_device_fd_info(args->fd, &st, &info)) {
				size_t length = strlen(name);
				if (length + 6 > args->maxlen) return -LINUX_ENAMETOOLONG;
				memmove(args->path + 5, name, length + 1);
				memcpy(args->path, "/dev/", 5);
			}
		}
	}
#endif

#ifndef TEST
	__simple_printf("fdpath %d -> %s\n", args->fd, args->path);
#endif

	return 0;
}

int vchroot_unexpand(struct vchroot_unexpand_args* args)
{
#ifdef EUNION
	if (args->path[0] != '/') return 0; /* preserve native relative Unix addresses */
	char guest_path[sizeof(args->path)];
	struct eunion_resolver resolver = eunion_current_resolver();
	int guest_path_status = eunion_guest_path_from_host(&resolver,
		args->path, guest_path, sizeof(guest_path));
	if (guest_path_status == 0)
	{
		strcpy(args->path, guest_path);
	}
	else if (guest_path_status < 0)
	{
		return -LINUX_ENAMETOOLONG;
	}
	else
#endif
	if (memcmp(args->path, prefix_path, prefix_path_len) == 0)
	{
		int bytes = strlen(args->path + prefix_path_len) + 1;
		memmove(args->path, args->path + prefix_path_len, bytes);

		if (args->path[0] == '\0')
			strcpy(args->path, "/");
	}
	else
	{
		int bytes = strlen(args->path) + 1;
		memmove(args->path + sizeof(EXIT_PATH) - 1, args->path, bytes);
		memcpy(args->path, EXIT_PATH, sizeof(EXIT_PATH) - 1);
	}

	return 0;
}

#ifdef TEST
int main(int argc, const char** argv)
{
	if (argc != 3)
	{
		printf("Usage: vchroot_expand <vchroot_dir> <path_to_expand>\n");
		return 1;
	}

	int dfd = open(argv[1], O_RDONLY | O_DIRECTORY);
	__darling_vchroot(dfd);
	close(dfd);

	if (getenv("ICASE"))
		icase_enabled = true;

	struct vchroot_expand_args args;
	args.dfd = -100;
	strcpy(args.path, argv[2]);

	int rv = vchroot_expand(&args);
	printf("vchroot_expand() rv = %d\n", rv);
	printf("-> path = %s\n", args.path);

	if (rv == 0)
	{
		int fd = open(args.path, O_RDONLY);
		struct vchroot_fdpath_args fdpath_args;
		char buf[4096];

		fdpath_args.path = buf;
		fdpath_args.maxlen = sizeof(buf);
		fdpath_args.fd = fd;

		rv = vchroot_fdpath(&fdpath_args);

		printf("vchroot_fdpath() rv = %d\n", rv);
		if (rv >= 0)
			printf("-> path = %s\n", buf);

		close(fd);
	}
	
	return 0;
}
#endif
