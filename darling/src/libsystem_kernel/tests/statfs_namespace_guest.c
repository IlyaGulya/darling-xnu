/* Run inside an isolated E-UNION guest. DARLING_PREFIX is the native prefix
 * path, not its guest spelling. No filesystem query is warmed before EX.
 * Linux syscall numbers/registers below deliberately require x86_64. */
#include <sys/types.h>
#include <sys/mount.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef __x86_64__
#error statfs_namespace_guest requires the x86_64 Linux syscall ABI
#endif

static long native_call(long number, long a, long b, long c, long d)
{
	register long r10 __asm__("r10") = d;
	long result;
	__asm__ volatile("syscall" : "=a"(result)
		: "a"(number), "D"(a), "S"(b), "d"(c), "r"(r10)
		: "rcx", "r11", "memory");
	return result;
}

#define N_READ 0
#define N_WRITE 1
#define N_CLOSE 3
#define N_POLL 7
#define N_FLOCK 73
#define N_OPENAT 257
#define N_AT_FDCWD (-100)
#define N_O_RDWR 2
#define N_O_DIRECTORY 00200000
#define N_O_NOFOLLOW 00400000
#define N_O_CLOEXEC 02000000
#define N_O_PATH 010000000
#define N_LOCK_EX_NB 6
#define N_LOCK_UN 8

static void native_close(int fd)
{
	if (fd >= 0) native_call(N_CLOSE, fd, 0, 0, 0);
}

static int namespace_fd(const char* prefix)
{
	int root = (int)native_call(N_OPENAT, N_AT_FDCWD, (long)prefix,
		N_O_PATH | N_O_DIRECTORY | N_O_NOFOLLOW | N_O_CLOEXEC, 0);
	if (root < 0) return root;
	int work = (int)native_call(N_OPENAT, root, (long)".union-work",
		N_O_PATH | N_O_DIRECTORY | N_O_NOFOLLOW | N_O_CLOEXEC, 0);
	native_close(root);
	if (work < 0) return work;
	/* fork's ordinary namespace admission must have created this inode.
	 * Do not silently provision a different lock if the prefix is wrong. */
	int fd = (int)native_call(N_OPENAT, work, (long)".namespace-lock",
		N_O_RDWR | N_O_NOFOLLOW | N_O_CLOEXEC, 0);
	native_close(work);
	return fd;
}

static int query(int which, int root)
{
	if (which == 2) return getfsstat(NULL, 0, MNT_NOWAIT) > 0 ? 0 : 1;
	struct statfs info;
	memset(&info, 0, sizeof(info));
	int status = which == 0 ? statfs("/", &info) : fstatfs(root, &info);
	return status != 0 || info.f_bsize == 0 || info.f_mntonname[0] != '/' ||
		info.f_mntfromname[0] == 0 || info.f_fstypename[0] == 0;
}

static int under_ex(const char* prefix, int root, int which)
{
	int start[2], result[2];
	if (pipe(start) != 0) return 1;
	if (pipe(result) != 0) {
		close(start[0]); close(start[1]);
		return 1;
	}
	/* Never fork while EX is held: product fork itself takes EX. The child
	 * cannot inherit the test lock's open file description, opened below. */
	pid_t child = fork();
	if (child == 0) {
		unsigned char byte;
		if (native_call(N_READ, start[0], (long)&byte, 1, 0) != 1) _exit(2);
		byte = (unsigned char)query(which, root);
		if (native_call(N_WRITE, result[1], (long)&byte, 1, 0) != 1) _exit(2);
		_exit(byte);
	}
	if (child < 0) {
		close(start[0]); close(start[1]); close(result[0]); close(result[1]);
		return 1;
	}
	int gate = namespace_fd(prefix);
	int failed = gate < 0;
	int held = 0;
	if (!failed) {
		held = native_call(N_FLOCK, gate, N_LOCK_EX_NB, 0, 0) == 0;
		failed = !held;
	}
	unsigned char byte = 1;
	if (!failed) failed = native_call(N_WRITE, start[1], (long)&byte, 1, 0) != 1;
	if (!failed) {
		/* Native poll avoids querying any guest bookkeeping while holding EX.
		 * A completion observed only after unlock must never satisfy the test. */
		struct { int fd; short events; short revents; } pending = { result[0], 1, 0 };
		long ready = native_call(N_POLL, (long)&pending, 1, 5000, 0);
		failed = ready != 1 || !(pending.revents & 1);
		if (!failed) failed = native_call(N_READ, result[0], (long)&byte, 1, 0) != 1 || byte != 0;
	}
	if (held && native_call(N_FLOCK, gate, N_LOCK_UN, 0, 0) != 0) failed = 1;
	native_close(gate);
	/* All guest cleanup is after unlock, even the timeout path. */
	if (failed) kill(child, SIGKILL);
	int status = 0;
	pid_t waited;
	do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
	if (waited != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) failed = 1;
	close(start[0]); close(start[1]); close(result[0]); close(result[1]);
	if (failed) fprintf(stderr, "FAIL statfs namespace case=%d gate=%d held=%d\n", which, gate, held);
	return failed;
}

int main(void)
{
	const char* prefix = getenv("DARLING_PREFIX");
	if (!prefix || prefix[0] != '/') {
		fputs("FAIL DARLING_PREFIX must name the native E-UNION prefix\n", stderr);
		return 1;
	}
	int root = open("/", O_RDONLY);
	if (root < 0) { perror("open root"); return 1; }
	for (int which = 0; which != 3; ++which) {
		if (under_ex(prefix, root, which)) { close(root); return 1; }
	}
	close(root);
	struct statfs info;
	if (fstatfs(-1, &info) != -1 || errno != EBADF) {
		fputs("FAIL fstatfs invalid descriptor error\n", stderr);
		return 1;
	}
	char absent[128];
	snprintf(absent, sizeof(absent), "/.statfs-namespace-absent-%ld", (long)getpid());
	if (statfs(absent, &info) != -1 || errno != ENOENT) {
		fputs("FAIL statfs missing pathname error\n", stderr);
		return 1;
	}
	puts("PASS statfs_namespace_guest");
	return 0;
}
