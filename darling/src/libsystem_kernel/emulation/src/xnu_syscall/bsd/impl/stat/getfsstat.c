#include <darling/emulation/xnu_syscall/bsd/impl/stat/getfsstat.h>

#include <stddef.h>

#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>

extern char *strtok_r(char *str, const char *delim, char **saveptr);
extern unsigned long strlcpy(char* dst, const char* src, unsigned long size);

/* Linux escapes whitespace and backslashes in procfs mount-table fields. */
static void unescape_mount_field(char *field)
{
	char *source = field;
	char *destination = field;
	while (*source)
	{
		if (source[0] == '\\' && source[1] >= '0' && source[1] <= '3' &&
			source[2] >= '0' && source[2] <= '7' &&
			source[3] >= '0' && source[3] <= '7')
		{
			*destination++ = ((source[1] - '0') << 6) |
				((source[2] - '0') << 3) | (source[3] - '0');
			source += 4;
		}
		else
			*destination++ = *source++;
	}
	*destination = '\0';
}

long sys_getfsstat(struct bsd_statfs* buf, int bufsize, int flags)
{
#ifdef __x86_64__
	return sys_getfsstat64((struct bsd_statfs64*) buf, bufsize, flags);
#else
#	warning Not implemented
	return 0;
#endif
}

long sys_getfsstat64(struct bsd_statfs64* buf, int bufsize, int flags)
{
	int fd;
	struct simple_readline_buf rbuf;
	char line[512];
	int count = 0;

	fd = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, "/proc/self/mounts",
		LINUX_O_RDONLY | LINUX_O_CLOEXEC, 0);
	if (fd < 0)
		return errno_linux_to_bsd(fd);
	
	__simple_readline_init(&rbuf);

	while (__simple_readline(fd, &rbuf, line, sizeof(line)))
	{
		char* p;
		char* saveptr;
		char* mountpoint;
		struct linux_statfs64 lbuf;

		if (buf != NULL)
		{
			if (bufsize < sizeof(struct bsd_statfs64) * (count+1))
				break;

			p = strtok_r(line, " ", &saveptr);
			if (p == NULL)
				continue;

			unescape_mount_field(p);
			strlcpy(buf[count].f_mntfromname, p, sizeof(buf[count].f_mntfromname));

			p = strtok_r(NULL, " ", &saveptr);
			if (p == NULL)
				continue;

			unescape_mount_field(p);
			mountpoint = p;

			p = strtok_r(NULL, " ", &saveptr);
			if (p == NULL)
				continue;

			strlcpy(buf[count].f_fstypename, p, sizeof(buf[count].f_fstypename));

#ifdef __NR_statfs64
			if (LINUX_SYSCALL3(__NR_statfs64, mountpoint, sizeof(lbuf), &lbuf) < 0)
#else
			if (LINUX_SYSCALL2(__NR_statfs, mountpoint, &lbuf) < 0)
#endif
				continue;

			/* Return guest paths, not inaccessible host backing paths. Reverse
			 * translation is lexical and must not reenter union admission. */
			struct vchroot_unexpand_args path;
			strlcpy(path.path, mountpoint, sizeof(path.path));
			int result = vchroot_unexpand(&path);
			if (result < 0)
			{
				LINUX_SYSCALL(__NR_close, fd);
				return errno_linux_to_bsd(result);
			}
			strlcpy(buf[count].f_mntonname, path.path, sizeof(buf[count].f_mntonname));

			statfs_linux_to_bsd64(&lbuf, &buf[count]);
		}

		count++;
	}

	LINUX_SYSCALL(__NR_close, fd);
	return count;
}
