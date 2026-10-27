#include <darling/emulation/xnu_syscall/bsd/impl/network/getsockname.h>

#include <stddef.h>
#include <sys/socket.h>
#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/duct.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>

extern __SIZE_TYPE__ strlen(const char* src);
extern char* strcpy(char* dest, const char* src);
extern char *strncpy(char *dest, const char *src, __SIZE_TYPE__ n);

long sys_getsockname(int fd, void* asa, int* socklen)
{
	int ret;
	if (asa == NULL || socklen == NULL)
		return -EFAULT;
	if (*socklen < 0)
		return -EINVAL;
	union sockaddr_fixup_buffer host;
	int host_length = sizeof(host);
	unsigned int capacity = *socklen;

#ifdef __NR_socketcall
	ret = LINUX_SYSCALL(__NR_socketcall, LINUX_SYS_GETSOCKNAME,
			((long[6]) { fd, &host, &host_length }));
#else
	ret = LINUX_SYSCALL(__NR_getsockname, fd, &host, &host_length);
#endif

	if (ret < 0)
		ret = errno_linux_to_bsd(ret);
	else
	{
		ret = *socklen = sockaddr_fixup_from_linux(asa, &host, host_length, capacity);
		if (ret > 0)
			ret = 0;
	}

	return ret;
}
