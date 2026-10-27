#include <darling/emulation/xnu_syscall/bsd/impl/network/accept.h>

#include <stddef.h>
#include <sys/fcntl.h>
#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/conversion/network/socket.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/socket.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/duct.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/fcntl.h>
#include <darling/emulation/xnu_syscall/bsd/impl/fcntl/open.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>

long sys_accept(int fd, void* from, int* socklen)
{
	CANCELATION_POINT();
	return sys_accept_nocancel(fd, from, socklen);
}

long sys_accept_nocancel(int fd, void* from, int* socklen)
{
	int ret;
	if (from != NULL && socklen == NULL)
		return -EFAULT;
	if (from != NULL && *socklen < 0)
		return -EINVAL;
	union sockaddr_fixup_buffer host;
	int host_length = sizeof(host);
	unsigned int capacity = from != NULL ? *socklen : 0;

#ifdef __NR_socketcall
	ret = LINUX_SYSCALL(__NR_socketcall, LINUX_SYS_ACCEPT, ((long[6]) { fd, from != NULL ? &host : NULL, from != NULL ? &host_length : NULL }));
#else
	ret = LINUX_SYSCALL(__NR_accept, fd, from != NULL ? &host : NULL, from != NULL ? &host_length : NULL);
#endif

	if (ret < 0)
		ret = errno_linux_to_bsd(ret);
	else
	{
		if (from != NULL) {
			int length = sockaddr_fixup_from_linux(from, &host, host_length, capacity);
			if (length < 0) {
				sys_close_nocancel(ret);
				return length;
			}
			*socklen = length;
		}

		// on macOS (and BSD), accept-ed sockets inherit O_NONBLOCK
		int parent_flags = sys_fcntl_nocancel(fd, F_GETFL, 0);
		int child_flags = sys_fcntl_nocancel(ret, F_GETFL, 0);
		// we silently ignore errors we get from fcntl (it's probably fine; fnctl shouldn't fail here)
		if (parent_flags >= 0 && child_flags >= 0 && (parent_flags & BSD_O_NONBLOCK) != 0) {
			sys_fcntl_nocancel(ret, F_SETFL, child_flags | BSD_O_NONBLOCK);
		}
	}

	return ret;
}
