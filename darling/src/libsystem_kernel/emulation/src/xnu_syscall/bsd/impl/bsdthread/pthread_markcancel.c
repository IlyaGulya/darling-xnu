#include <darling/emulation/xnu_syscall/bsd/impl/bsdthread/pthread_markcancel.h>

#include <stddef.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

#include <darlingserver/rpc.h>
#include <darlingserver/rpc-supplement.h>
#include <darling/emulation/linux_premigration/elfcalls_wrapper.h>

long sys_pthread_markcancel(unsigned int thread_port)
{
	int ret = __dserver_plane_request(DSERVER_PROCESS_CONTROL_OP_PTHREAD_MARKCANCEL,
		(uint64_t)thread_port, 0, 0, 0);
	if (ret == -1)
		ret = dserver_rpc_pthread_markcancel(thread_port);
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}
