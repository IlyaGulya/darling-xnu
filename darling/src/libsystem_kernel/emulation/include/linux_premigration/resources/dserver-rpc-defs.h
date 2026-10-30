#include <stddef.h>
#include <sys/_types/_iovec_t.h>

#include <darling/emulation/xnu_syscall/bsd/impl/network/recvmsg.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/sendmsg.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/getsockopt.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/sendto.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/network/duct.h>
#include <darling/emulation/conversion/network/getsockopt.h>
#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/linux_premigration/elfcalls_wrapper.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/common/signal_atomic.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

#include <darlingserver/rpc-supplement.h>

#include <rtsig.h>

// perf #9-decompose: guest-side per-callnum recvmsg-sleep accountant. No-op unless the
// TU is compiled with -DDARLING_RPC_SLEEP_ACCOUNT (diagnostic builds only).
#include "rpc-sleep-account.h"

#ifndef DSERVER_RPC_HOOKS_ARCHITECTURE
#define DSERVER_RPC_HOOKS_ARCHITECTURE 1
enum dserver_rpc_architecture {
	dserver_rpc_architecture_invalid,
	dserver_rpc_architecture_i386,
	dserver_rpc_architecture_x86_64,
	dserver_rpc_architecture_arm32,
	dserver_rpc_architecture_arm64,
};

typedef enum dserver_rpc_architecture dserver_rpc_architecture_t;
#endif

extern void* memcpy(void* dest, const void* src, __SIZE_TYPE__ n);

struct linux_sockaddr_un {
	unsigned short int sun_family;
	char sun_path[108];
};

#define dserver_rpc_hooks_msghdr_t struct linux_msghdr
#define dserver_rpc_hooks_iovec_t struct iovec
#define dserver_rpc_hooks_cmsghdr_t struct linux_cmsghdr
#define DSERVER_RPC_HOOKS_CMSG_SPACE LINUX_CMSG_SPACE
#define DSERVER_RPC_HOOKS_CMSG_FIRSTHDR(msghdr) ({ \
		struct linux_msghdr* _msghdr = (msghdr); \
		(_msghdr->msg_controllen >= sizeof(struct linux_cmsghdr)) ? ((struct linux_cmsghdr*)(_msghdr->msg_control)) : NULL; \
	})
#define DSERVER_RPC_HOOKS_SOL_SOCKET LINUX_SOL_SOCKET
#define DSERVER_RPC_HOOKS_SCM_RIGHTS 1
#define DSERVER_RPC_HOOKS_CMSG_LEN LINUX_CMSG_LEN
#define DSERVER_RPC_HOOKS_CMSG_DATA(cmsghdr) (&(cmsghdr)->cmsg_data[0])
#define DSERVER_RPC_HOOKS_ATTRIBUTE static

#define dserver_rpc_hooks_get_pid() ((int)LINUX_SYSCALL0(__NR_getpid))

#define dserver_rpc_hooks_get_tid() ((int)LINUX_SYSCALL(__NR_gettid))

#if __x86_64__
	#define dserver_rpc_hooks_get_architecture() dserver_rpc_architecture_x86_64
#elif __i386__
	#define dserver_rpc_hooks_get_architecture() dserver_rpc_architecture_i386
#elif __aarch64__
	#define dserver_rpc_hooks_get_architecture() dserver_rpc_architecture_arm64
#elif __arm__
	#define dserver_rpc_hooks_get_architecture() dserver_rpc_architecture_arm32
#else
	#define dserver_rpc_hooks_get_architecture() dserver_rpc_architecture_invalid
#endif

#define dserver_rpc_hooks_get_server_address() ((void*)__dserver_socket_address())

#define dserver_rpc_hooks_get_server_address_length() sizeof(struct linux_sockaddr_un)

#define dserver_rpc_hooks_memcpy memcpy

// perf#29 (GENERATED-WRAPPER RING ROUTE): this image (dyld / libsystem_kernel) owns the lane
// machinery, so the generated wrappers route through it directly. The generated public header
// defines DSERVER_RING_TRY_*; a consumer without lanes (mldr) binds the same name to a stub.
#include <darling/emulation/linux_premigration/resources/dserver-ring.h>
#define dserver_rpc_hooks_try_ring(callnum, name, req, reqlen, rep, replen, code) \
	__dserver_ring_try_generated_rpc((callnum), (req), (reqlen), (rep), (replen), (code))

// perf#30 FD-COURIER: the generated wrappers hand a call's descriptor to the process-scoped courier
// instead of this thread's RPC socket, so the semantic request can be published with no ancillary data.
// The declaration lives with the transport; without it there is no channel, so the wrapper keeps its
// descriptor on the legacy path.
#ifdef DARLING_RING_TRANSPORT
#define dserver_rpc_hooks_fd_courier_send(fd, kind) __dserver_fd_courier_send((fd), (kind))
#define dserver_rpc_hooks_fd_courier_receive(token) __dserver_fd_courier_receive((token))
#else
#define dserver_rpc_hooks_fd_courier_send(fd, kind) (0)
#define dserver_rpc_hooks_fd_courier_receive(token) (-1)
#endif

static long int dserver_rpc_hooks_send_message(int socket, const dserver_rpc_hooks_msghdr_t* message) {

#ifdef __NR_socketcall
	return LINUX_SYSCALL(__NR_socketcall, LINUX_SYS_SENDMSG, ((long[6]) { socket, message, 0 }));
#else
	return LINUX_SYSCALL(__NR_sendmsg, socket, message, 0);
#endif
};

// perf #7-generalize (dar-dar6x4-perf-5dq.14): adaptive recv-spin for the GUEST RPC
// path. The perf#6 profile showed 57% of a real build's wall-clock is guest threads
// SLEEPING in recvmsg waiting for an RPC reply (__skb_wait_for_more_packets), and
// perf#9-decompose attributed most of it to the guest's OWN reply-bearing RPCs
// (mach_msg_overwrite 19%, mach_reply_port 8.7%, mach_port_deallocate 8.4%, the
// self-traps, ...). perf#3 added a bounded non-blocking recv spin before blocking, but
// only to MLDR's copy of this hook -- the guest processes (clang/make/sh) go through
// THIS dylib copy, which until now did a plain BLOCKING recvmsg with no spin, so none
// of that 28%+ got the spin. This ports the same mechanism here.
//
// When the server replies quickly (the common case -- server-side p50 ~8us after perf
// #2b), a short bounded non-blocking recv grabs the reply before the thread ever sleeps,
// saving the full ~200us scheduler sleep/wakeup. On a slow reply we fall through to the
// normal BLOCKING recvmsg, so we never busy-wait unboundedly (the perf#1 starvation we
// already fixed on the creator side -- this is the symmetric fix on the guest waiter
// side). This path is libc-free: the poll is a raw LINUX_MSG_DONTWAIT recvmsg syscall
// and the relax between polls is a CPU pause (NOT sched_yield: the reply comes from the
// server on a DIFFERENT core, so pause keeps us on-core for the few us it takes the
// reply to land instead of donating the core to the whole runqueue). The budget is a
// compile-time constant so the hot path branches on a constant and we touch no env in
// the signal-blocked atomic region; tunable / A-B-able via -DDARLING_GUEST_RECVSPIN=N
// (0 = legacy blocking recvmsg). Default 512 matches perf#3 (validated to cover the
// server's p99 reply while exiting in a few us on the common fast reply).
#ifndef DARLING_GUEST_RECVSPIN
#define DARLING_GUEST_RECVSPIN 512
#endif

static inline void __dserver_recvspin_relax(void) {
#if defined(__x86_64__) || defined(__i386__)
	__builtin_ia32_pause();
#elif defined(__aarch64__)
	__asm__ __volatile__("yield");
#else
	LINUX_SYSCALL0(__NR_sched_yield);
#endif
}

static long int dserver_rpc_hooks_receive_message(int socket, dserver_rpc_hooks_msghdr_t* out_message) {
	long int ret = 0;

retry:
#if DARLING_GUEST_RECVSPIN > 0
	for (int __spin = 0; __spin < (DARLING_GUEST_RECVSPIN); ++__spin) {
		// Bounded non-blocking poll: catch a fast reply without paying the recvmsg
		// sleep/wakeup. Capped, so a genuinely slow reply falls through to the real
		// blocking recvmsg below and never busy-waits unboundedly.
#ifdef __NR_socketcall
		ret = LINUX_SYSCALL(__NR_socketcall, LINUX_SYS_RECVMSG, ((long[6]) { socket, out_message, LINUX_MSG_DONTWAIT }));
#else
		ret = LINUX_SYSCALL(__NR_recvmsg, socket, out_message, LINUX_MSG_DONTWAIT);
#endif
		if (ret >= 0) {
			goto got_message;
		}
		// On Linux EWOULDBLOCK == EAGAIN (11), so EAGAIN alone means "no data yet".
		if (ret != -LINUX_EAGAIN) {
			// a real error (not "no data yet") -- bail just like the blocking path would
			return ret;
		}
		__dserver_recvspin_relax();
	}
#endif

#ifdef __NR_socketcall
	ret = LINUX_SYSCALL(__NR_socketcall, LINUX_SYS_RECVMSG, ((long[6]) { socket, out_message, 0 }));
#else
	ret = LINUX_SYSCALL(__NR_recvmsg, socket, out_message, 0);
#endif
	if (ret < 0) {
		return ret;
	}

got_message:

	if (ret >= sizeof(dserver_s2c_callhdr_t)) {
		dserver_s2c_callhdr_t* callhdr = out_message->msg_iov->iov_base;

		if (callhdr->call_number == 0x52cca11) {
			// this is an S2C call
			// handle it
			switch (callhdr->s2c_number) {
				case dserver_s2c_msgnum_mmap: {
					dserver_s2c_call_mmap_t* mmap_call = out_message->msg_iov->iov_base;
					uint64_t call_ret;
					dserver_s2c_reply_mmap_t reply = {
						.header.call_number = 0x52cca11,
						.header.pid = dserver_rpc_hooks_get_pid(),
						.header.tid = dserver_rpc_hooks_get_tid(),
						.header.architecture = dserver_rpc_hooks_get_architecture(),
						.header.s2c_number = dserver_s2c_msgnum_mmap,
						.address = 0,
						.errno_result = 0,
					};

					if (mmap_call->fd == 0) {
						dserver_rpc_hooks_cmsghdr_t* reply_cmsg = DSERVER_RPC_HOOKS_CMSG_FIRSTHDR(out_message);
						if (!reply_cmsg || reply_cmsg->cmsg_level != DSERVER_RPC_HOOKS_SOL_SOCKET || reply_cmsg->cmsg_type != DSERVER_RPC_HOOKS_SCM_RIGHTS || reply_cmsg->cmsg_len != DSERVER_RPC_HOOKS_CMSG_LEN(sizeof(int))) {
							__simple_printf("Bad S2C call: no FD, but expected one");
							__simple_abort();
						}
						dserver_rpc_hooks_memcpy(&mmap_call->fd, DSERVER_RPC_HOOKS_CMSG_DATA(reply_cmsg), sizeof(int));
					} else if (mmap_call->fd != -1) {
						__simple_printf("Bad S2C call: invalid FD number");
						__simple_abort();
					}

					struct darling_vm_request request = {
						.operation = DARLING_VM_MMAP, .address = mmap_call->address,
						.size = mmap_call->length, .protection = mmap_call->protection,
						.flags = mmap_call->flags, .fd = mmap_call->fd, .offset = mmap_call->offset,
					};
					struct darling_vm_result result;
					int vm_status = darling_vm_operation(&request, &result);
					call_ret = vm_status ? (uint64_t)(int64_t)vm_status : result.address;

					if (mmap_call->fd >= 0) {
						close_internal(mmap_call->fd);
					}

					if ((unsigned long)call_ret > (unsigned long)-4096) {
						// this is actually an errno
						reply.errno_result = -(int)call_ret;
						reply.address = (void*)(-1);
					} else {
						reply.address = call_ret;
					}

#ifdef __NR_socketcall
					ret = LINUX_SYSCALL(__NR_socketcall, LINUX_SYS_SENDTO, ((long[6]) { socket, &reply, sizeof(reply), 0, dserver_rpc_hooks_get_server_address(), dserver_rpc_hooks_get_server_address_length() }));
#else
					ret = LINUX_SYSCALL(__NR_sendto, socket, &reply, sizeof(reply), 0, dserver_rpc_hooks_get_server_address(), dserver_rpc_hooks_get_server_address_length());
#endif
					if (ret < 0) {
						return ret;
					}
				} break;

				case dserver_s2c_msgnum_munmap: {
					dserver_s2c_call_munmap_t* munmap_call = out_message->msg_iov->iov_base;
					int call_ret;
					dserver_s2c_reply_munmap_t reply = {
						.header.call_number = 0x52cca11,
						.header.pid = dserver_rpc_hooks_get_pid(),
						.header.tid = dserver_rpc_hooks_get_tid(),
						.header.architecture = dserver_rpc_hooks_get_architecture(),
						.header.s2c_number = dserver_s2c_msgnum_munmap,
						.return_value = 0,
						.errno_result = 0,
					};

					struct darling_vm_request request = {
						.operation = DARLING_VM_UNMAP, .address = munmap_call->address,
						.size = munmap_call->length,
					};
					struct darling_vm_result result;
					call_ret = darling_vm_operation(&request, &result);

					if (call_ret < 0) {
						reply.return_value = -1;
						reply.errno_result = -call_ret;
					} else {
						reply.return_value = call_ret;
					}

#ifdef __NR_socketcall
					ret = LINUX_SYSCALL(__NR_socketcall, LINUX_SYS_SENDTO, ((long[6]) { socket, &reply, sizeof(reply), 0, dserver_rpc_hooks_get_server_address(), dserver_rpc_hooks_get_server_address_length() }));
#else
					ret = LINUX_SYSCALL(__NR_sendto, socket, &reply, sizeof(reply), 0, dserver_rpc_hooks_get_server_address(), dserver_rpc_hooks_get_server_address_length());
#endif
					if (ret < 0) {
						return ret;
					}
				} break;

				case dserver_s2c_msgnum_mprotect: {
					dserver_s2c_call_mprotect_t* mprotect_call = out_message->msg_iov->iov_base;
					int call_ret;
					dserver_s2c_reply_mprotect_t reply = {
						.header.call_number = 0x52cca11,
						.header.pid = dserver_rpc_hooks_get_pid(),
						.header.tid = dserver_rpc_hooks_get_tid(),
						.header.architecture = dserver_rpc_hooks_get_architecture(),
						.header.s2c_number = dserver_s2c_msgnum_mprotect,
						.return_value = 0,
						.errno_result = 0,
					};

					struct darling_vm_request request = {
						.operation = DARLING_VM_PROTECT, .address = mprotect_call->address,
						.size = mprotect_call->length, .protection = mprotect_call->protection,
					};
					struct darling_vm_result result;
					call_ret = darling_vm_operation(&request, &result);

					if (call_ret < 0) {
						reply.return_value = -1;
						reply.errno_result = -call_ret;
					} else {
						reply.return_value = call_ret;
					}

#ifdef __NR_socketcall
					ret = LINUX_SYSCALL(__NR_socketcall, LINUX_SYS_SENDTO, ((long[6]) { socket, &reply, sizeof(reply), 0, dserver_rpc_hooks_get_server_address(), dserver_rpc_hooks_get_server_address_length() }));
#else
					ret = LINUX_SYSCALL(__NR_sendto, socket, &reply, sizeof(reply), 0, dserver_rpc_hooks_get_server_address(), dserver_rpc_hooks_get_server_address_length());
#endif
					if (ret < 0) {
						return ret;
					}
				} break;

				case dserver_s2c_msgnum_msync: {
					dserver_s2c_call_msync_t* msync_call = out_message->msg_iov->iov_base;
					int call_ret;
					dserver_s2c_reply_msync_t reply = {
						.header.call_number = 0x52cca11,
						.header.pid = dserver_rpc_hooks_get_pid(),
						.header.tid = dserver_rpc_hooks_get_tid(),
						.header.architecture = dserver_rpc_hooks_get_architecture(),
						.header.s2c_number = dserver_s2c_msgnum_msync,
						.return_value = 0,
						.errno_result = 0,
					};

					call_ret = LINUX_SYSCALL3(__NR_msync, msync_call->address, msync_call->size, msync_call->sync_flags);

					if (call_ret < 0) {
						reply.return_value = -1;
						reply.errno_result = -call_ret;
					} else {
						reply.return_value = call_ret;
					}

#ifdef __NR_socketcall
					ret = LINUX_SYSCALL(__NR_socketcall, LINUX_SYS_SENDTO, ((long[6]) { socket, &reply, sizeof(reply), 0, dserver_rpc_hooks_get_server_address(), dserver_rpc_hooks_get_server_address_length() }));
#else
					ret = LINUX_SYSCALL(__NR_sendto, socket, &reply, sizeof(reply), 0, dserver_rpc_hooks_get_server_address(), dserver_rpc_hooks_get_server_address_length());
#endif
					if (ret < 0) {
						return ret;
					}
				} break;

				case dserver_s2c_msgnum_vm: {
					if (ret != sizeof(dserver_s2c_call_vm_t)) return -LINUX_EBADMSG;
					dserver_s2c_call_vm_t* vm_call = out_message->msg_iov->iov_base;
					dserver_s2c_reply_vm_t reply = {
						.header.call_number = 0x52cca11,
						.header.pid = dserver_rpc_hooks_get_pid(),
						.header.tid = dserver_rpc_hooks_get_tid(),
						.header.architecture = dserver_rpc_hooks_get_architecture(),
						.header.s2c_number = dserver_s2c_msgnum_vm,
					};
					reply.status = darling_vm_operation(&vm_call->request, &reply.result);
#ifdef __NR_socketcall
					ret = LINUX_SYSCALL(__NR_socketcall, LINUX_SYS_SENDTO, ((long[6]) { socket, &reply, sizeof(reply), 0, dserver_rpc_hooks_get_server_address(), dserver_rpc_hooks_get_server_address_length() }));
#else
					ret = LINUX_SYSCALL(__NR_sendto, socket, &reply, sizeof(reply), 0, dserver_rpc_hooks_get_server_address(), dserver_rpc_hooks_get_server_address_length());
#endif
					if (ret < 0) return ret;
				} break;

				default:
					__simple_printf("Invalid S2C call number: %d", callhdr->s2c_number);
					__simple_abort();
			}

			// go back and wait for another message
			// we'll stop once we receive a normal message (i.e. not an S2C call)
			goto retry;
		}
	}

	return ret;
};

#define dserver_rpc_hooks_get_bad_message_status() (-LINUX_EBADMSG)

#define dserver_rpc_hooks_get_communication_error_status() (-LINUX_ECOMM)

#define dserver_rpc_hooks_get_broken_pipe_status() (-LINUX_EPIPE)

#define dserver_rpc_hooks_close_fd(fd) ((int)LINUX_SYSCALL1(__NR_close, fd))

#define dserver_rpc_hooks_get_socket mach_driver_get_fd
// perf#30 (directive section 25): every generated wrapper names itself before asking for the transport, so a
// denied per-thread socket creation can report the callnum instead of a thread-entry label.
extern void __dserver_note_call(const char* name);
#define dserver_rpc_hooks_note_call(n) __dserver_note_call(n)

__attribute__((format(printf, 1, 2)))
void __dserver_rpc_hooks_printf(const char* format, ...);
#define dserver_rpc_hooks_printf __dserver_rpc_hooks_printf

#define dserver_rpc_hooks_atomic_save_t signal_atomic_mask_t

/* Generated RPC callbacks are infallible. Trap directly on mask failure
 * without entering logging, signal delivery, or another transport operation. */
static void dserver_rpc_hooks_atomic_begin(dserver_rpc_hooks_atomic_save_t* saved) {
	if (signal_atomic_begin(saved) < 0) {
		__builtin_trap();
	}
}

static void dserver_rpc_hooks_atomic_end(dserver_rpc_hooks_atomic_save_t* saved) {
	if (signal_atomic_end(saved) < 0) {
		__builtin_trap();
	}
}

#define dserver_rpc_hooks_get_interrupt_status() (-LINUX_EINTR)

extern void __dserver_rpc_hooks_push_reply(int socket, const dserver_rpc_hooks_msghdr_t* reply, size_t size);
#define dserver_rpc_hooks_push_reply __dserver_rpc_hooks_push_reply
