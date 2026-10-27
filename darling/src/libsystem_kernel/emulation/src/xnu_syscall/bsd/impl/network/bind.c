#include <darling/emulation/xnu_syscall/bsd/impl/network/bind.h>

#include <sys/errno.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <stddef.h>
#include <string.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/duct.h>

#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>

static long bind_native(int fd, const void* address, int length)
{
#ifdef __NR_socketcall
	return LINUX_SYSCALL(__NR_socketcall, LINUX_SYS_BIND,
		((long[6]) { fd, (long)address, length }));
#else
	return LINUX_SYSCALL(__NR_bind, fd, address, length);
#endif
}

long sys_bind(int fd, const void* name, int socklen)
{
	if (!name)
		return -EFAULT;
	if (socklen < 2 || socklen > 512)
		return -EINVAL;
	struct sockaddr_fixup* fixed =
		__builtin_alloca(sockaddr_fixup_size_from_bsd(name, socklen));
#ifdef EUNION
	const struct sockaddr* address = name;
	if (address->sa_family == AF_UNIX &&
		socklen > (int)offsetof(struct sockaddr_un, sun_path) &&
		((const struct sockaddr_un*)name)->sun_path[0]) {
		const struct sockaddr_un* local = name;
		size_t available = socklen - offsetof(struct sockaddr_un, sun_path);
		if (available > sizeof(local->sun_path))
			available = sizeof(local->sun_path);
		size_t length = strnlen(local->sun_path, available);
		struct vchroot_expand_args vc;
		memcpy(vc.path, local->sun_path, length);
		vc.path[length] = '\0';
		vc.flags = 0;
		vc.dfd = get_perthread_wd();
		struct eunion_mutation mutation = {0};
		mutation.flags = EUNION_MUTATION_BIND;
		enum eunion_effect effect;
		int ret = vchroot_mutation_plan(&mutation, &vc, EUNION_INTENT_CREATE_EXCLUSIVE);
		if (ret < 0)
			return errno_linux_to_bsd(ret == -EEXIST ? -EADDRINUSE : ret);
		ret = vchroot_mutation_prepare(&mutation, &vc, &effect);
		if (ret < 0)
			return errno_linux_to_bsd(ret == -EEXIST ? -EADDRINUSE : ret);
		/* Preparation holds the shared namespace execution gate. Derive and
		 * revalidate an ordinary native spelling from its pinned parent;
		 * never publish a proc-fd transport alias as a socket address. */
		ret = vchroot_mutation_bind_path(&mutation, &vc,
			fixed->sun_path, sizeof(fixed->sun_path));
		if (ret == 0) {
			fixed->linux_family = AF_UNIX;
			int native_length = offsetof(struct sockaddr_fixup, sun_path) +
				strlen(fixed->sun_path) + 1;
			ret = effect == EUNION_EFFECT_NATIVE_REQUIRED
				? bind_native(fd, fixed, native_length) : -EIO;
		}
		int finished = vchroot_mutation_finish(&mutation, ret);
		if (finished < 0)
			return errno_linux_to_bsd(finished);
		return ret < 0 ? errno_linux_to_bsd(ret) : ret;
	}
#endif
	int length = sockaddr_fixup_from_bsd(fixed, name, socklen);
	if (length < 0)
		return length;
	int ret = bind_native(fd, fixed, length);
	return ret < 0 ? errno_linux_to_bsd(ret) : ret;
}
