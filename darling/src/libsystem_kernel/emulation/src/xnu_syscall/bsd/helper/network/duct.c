#include <darling/emulation/xnu_syscall/bsd/helper/network/duct.h>

#include <sys/socket.h>
#include <sys/errno.h>
#include <string.h>
#include <stddef.h>

#include <darling/emulation/conversion/network/duct.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>

unsigned long sockaddr_fixup_size_from_bsd(const void* bsd_sockaddr, int bsd_sockaddr_len) {
	/* VibeDarling's allocation floor also preserves oversized guest inputs:
	 * callers copy all supplied bytes before rewriting the local address. */
	unsigned long size = bsd_sockaddr_len > 0 ? bsd_sockaddr_len : 0;
	if (bsd_sockaddr_len >= 2 && ((const struct sockaddr_fixup*)bsd_sockaddr)->bsd_family == PF_LOCAL && size < sizeof(struct sockaddr_fixup))
		size = sizeof(struct sockaddr_fixup);
	return size;
}

int sockaddr_fixup_from_bsd(struct sockaddr_fixup* out, const void* bsd_sockaddr, int bsd_sockaddr_len) {
	int ret = bsd_sockaddr_len;
	if (bsd_sockaddr_len < 2)
		return -EINVAL;

	memcpy(out, bsd_sockaddr, bsd_sockaddr_len);

	out->linux_family = sfamily_bsd_to_linux(out->bsd_family);

	if (out->linux_family == LINUX_PF_LOCAL) {
		struct vchroot_expand_args vc;
		vc.flags = VCHROOT_FOLLOW;
		vc.dfd = get_perthread_wd();

		/* Darwin permits SUN_LEN without a terminating NUL. Bound the read
		 * by both the supplied length and the source ABI, as in VibeDarling's
		 * copy_path, not by the larger host destination. */
		size_t path_length = bsd_sockaddr_len - offsetof(struct sockaddr_fixup, bsd_sun_path);
		if (path_length > sizeof(out->bsd_sun_path))
			path_length = sizeof(out->bsd_sun_path);
		path_length = strnlen(out->bsd_sun_path, path_length);
		memcpy(vc.path, out->bsd_sun_path, path_length);
		vc.path[path_length] = '\0';

		ret = vchroot_expand(&vc);
		if (ret < 0)
			return errno_linux_to_bsd(ret);

		__SIZE_TYPE__ expanded_length = strlen(vc.path);
		if (expanded_length >= sizeof(out->sun_path))
			return errno_linux_to_bsd(-LINUX_ENAMETOOLONG);

		memcpy(out->sun_path, vc.path, expanded_length + 1);
		ret = offsetof(struct sockaddr_fixup, sun_path) + expanded_length + 1;
	}

	return ret;
}

int sockaddr_fixup_from_linux(void* out, const void* linux_sockaddr, int linux_sockaddr_len, unsigned int capacity) {
	const struct sockaddr_fixup* in = linux_sockaddr;
	unsigned char header[2];
	int ret = linux_sockaddr_len;
	if (linux_sockaddr_len < 2 || (unsigned int)linux_sockaddr_len > sizeof(union sockaddr_fixup_buffer))
		return -EINVAL;

	header[1] = sfamily_linux_to_bsd(in->linux_family);
	if (header[1] == PF_LOCAL && linux_sockaddr_len > 2) {
		struct vchroot_unexpand_args vc;
		size_t length = linux_sockaddr_len - offsetof(struct sockaddr_fixup, sun_path);
		if (length > sizeof(in->sun_path))
			length = sizeof(in->sun_path);
		length = strnlen(in->sun_path, length);
		memcpy(vc.path, in->sun_path, length);
		vc.path[length] = '\0';
		ret = vchroot_unexpand(&vc);
		if (ret < 0)
			return errno_linux_to_bsd(ret);
		length = strlen(vc.path);
		/* Do not truncate an address into another socket's identity. Darwin
		 * can represent all 104 path bytes without a terminating NUL. */
		if (length > sizeof(in->bsd_sun_path))
			return errno_linux_to_bsd(-LINUX_ENAMETOOLONG);
		size_t bytes = length + (length < sizeof(in->bsd_sun_path));
		ret = offsetof(struct sockaddr_fixup, bsd_sun_path) + bytes;
		if (capacity > 2) {
			size_t copied = capacity - 2;
			if (copied > bytes)
				copied = bytes;
			memcpy((char*)out + 2, vc.path, copied);
		}
	} else if (capacity > 2 && ret > 2) {
		size_t copied = capacity < (unsigned int)ret ? capacity : (unsigned int)ret;
		memmove((char*)out + 2, (const char*)linux_sockaddr + 2, copied - 2);
	}
	header[0] = ret;
	if (capacity > sizeof(header))
		capacity = sizeof(header);
	memcpy(out, header, capacity);
	return ret;
}
