#ifndef DARLING_EMULATION_XATTR_NAMES_H
#define DARLING_EMULATION_XATTR_NAMES_H

/*
 * macOS extended-attribute names carry no Linux namespace, while every Linux
 * filesystem requires one.  Passing an Apple name such as
 * `com.apple.xcode.CreatedByBuildSystem` straight to setxattr(2) therefore
 * fails with EOPNOTSUPP, which surfaces in the guest as ENOTSUP and breaks
 * tools that treat a directory without the attribute as a failed create
 * (measured: Xcode's build system aborts on CreateBuildDirectory).
 *
 * Policy: a guest name that already begins with a Linux namespace is used as
 * it is; any other name is stored under `user.`.  Readers strip exactly the
 * `user.` the writer added.  The E-UNION overlay's internal `user.union.*`
 * markers are never exposed (they are hidden by the list filter below and by
 * the marker checks in the callers).
 *
 * A guest attribute literally named `union.something` collides with the
 * reserved namespace and stays hidden; that namespace is Darling-internal.
 */

#include <stddef.h>
#include <string.h>
#include <sys/errno.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/xattr/getxattr.h>

#define XATTR_LINUX_NAME_MAX 512

/* Attribute absence is ENOATTR on Darwin, not its distinct STREAMS ENODATA.
 * Use only for native xattr results (including results carried through finish),
 * never for namespace planning/preparation errors. */
static inline long xattr_native_result(long result)
{
	if (result == -LINUX_ENODATA)
		return -ENOATTR;
	return result < 0 ? errno_linux_to_bsd((int)result) : result;
}


/* Linux CREATE/REPLACE are 1/2, rather than Darwin's 2/4. */
static inline int xattr_linux_set_flags(int options)
{
	if ((options & ~(XATTR_GUEST_NOFOLLOW | XATTR_GUEST_CREATE | XATTR_GUEST_REPLACE)) ||
		(options & (XATTR_GUEST_CREATE | XATTR_GUEST_REPLACE)) ==
			(XATTR_GUEST_CREATE | XATTR_GUEST_REPLACE))
		return -1;
	return (options & (XATTR_GUEST_CREATE | XATTR_GUEST_REPLACE)) >> 1;
}

static inline int xattr_linux_name(const char *name, char *buf, size_t size)
{
	static const char *const known[] = { "user.", "trusted.", "security.", "system." };
	size_t i;
	size_t len;

	if (name == NULL)
		return -1;

	for (i = 0; i < sizeof(known) / sizeof(known[0]); i++)
	{
		size_t n = strlen(known[i]);
		if (strncmp(name, known[i], n) == 0)
		{
			if (strlen(name) + 1 > size)
				return -1;
			strcpy(buf, name);
			return 0;
		}
	}

	len = strlen(name);
	if (len + 6 > size)
		return -1;
	memcpy(buf, "user.", 5);
	memcpy(buf + 5, name, len + 1);
	return 0;
}

/* Returns 1 when the Linux entry is an internal marker that must stay hidden. */
static inline int xattr_guest_name(const char *linux_name, char *buf, size_t size)
{
	const char *out;

	if (strncmp(linux_name, "user.union.", 11) == 0)
		return 1;

	out = linux_name;
	if (strncmp(linux_name, "user.", 5) == 0)
		out = linux_name + 5;

	if (strlen(out) + 1 > size)
		return 1;
	strcpy(buf, out);
	return 0;
}

/*
 * Compact a native listing, or measure the exact guest listing for size == 0.
 * The native input may alias output. Return -1 for insufficient output and -2
 * for malformed native data; callers translate these to their errno domain.
 */
static inline long xattr_guest_list(char* native, size_t length, char* output, size_t size)
{
	size_t in = 0, out = 0;
	int short_buffer = 0;
	while (in < length)
	{
		const char* end = memchr(native + in, '\0', length - in);
		char guest[XATTR_LINUX_NAME_MAX];
		if (!end)
			return -2;
		if (xattr_guest_name(native + in, guest, sizeof(guest)) == 0)
		{
			size_t count = strlen(guest) + 1;
			if (size != 0)
			{
				if (out > size || count > size - out)
					short_buffer = 1;
				else if (!short_buffer)
					memmove(output + out, guest, count);
			}
			out += count;
		}
		in = (size_t)(end - native) + 1;
	}
	return short_buffer ? -1 : (long)out;
}

#endif
