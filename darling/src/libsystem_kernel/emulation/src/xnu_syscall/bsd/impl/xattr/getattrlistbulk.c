#include <darling/emulation/xnu_syscall/bsd/impl/xattr/getattrlistbulk.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/dirent/getdirentries.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/xnu_syscall/bsd/helper/xattr/getattrlist_pack.h>
#include <darling/emulation/xnu_syscall/bsd/helper/xattr/getattrlist_identity.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/close.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/lseek.h>


#ifndef LINUX_O_RDONLY
#define LINUX_O_RDONLY    0
#endif
#define LINUX_O_DIRECTORY 0200000
#define LINUX_SEEK_SET 0
#define LINUX_SEEK_CUR 1

static long bulk_getdents(int fd, char* buffer, size_t size)
{
#ifdef EUNION
	return vchroot_getdents_merge(fd, buffer, size);
#else
	return LINUX_SYSCALL(__NR_getdents64, fd, buffer, size);
#endif
}

static int bulk_entry_path(int fd, const char* name, unsigned int flags,
		struct vchroot_expand_args* path)
{
	size_t length = strlen(name);
	if (length >= sizeof(path->path))
		return -1;
	memcpy(path->path, name, length + 1);
	path->dfd = fd;
	path->flags = flags;
	return vchroot_expand(path);
}

static int is_dot_or_dotdot(const char* name)
{
	if (name[0] != '.')
		return 0;
	if (name[1] == '\0')
		return 1;
	if (name[1] == '.' && name[2] == '\0')
		return 1;
	return 0;
}

static unsigned int dir_entry_count(int dirfd, const char* name)
{
	struct vchroot_expand_args path;
	if (bulk_entry_path(dirfd, name, VCHROOT_FOLLOW, &path) < 0)
		return 0;
	int subfd = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, path.path,
		LINUX_O_RDONLY | LINUX_O_DIRECTORY, 0);
	if (subfd < 0)
		return 0;

	unsigned int n = 0;
	char buf[2048];
	while (1) {
		long r = bulk_getdents(subfd, buf, sizeof(buf));
		if (r <= 0)
			break;
		for (char* it = buf; it < buf + r; it += ((struct linux_dirent64*) it)->d_reclen) {
			if (!is_dot_or_dotdot(((struct linux_dirent64*) it)->d_name))
				++n;
		}
	}

	close_internal(subfd);
	return n;
}

long sys_getattrlistbulk(int fd, struct xnu_attrlist* alist, void* attributeBuffer, __SIZE_TYPE__ bufferSize, unsigned long options)
{
	(void)options;

	if (!attributeBuffer)
		return -EFAULT;

	int rv = darling_attrlist_validate(alist, 1);
	if (rv < 0)
		return rv;

	/* Volume attributes belong to getattrlist, not directory-entry records. */
	if (alist->volattr) return -EINVAL;

	const int need_type = darling_attr_wants_objtype(alist);
	char* outp = (char*)attributeBuffer;
	size_t out_remaining = bufferSize;
	int count = 0;

	while (1) {
		char dbuf[4096];
		long long committed_off = sys_lseek(fd, 0, LINUX_SEEK_CUR);
		if (committed_off < 0)
			return committed_off;
		long n = bulk_getdents(fd, dbuf, sizeof(dbuf));
		if (n < 0)
			return errno_linux_to_bsd(n);
		if (n == 0)
			return count;

		int stopped_early = 0;

		for (char* iter = dbuf; iter < dbuf + n; ) {
			struct linux_dirent64* de = (struct linux_dirent64*)iter;
			char* de_next = iter + de->d_reclen;

			if (is_dot_or_dotdot(de->d_name)) {
				committed_off = (long long)de->d_off;
				iter = de_next;
				continue;
			}

			struct darling_attrpack_entry entry;
			memset(&entry, 0, sizeof(entry));

			entry.name = de->d_name;
			entry.name_len = strlen(de->d_name);

			unsigned int objtype = DARLING_DTAPE_VNON;
			if (need_type) {
				objtype = darling_objtype_from_dtype(de->d_type);
				if (objtype == DARLING_DTAPE_VNON) {
					struct linux_stat lst;
					long sr;
					struct vchroot_expand_args path;
					sr = bulk_entry_path(fd, de->d_name, 0, &path);
					if (sr >= 0) {
#ifdef __NR_newfstatat
						sr = LINUX_SYSCALL(__NR_newfstatat, LINUX_AT_FDCWD, path.path, &lst, LINUX_AT_SYMLINK_NOFOLLOW);
#else
						sr = LINUX_SYSCALL(__NR_fstatat64, LINUX_AT_FDCWD, path.path, &lst, LINUX_AT_SYMLINK_NOFOLLOW);
#endif
					}
					if (sr >= 0)
						objtype = darling_objtype_from_mode(lst.st_mode);
				}
			}

			if (alist->commonattr & DARLING_ATTR_CMN_OBJTYPE) {
				entry.has_objtype = 1;
				entry.objtype = objtype;
			}
			if (alist->commonattr & DARLING_ATTR_CMN_OBJTAG) {
				entry.has_objtag = 1;
				entry.objtag = DARLING_VT_UNKNOWN;
			}
			unsigned int identity_attributes = alist->commonattr &
				(DARLING_ATTR_CMN_CRTIME | DARLING_ATTR_CMN_FILEID);
			if (identity_attributes) {
				struct vchroot_expand_args path;
				struct darling_statx_identity identity;
				memset(&identity, 0, sizeof(identity));
				long ir = bulk_entry_path(fd, de->d_name, 0, &path);
				if (ir >= 0)
					ir = LINUX_SYSCALL(__NR_statx, path.dfd, path.path,
						LINUX_AT_SYMLINK_NOFOLLOW, 0x7ff | DARLING_STATX_BTIME, &identity);
				if (ir >= 0 && (identity.mask & DARLING_STATX_INO)) {
					entry.has_file_id = 1;
					entry.file_id = identity.inode;
				}
				if (ir >= 0 && (identity.mask & DARLING_STATX_BTIME)) {
					entry.creation_sec = (intptr_t)identity.birth_time.seconds;
					entry.creation_nsec = identity.birth_time.nanoseconds;
					if ((int64_t)entry.creation_sec == identity.birth_time.seconds)
						entry.has_creation_time = 1;
				}
				if (ir < 0) entry.error = (uint32_t)-errno_linux_to_bsd(ir);
				if (!(alist->commonattr & DARLING_ATTR_CMN_RETURNED_ATTRS) &&
					(ir < 0 ||
					 ((identity_attributes & DARLING_ATTR_CMN_FILEID) && !entry.has_file_id) ||
					 ((identity_attributes & DARLING_ATTR_CMN_CRTIME) && !entry.has_creation_time))) {
					long seek = sys_lseek(fd, committed_off, LINUX_SEEK_SET);
					if (seek < 0) return seek;
					return count ? count : ir < 0 ? errno_linux_to_bsd(ir) : -ENOTSUP;
				}
			}
			if (alist->commonattr & DARLING_ATTR_CMN_FNDRINFO) {
				static const char zero_finderinfo[32] = {0};
				entry.has_finderinfo = 1;
				entry.finderinfo = zero_finderinfo;
			}
			if (alist->commonattr & DARLING_ATTR_CMN_ERROR) {
				entry.has_error = 1;
			}
			if ((alist->dirattr & DARLING_ATTR_DIR_ENTRYCOUNT) && objtype == DARLING_DTAPE_VDIR) {
				entry.has_dir_entrycount = 1;
				entry.dir_entrycount = dir_entry_count(fd, de->d_name);
			}
			if ((alist->fileattr & DARLING_ATTR_FILE_RSRCLENGTH) && objtype == DARLING_DTAPE_VREG) {
				entry.has_file_rsrclength = 1;
				entry.file_rsrclength = 0;
			}

			size_t space_needed = darling_attrpack_entry_size(alist, &entry);
			if (space_needed > out_remaining) {
				stopped_early = 1;
				break;
			}

			size_t packed = darling_attrpack_entry(outp, alist, &entry);
			outp += packed;
			out_remaining -= packed;
			committed_off = (long long)de->d_off;
			++count;
			iter = de_next;
		}

		if (stopped_early) {
			if (committed_off >= 0)
				sys_lseek(fd, committed_off, LINUX_SEEK_SET);
			if (count == 0)
				return -EINVAL;
			return count;
		}

		if (count > 0)
			return count;
	}
}
