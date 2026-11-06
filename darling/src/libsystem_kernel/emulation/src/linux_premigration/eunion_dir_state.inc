/* Included in vchroot_userspace.c, inside EUNION, after the name-buffer helpers.
 *
 * One descriptor object owns pinned physical directories and one merged cursor;
 * the alias table contains no snapshot ownership. All transitions below are
 * serialized within this process. Duplication, promotion and native close hold
 * this authority before binding authority through native effects/publication.
 *
 * A quiescent fork inherits valid private mappings, aliases and retained fds.
 * The child drains its inherited snapshot independently, NOT with a process-
 * shared cursor. The product prefork path must quiesce this lock before loader
 * locks. Raw fork concurrent with a transition remains unsupported: resetting
 * the inherited lock alone cannot repair a partially inherited transition.
 */
#define EUNION_MAXDIRS 256
#define EUNION_MAXDIR_ALIASES 1024

enum eunion_directory_phase {
	EUNION_DIRECTORY_CLOSED = 0,
	EUNION_DIRECTORY_OPENED,
	EUNION_DIRECTORY_MATERIALIZED,
	EUNION_DIRECTORY_EXHAUSTED,
	EUNION_DIRECTORY_INVALID
};

enum eunion_directory_alias_phase {
	EUNION_DIRECTORY_UNTRACKED = 0,
	EUNION_DIRECTORY_ALIAS
};

struct eunion_directory {
	enum eunion_directory_phase phase;
	unsigned int references;
	int upper_fd;
	int lower_fd;
	int error;
	bool private_root;
	bool image_devices;
	unsigned long long device;
	unsigned long long inode;
	size_t cursor;
	/* Raw linux_dirent64 records; mmap ownership uses the existing helpers. */
	struct eunion_name_buffer entries;
};

struct eunion_directory_alias {
	enum eunion_directory_alias_phase phase;
	int fd;
	struct eunion_directory* directory;
};

static struct eunion_directory eunion_directory_objects[EUNION_MAXDIRS];
static struct eunion_directory_alias eunion_directory_aliases[EUNION_MAXDIR_ALIASES];
static int eunion_directory_lock_owner;
#ifdef TEST
static void (*eunion_test_directory_locked)(void);
#endif

static void eunion_directory_lock(void)
{
	int pid = LINUX_SYSCALL(__NR_getpid);
	for (;;)
	{
		int expected = 0;
		if (__atomic_compare_exchange_n(&eunion_directory_lock_owner, &expected,
				pid, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
		{
#ifdef TEST
			if (eunion_test_directory_locked) eunion_test_directory_locked();
#endif
			return;
		}
		/* Only another process's inherited lock may be reset after fork. */
		if (expected != pid)
			__atomic_compare_exchange_n(&eunion_directory_lock_owner, &expected,
				0, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
		else {
#ifdef TEST
			/* Descriptor transitions now wait at directory authority first. */
			if (eunion_test_fd_contended) eunion_test_fd_contended();
#endif
			LINUX_SYSCALL(__NR_sched_yield);
		}
	}
}

static void eunion_directory_unlock(void)
{
	__atomic_store_n(&eunion_directory_lock_owner, 0, __ATOMIC_RELEASE);
}

static int eunion_directory_stat(int fd, stat_t* st)
{
#ifdef __NR_fstat64
	return LINUX_SYSCALL(__NR_fstat64, fd, st);
#else
	return LINUX_SYSCALL(__NR_fstat, fd, st);
#endif
}

static struct eunion_directory_alias* eunion_directory_alias_find(int fd)
{
	for (int i = 0; i < EUNION_MAXDIR_ALIASES; ++i)
		if (eunion_directory_aliases[i].phase == EUNION_DIRECTORY_ALIAS &&
				eunion_directory_aliases[i].fd == fd)
			return &eunion_directory_aliases[i];
	return 0;
}

static struct eunion_directory_alias* eunion_directory_alias_free(void)
{
	for (int i = 0; i < EUNION_MAXDIR_ALIASES; ++i)
		if (eunion_directory_aliases[i].phase == EUNION_DIRECTORY_UNTRACKED)
			return &eunion_directory_aliases[i];
	return 0;
}

static void eunion_directory_detach(struct eunion_directory_alias* alias)
{
	struct eunion_directory* directory = alias->directory;
	alias->phase = EUNION_DIRECTORY_UNTRACKED;
	alias->directory = 0;
	alias->fd = -1;
	if (--directory->references)
		return;
	directory->phase = EUNION_DIRECTORY_CLOSED;
	int upper = directory->upper_fd, lower = directory->lower_fd;
	directory->upper_fd = directory->lower_fd = -1;
	directory->cursor = 0;
	directory->error = 0;
	eunion_name_buffer_release(&directory->entries);
	if (upper >= 0)
		eunion_release_fd(upper);
	if (lower >= 0)
		eunion_release_fd(lower);
}

/* Hooks cover normal reuse, including reopening the same inode with a new
 * description. Also reject detectable raw close/reuse instead of touching the
 * old snapshot. Inode equality alone cannot discover unhooked same-inode opens. */
static int eunion_directory_alias_validate(struct eunion_directory_alias* alias)
{
	stat_t st;
	int result = eunion_directory_stat(alias->fd, &st);
	if (result >= 0 && ((unsigned long long)st.st_dev != alias->directory->device ||
			(unsigned long long)st.st_ino != alias->directory->inode))
		result = -LINUX_ESTALE;
	if (result < 0)
		eunion_directory_detach(alias);
	return result;
}

/* This is an independent open file description, never dup(): scans cannot
 * consume the guest descriptor's native directory position. */
static int eunion_directory_open_physical(int fd, int access, int inherit)
{
	char proc[50];
	__simple_sprintf(proc, "/proc/self/fd/%d", fd);
	int raw = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, proc,
		access | LINUX_O_DIRECTORY | LINUX_O_CLOEXEC, 0);
	return raw < 0 ? raw : eunion_retain_fd(raw, inherit);
}

static const char* eunion_directory_relative(const char* host, const char* root, int length)
{
	if (length > 0 && !strncmp(host, root, length) &&
			(host[length] == '/' || host[length] == '\0'))
		return host[length] ? host + length : "/";
	return 0;
}

/* Called while the newly opened fd is still private. The companion is captured
 * NOW; neither materialization nor rewind ever opens the original guest name.
 * Lazy adoption is only for inherited/raw descriptors; callers that need
 * identity across namespace changes must use vchroot_dir_opened at open time. */
static int eunion_directory_adopt(int fd)
{
	stat_t st;
	int result = eunion_directory_stat(fd, &st);
	if (result < 0)
		return result;
	if ((st.st_mode & LINUX_S_IFMT) != LINUX_S_IFDIR)
		return 0;
	int flags = LINUX_SYSCALL(__NR_fcntl, fd, LINUX_F_GETFL, 0);
	if (flags < 0)
		return flags;
	if (flags & LINUX_O_PATH)
		return 0; /* O_PATH cannot enumerate; preserve native getdents EBADF. */

	char host[4096];
	result = vchroot_read_fd_path(fd, host, sizeof(host));
	if (result < 0)
		return result;
	const char* upper_guest = eunion_directory_relative(host, prefix_path, prefix_path_len);
	const char* lower_guest = eunion_directory_relative(host, libexec_path, libexec_path_len);
	/* Nested roots belong to the most specific physical layer. */
	int physical_upper = upper_guest && (!lower_guest || prefix_path_len >= libexec_path_len);
	const char* guest = physical_upper ? upper_guest : lower_guest;
	if (!guest)
		return 0; /* Unmanaged/host escape: leave the kernel cursor authoritative. */

	struct eunion_directory_alias* alias = eunion_directory_alias_free();
	struct eunion_directory* directory = 0;
	for (int i = 0; i < EUNION_MAXDIRS; ++i)
		if (eunion_directory_objects[i].phase == EUNION_DIRECTORY_CLOSED)
		{
			directory = &eunion_directory_objects[i];
			break;
		}
	if (!alias || !directory)
		return -LINUX_EMFILE;

	/* Pin identity without imposing read permissions until enumeration. The
	 * procfs link must be followed here to retain the directory, not the link. */
	int physical = eunion_directory_open_physical(fd, LINUX_O_PATH, 1);
	if (physical < 0)
		return physical;
	char companion_path[4096];
	result = physical_upper ?
		eunion_host_path(libexec_path, libexec_path_len, guest, companion_path, sizeof(companion_path)) :
		eunion_host_path(prefix_path, prefix_path_len, guest, companion_path, sizeof(companion_path));
	if (result < 0)
	{
		eunion_release_fd(physical);
		return -LINUX_ENAMETOOLONG;
	}
	int companion = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, companion_path,
		LINUX_O_PATH | LINUX_O_DIRECTORY | LINUX_O_NOFOLLOW | LINUX_O_CLOEXEC, 0);
	if (companion < 0 && companion != -LINUX_ENOENT && companion != -LINUX_ENOTDIR)
	{
		eunion_release_fd(physical);
		return companion;
	}
	if (companion >= 0)
	{
		companion = eunion_retain_fd(companion, 1);
		if (companion < 0)
		{
			/* Adoption already closed the unretained companion on failure. */
			eunion_release_fd(physical);
			return companion;
		}
	}

	directory->upper_fd = physical_upper ? physical : companion;
	directory->lower_fd = physical_upper ? companion : physical;
	directory->device = (unsigned long long)st.st_dev;
	directory->inode = (unsigned long long)st.st_ino;
	directory->references = 1;
	directory->cursor = 0;
	directory->error = 0;
	directory->private_root = guest[0] == '/' && guest[1] == '\0';
	directory->image_devices = image_device_namespace_active && !strcmp(guest, "/dev");
	directory->entries.growable = 1;
	directory->phase = EUNION_DIRECTORY_OPENED;
	alias->fd = fd;
	alias->directory = directory;
	alias->phase = EUNION_DIRECTORY_ALIAS;
	return 0;
}

static int eunion_directory_opened_locked(int fd)
{
	return prefix_path_len >= 0 && libexec_path_len > 0 ? eunion_directory_adopt(fd) : 0;
}

static void eunion_directory_closed_locked(int fd)
{
	struct eunion_directory_alias* alias = eunion_directory_alias_find(fd);
	if (alias) eunion_directory_detach(alias);
}

static void eunion_directory_reset(struct eunion_directory* directory)
{
	eunion_name_buffer_release(&directory->entries);
	directory->cursor = 0;
	directory->error = 0;
	directory->phase = EUNION_DIRECTORY_OPENED;
}

/* Called with directory -> binding authority. Slots remain private reservations
 * until the native duplicate succeeds; adoption owns and unwinds its pins. */
static int eunion_directory_duplicate_prepare(struct eunion_fd_duplicate* tx)
{
	tx->source_directory = eunion_directory_alias_find(tx->source_fd);
	if (tx->source_directory) {
		int status = eunion_directory_alias_validate(tx->source_directory);
		if (status < 0) { tx->source_directory = 0; return status; }
	} else {
		int status = eunion_directory_opened_locked(tx->source_fd);
		if (status < 0) return status;
		tx->source_directory = eunion_directory_alias_find(tx->source_fd);
		tx->directory_adopted = tx->source_directory != 0;
	}
	tx->target_directory = tx->target_fd >= 0 ? eunion_directory_alias_find(tx->target_fd) : 0;
	if (tx->source_directory && !tx->target_directory) {
		tx->target_directory = eunion_directory_alias_free();
		if (!tx->target_directory) return -LINUX_EMFILE;
	}
	return 0;
}

static void eunion_directory_duplicate_finish(struct eunion_fd_duplicate* tx, long result)
{
	if (result < 0) {
		if (tx->directory_adopted) eunion_directory_detach(tx->source_directory);
		return;
	}
	if (tx->source_fd == tx->target_fd) return;
	if (tx->target_directory && tx->target_directory->phase == EUNION_DIRECTORY_ALIAS)
		eunion_directory_detach(tx->target_directory);
	if (tx->source_directory) {
		struct eunion_directory_alias* target = tx->target_directory;
		target->fd = (int)result;
		target->directory = tx->source_directory->directory;
		++target->directory->references;
		target->phase = EUNION_DIRECTORY_ALIAS;
	}
}

static int eunion_directory_promotion_prepare(struct eunion_fd_mutation* tx)
{
	stat_t upper;
	int status = eunion_native_fstat(tx->effect_fd, &upper);
	if (status < 0) return status;
	tx->effect_device = upper.st_dev; tx->effect_inode = upper.st_ino;
	if ((upper.st_mode & LINUX_S_IFMT) != LINUX_S_IFDIR) return 0;
	/* Explicit aliases of one binding share exactly one directory object.
	 * Internal wait/rollback fds are not cursor aliases. */
	for (int i = 0; i < EUNION_FD_ALIASES; i++) {
		if (eunion_fd_aliases[i].fd < 0 || eunion_fd_aliases[i].internal ||
				eunion_fd_aliases[i].binding != tx->binding) continue;
		struct eunion_directory_alias* alias = eunion_directory_alias_find(eunion_fd_aliases[i].fd);
		if (alias) { tx->directory = alias->directory; break; }
	}
	if (!tx->directory) return 0;
	tx->directory_pin = eunion_directory_open_physical(tx->effect_fd, LINUX_O_PATH, 1);
	return tx->directory_pin < 0 ? tx->directory_pin : 0;
}

static void eunion_directory_promotion_commit(struct eunion_fd_mutation* tx)
{
	if (!tx->directory) return;
	struct eunion_directory* directory = tx->directory;
	int old_upper = directory->upper_fd;
	directory->upper_fd = tx->directory_pin;
	tx->directory_pin = -1;
	directory->device = tx->effect_device; directory->inode = tx->effect_inode;
	/* A promotion is not close/reuse: retain the lower pin, materialized
	 * records, shared cursor and EOF. Rewind will rescan the promoted upper. */
	if (old_upper >= 0) eunion_release_fd(old_upper);
}

/* Cache only native inode/type values obtained from the pinned directory.
 * Never resolve a child using a now-replaced guest pathname. */
static int eunion_directory_append(struct eunion_name_buffer* entries,
		const struct linux_dirent64* native)
{
	size_t header = __builtin_offsetof(struct linux_dirent64, d_name);
	size_t name_length = strlen(native->d_name) + 1;
	size_t length = (header + name_length + 7) & ~(size_t)7;
	if (entries->used > (size_t)-1 - length || entries->count == __INT_MAX__)
		return -LINUX_EOVERFLOW;
	size_t required = entries->used + length;
	if (required > entries->capacity)
	{
		int result = eunion_name_buffer_grow(entries, required);
		if (result < 0)
			return result;
	}
	struct linux_dirent64* entry = (void*)(entries->data + entries->used);
	memset(entry, 0, length);
	entry->d_ino = native->d_ino;
	entry->d_type = native->d_type;
	entry->d_reclen = (unsigned short)length;
	entry->d_off = required;
	memcpy(entry->d_name, native->d_name, name_length);
	entries->used = required;
	++entries->count;
	return 0;
}

static int eunion_directory_scan(int physical, int upper, bool private_root,
		struct eunion_name_buffer* visible, struct eunion_name_buffer* hidden,
		struct eunion_name_buffer* entries, int device_policy)
{
	int scan = eunion_directory_open_physical(physical, LINUX_O_RDONLY, 0);
	if (scan < 0)
		return scan;
	char dirents[8192];
	int result;
	while ((result = LINUX_SYSCALL(__NR_getdents64, scan, dirents, sizeof(dirents))) > 0)
	{
		int position = 0;
		while (position < result)
		{
			struct linux_dirent64* entry = (void*)(dirents + position);
			size_t header = __builtin_offsetof(struct linux_dirent64, d_name);
			if ((size_t)(result - position) <= header ||
					entry->d_reclen <= header || entry->d_reclen > result - position ||
					!memchr(entry->d_name, '\0', entry->d_reclen - header))
			{
				result = -LINUX_EIO;
				goto done;
			}
			position += entry->d_reclen;
			const char* name = entry->d_name;
			if (name[0] == '.' && (!name[1] || (name[1] == '.' && !name[2])))
				continue;
			if (device_policy == 1 && image_device_name(name)) continue;
			if (device_policy == 2) {
				if (!image_device_name(name)) continue;
#ifndef TEST
				char child[4096];
				int length = __simple_snprintf(child, sizeof(child), "/proc/self/fd/%d/%s", physical, name);
				if (length < 0 || length >= sizeof(child)) { result = -LINUX_ENAMETOOLONG; goto done; }
				stat_t st;
				if (eunion_lstat(child, &st) < 0 || !image_device_candidate(&st)) continue;
				struct DADeviceInfo info;
				long size = LINUX_SYSCALL(__NR_lgetxattr, child, DA_DEVICE_XATTR, &info, sizeof(info));
				if (size != sizeof(info) || !image_device_valid(&st, &info) ||
					(info.flags & DA_DEVICE_EJECTED)) continue;
				entry->d_ino = st.st_ino;
				entry->d_type = (info.flags & DA_DEVICE_RAW) ? 2 : 6;
#endif
			}
			if (private_root && !strcmp(name, ".union-work"))
				continue;
			if (upper)
			{
				/* procfs follows only the intermediate pinned-directory link;
				 * eunion_has_marker keeps its nofollow policy for the child. */
				char child[4096];
				int length = __simple_snprintf(child, sizeof(child), "/proc/self/fd/%d/%s", physical, name);
				if (length < 0 || length >= (int)sizeof(child))
				{
					result = -LINUX_ENAMETOOLONG;
					goto done;
				}
				if (eunion_has_marker(child, EUNION_WH_XATTR))
				{
					int status = eunion_emit_name(hidden, name);
					if (status < 0) { result = status; goto done; }
					continue;
				}
			}
			else if (name_in_set(hidden, name))
				continue;
			int emitted = eunion_emit_name(visible, name);
			if (emitted < 0) { result = emitted; goto done; }
			if (emitted)
			{
				int status = eunion_directory_append(entries, entry);
				if (status < 0) { result = status; goto done; }
			}
		}
	}
 done:
	eunion_release_fd(scan);
	return result;
}

/* Reuse merged-directory cursors; data descriptors remain native. */
static int image_device_directory_scan(struct eunion_name_buffer* visible,
		struct eunion_name_buffer* hidden, struct eunion_name_buffer* entries)
{
	int host = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, "/dev",
		LINUX_O_RDONLY | LINUX_O_DIRECTORY | LINUX_O_NOFOLLOW | LINUX_O_CLOEXEC, 0);
	if (host < 0) return host;
	host = eunion_retain_fd(host, 0);
	if (host < 0) return host;
	int status = eunion_directory_scan(host, 0, false, visible, hidden, entries, 1);
	eunion_release_fd(host);
	if (status < 0) return status;
	char path[4096];
	if (eunion_host_path(prefix_path, prefix_path_len, DA_DEVICE_NAMESPACE, path, sizeof(path)) < 0)
		return -LINUX_ENAMETOOLONG;
	int root = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, path,
		LINUX_O_RDONLY | LINUX_O_DIRECTORY | LINUX_O_NOFOLLOW | LINUX_O_CLOEXEC, 0);
	if (root == -LINUX_ENOENT) return 0;
	if (root < 0) return root;
	root = eunion_retain_fd(root, 0);
	if (root < 0) return root;
	char buffer[8192];
	while ((status = LINUX_SYSCALL(__NR_getdents64, root, buffer, sizeof(buffer))) > 0) {
		int position = 0;
		while (position < status) {
			struct linux_dirent64* entry = (void*)(buffer + position);
			size_t header = __builtin_offsetof(struct linux_dirent64, d_name);
			if (status - position <= header || entry->d_reclen <= header ||
				entry->d_reclen > status - position ||
				!memchr(entry->d_name, 0, entry->d_reclen - header)) {
				status = -LINUX_EIO; goto done;
			}
			position += entry->d_reclen;
			if (strlen(entry->d_name) != 16) continue;
			int valid = 1;
			for (int i = 0; i < 16; ++i)
				if (!((entry->d_name[i] >= '0' && entry->d_name[i] <= '9') ||
					(entry->d_name[i] >= 'a' && entry->d_name[i] <= 'f'))) valid = 0;
			if (!valid) continue;
			int image = LINUX_SYSCALL(__NR_openat, root, entry->d_name,
				LINUX_O_RDONLY | LINUX_O_DIRECTORY | LINUX_O_NOFOLLOW | LINUX_O_CLOEXEC, 0);
			if (image == -LINUX_ENOENT || image == -LINUX_ENOTDIR) continue;
			if (image < 0) { status = image; goto done; }
			image = eunion_retain_fd(image, 0);
			if (image < 0) { status = image; goto done; }
			int result = eunion_directory_scan(image, 0, false, visible, hidden, entries, 2);
			eunion_release_fd(image);
			if (result < 0) { status = result; goto done; }
		}
	}
done:
	eunion_release_fd(root);
	return status;
}

static int eunion_directory_materialize(struct eunion_directory* directory)
{
	struct eunion_name_buffer visible = { .growable = 1 };
	struct eunion_name_buffer hidden = { .growable = 1 };
	struct eunion_name_buffer entries = { .growable = 1 };
	int result = 0, opaque = 0;
	if (directory->image_devices) {
		result = image_device_directory_scan(&visible, &hidden, &entries);
		goto complete;
	}
	if (directory->upper_fd >= 0)
	{
		/* O_PATH pins cannot use fgetxattr. The trailing dot follows the
		 * intermediate procfs link while retaining the marker's final-
		 * component nofollow policy on the actual pinned directory. */
		char proc[52];
		__simple_sprintf(proc, "/proc/self/fd/%d/.", directory->upper_fd);
		opaque = eunion_has_marker(proc, EUNION_OPAQUE_XATTR);
		result = eunion_directory_scan(directory->upper_fd, 1, directory->private_root,
			&visible, &hidden, &entries, 0);
	}
	if (result >= 0 && !opaque && directory->lower_fd >= 0)
		result = eunion_directory_scan(directory->lower_fd, 0, directory->private_root,
			&visible, &hidden, &entries, 0);
complete:
	eunion_name_buffer_release(&visible);
	eunion_name_buffer_release(&hidden);
	if (result < 0)
	{
		eunion_name_buffer_release(&entries);
		directory->error = result;
		directory->phase = EUNION_DIRECTORY_INVALID;
		return result;
	}
	directory->entries = entries; /* Publish only a complete snapshot. */
	directory->cursor = 0;
	directory->phase = entries.used ? EUNION_DIRECTORY_MATERIALIZED : EUNION_DIRECTORY_EXHAUSTED;
	return 0;
}

int vchroot_dir_seek(int fd, long long offset, int whence, long long* result)
{
	unsigned long long saved;
	int masked = signal_atomic_begin(&saved);
	if (masked < 0) { *result = masked; return 1; }
	eunion_directory_lock();
	struct eunion_directory_alias* alias = eunion_directory_alias_find(fd);
	if (!alias)
	{
		eunion_directory_unlock();
		eunion_signals_restore(&saved);
		return 0;
	}
	int validation = eunion_directory_alias_validate(alias);
	if (validation < 0)
	{
		*result = validation;
		eunion_directory_unlock();
		eunion_signals_restore(&saved);
		return 1;
	}
	struct eunion_directory* directory = alias->directory;
	*result = -LINUX_EINVAL;
	if (whence == 0 && offset == 0)
	{
		eunion_directory_reset(directory);
		*result = 0;
		goto done;
	}
	if (directory->phase == EUNION_DIRECTORY_INVALID)
	{
		*result = directory->error;
		goto done;
	}
	if (whence == 1)
	{
		if (offset < -(long long)directory->cursor ||
				offset > (long long)(directory->entries.used - directory->cursor))
			goto done;
		offset += (long long)directory->cursor;
	}
	else if (whence != 0)
		goto done;
	if (offset < 0 || (unsigned long long)offset > directory->entries.used)
		goto done;
	/* Validate complete record boundaries, not arbitrary bytes in a name. */
	size_t boundary = 0;
	while (boundary < (size_t)offset)
	{
		const struct linux_dirent64* entry = (void*)(directory->entries.data + boundary);
		boundary += entry->d_reclen;
	}
	if (boundary != (size_t)offset)
		goto done;
	directory->cursor = boundary;
	if (directory->phase != EUNION_DIRECTORY_OPENED)
		directory->phase = boundary == directory->entries.used ?
			EUNION_DIRECTORY_EXHAUSTED : EUNION_DIRECTORY_MATERIALIZED;
	*result = offset;
 done:
	eunion_directory_unlock();
	eunion_signals_restore(&saved);
	return 1;
}

int vchroot_getdents_merge(int fd, char* out, int cap)
{
	if (prefix_path_len < 0)
		return -LINUX_ENOENT;
	if (libexec_path_len <= 0)
		return LINUX_SYSCALL(__NR_getdents64, fd, out, cap);
	if (!out || cap <= 0)
		return -LINUX_EINVAL;
	unsigned long long saved;
	int masked = signal_atomic_begin(&saved);
	if (masked < 0) return masked;
	eunion_directory_lock();
	struct eunion_directory_alias* alias = eunion_directory_alias_find(fd);
	int result = 0;
	stat_t st;
	result = eunion_directory_stat(fd, &st);
	if (result < 0)
	{
		if (alias)
			eunion_directory_detach(alias);
		goto done;
	}
	if (alias && ((unsigned long long)st.st_dev != alias->directory->device ||
			(unsigned long long)st.st_ino != alias->directory->inode))
	{
		eunion_directory_detach(alias);
		alias = 0;
	}
	if (!alias)
	{
		result = eunion_directory_adopt(fd);
		if (result < 0)
			goto done;
		alias = eunion_directory_alias_find(fd);
		if (!alias)
		{
			/* Includes regular fds: the kernel supplies genuine ENOTDIR. */
			result = LINUX_SYSCALL(__NR_getdents64, fd, out, cap);
			goto done;
		}
	}
	struct eunion_directory* directory = alias->directory;
	if (directory->phase == EUNION_DIRECTORY_OPENED)
	{
		result = eunion_directory_materialize(directory);
		if (result < 0)
			goto done;
	}
	if (directory->phase == EUNION_DIRECTORY_INVALID)
	{
		result = directory->error;
		goto done;
	}
	if (directory->phase == EUNION_DIRECTORY_EXHAUSTED)
		goto done;
	if (directory->phase != EUNION_DIRECTORY_MATERIALIZED)
	{
		result = -LINUX_EBADF;
		goto done;
	}
	while (directory->cursor < directory->entries.used)
	{
		const struct linux_dirent64* entry = (void*)(directory->entries.data + directory->cursor);
		if (entry->d_reclen > cap - result)
		{
			if (!result)
				result = -LINUX_EINVAL;
			goto done;
		}
		memcpy(out + result, entry, entry->d_reclen);
		result += entry->d_reclen;
		directory->cursor += entry->d_reclen;
	}
	directory->phase = EUNION_DIRECTORY_EXHAUSTED;
 done:
	eunion_directory_unlock();
	eunion_signals_restore(&saved);
	return result;
}
