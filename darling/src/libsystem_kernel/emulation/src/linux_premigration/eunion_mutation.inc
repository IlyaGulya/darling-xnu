/* The resolver supplies visibility; this machine alone selects writable
 * authority and owns reversible namespace effects through commit/abort. */
#ifdef TEST
static void (*eunion_test_after_prepare)(void);
#endif
#ifndef LINUX_EISDIR
#define LINUX_EISDIR 21
#endif
#ifndef LINUX_ENOTEMPTY
#define LINUX_ENOTEMPTY 39
#endif
#ifndef LINUX_EBUSY
#define LINUX_EBUSY 16
#endif
#ifndef LINUX_AT_REMOVEDIR
#define LINUX_AT_REMOVEDIR 0x200
#endif
#ifndef LINUX_O_NONBLOCK
#define LINUX_O_NONBLOCK 04000
#endif
#ifndef LINUX_EACCES
#define LINUX_EACCES 13
#endif
#define EUNION_RENAME_NOREPLACE 1
#define EUNION_RENAME_EXCHANGE 2

static int eunion_native_fstat(int fd, stat_t* st)
{
#ifdef __NR_fstat64
	return LINUX_SYSCALL(__NR_fstat64, fd, st);
#else
	return LINUX_SYSCALL(__NR_fstat, fd, st);
#endif
}
static int eunion_native_rename(int from, const char* old, int to, const char* name, unsigned flags)
{
	return LINUX_SYSCALL(__NR_renameat2, from, old, to, name, flags);
}
static void eunion_namespace_release(int capability);
static void eunion_mutation_restore_signals(struct eunion_mutation* tx)
{
	if (!tx->signals_held) return;
	tx->signals_held = 0;
	if (signal_atomic_end(&tx->saved_signals) < 0) __builtin_trap();
}
static void eunion_mutation_release(struct eunion_mutation* tx)
{
	eunion_release_fd(tx->target_fd);
	eunion_release_fd(tx->parent_fd);
	eunion_release_fd(tx->work_fd);
	eunion_release_fd(tx->pin_fd);
	if (tx->lock_fd >= 0) eunion_namespace_release(tx->lock_fd);
	tx->target_fd = tx->parent_fd = tx->work_fd = tx->pin_fd = tx->lock_fd = -1;
	tx->lock_mode = EUNION_NAMESPACE_NONE;
	eunion_mutation_restore_signals(tx);
}
static int eunion_mutation_discard_copy(struct eunion_mutation*);
static int eunion_mutation_fail(struct eunion_mutation* tx, int status)
{
	if (tx->created_upper) {
		int cleanup = eunion_mutation_discard_copy(tx);
		if (cleanup < 0) status = cleanup;
	}
	eunion_mutation_release(tx);
	tx->phase = EUNION_PHASE_ABORTED;
	return status;
}
static int eunion_intent_creates(enum eunion_intent intent)
{
	return intent == EUNION_INTENT_CREATE || intent == EUNION_INTENT_CREATE_EXCLUSIVE ||
		intent == EUNION_INTENT_LINK_DESTINATION || intent == EUNION_INTENT_RENAME_DESTINATION;
}
static int eunion_visibility_exists(enum eunion_visibility state)
{
	return state != EUNION_ABSENT && state != EUNION_WHITEOUT && state != EUNION_UNRESOLVED;
}
static int eunion_directory_empty(const char* guest)
{
	char byte;
	int status = vchroot_readdir_merge(guest, &byte, 1);
	if (status == -LINUX_EOVERFLOW || status > 0) return -LINUX_ENOTEMPTY;
	return status;
}
/* Resolve a missing/whiteouted leaf through its existing, followed parent.
 * This deliberately has no absolute-path shortcut bypassing parent symlinks. */
static int eunion_missing_leaf(struct vchroot_expand_args* args, const char* spelling)
{
	char trimmed[4096];
	size_t total = strlen(spelling);
	while (total > 1 && spelling[total - 1] == '/') total--;
	memcpy(trimmed, spelling, total); trimmed[total] = 0; spelling = trimmed;
	char parent[4096], leaf[256];
	const char* slash = strrchr(spelling, '/');
	const char* name = slash ? slash + 1 : spelling;
	size_t length = strlen(name);
	if (!length || length >= sizeof(leaf)) return -LINUX_ENAMETOOLONG;
	memcpy(leaf, name, length + 1);
	if (!slash) memcpy(parent, ".", 2);
	else if (slash == spelling) memcpy(parent, "/", 2);
	else { size_t n = (size_t)(slash - spelling); memcpy(parent, spelling, n); parent[n] = 0; }
	unsigned flags = args->flags;
	memcpy(args->path, parent, strlen(parent) + 1);
	args->flags = VCHROOT_FOLLOW;
	int status = vchroot_expand(args);
	args->flags = flags;
	if (status < 0) return status;
	stat_t st;
	status = eunion_lstat(args->path, &st);
	if (status < 0) return status;
	if ((st.st_mode & LINUX_S_IFMT) != LINUX_S_IFDIR) return -LINUX_ENOTDIR;
	length = strlen(args->path);
	if (length + strlen(leaf) + 2 > sizeof(args->path)) return -LINUX_ENAMETOOLONG;
	if (length > 1) args->path[length++] = '/';
	memcpy(args->path + length, leaf, strlen(leaf) + 1);
	return 0;
}
static int eunion_mutation_resolve(struct eunion_mutation*, struct vchroot_expand_args*,
	enum eunion_intent, size_t spelling_size);
int vchroot_mutation_plan(struct eunion_mutation* tx, struct vchroot_expand_args* args,
	enum eunion_intent intent)
{
	if (tx && tx->phase == EUNION_PHASE_PREPARED) {
		int cleanup = vchroot_mutation_finish(tx, -LINUX_EINVAL);
		return cleanup < 0 ? cleanup : -LINUX_EINVAL;
	}
	if (!tx || !args || tx->phase != EUNION_PHASE_INVALID ||
		intent < EUNION_INTENT_CONTENT_WRITE || intent > EUNION_INTENT_READ_OPEN)
		return -LINUX_EINVAL;
	tx->parent_fd = tx->target_fd = tx->work_fd = tx->pin_fd = tx->lock_fd = -1;
	tx->intent = intent;
	tx->action = EUNION_ACTION_REJECT;
	size_t size = strnlen(args->path, sizeof(args->path));
	if (!size) return eunion_mutation_fail(tx, -LINUX_ENOENT);
	if (size == sizeof(args->path)) return eunion_mutation_fail(tx, -LINUX_ENAMETOOLONG);
	if (args->path[0] != '/') tx->flags |= EUNION_MUTATION_RELATIVE;
	if (args->path[size - 1] == '/') tx->flags |= EUNION_MUTATION_TRAILING_SLASH;
	if (intent == EUNION_INTENT_READ_OPEN || intent == EUNION_INTENT_CREATE ||
		intent == EUNION_INTENT_CREATE_EXCLUSIVE) {
		if (intent == EUNION_INTENT_READ_OPEN && !(tx->flags & EUNION_MUTATION_OPEN))
			return eunion_mutation_fail(tx, -LINUX_EINVAL);
		tx->visibility = EUNION_UNRESOLVED;
		tx->action = EUNION_ACTION_RESOLVE;
		tx->phase = EUNION_PHASE_PLANNED;
		return 0;
	}
	return eunion_mutation_resolve(tx, args, intent, size);
}
static int eunion_mutation_resolve(struct eunion_mutation* tx, struct vchroot_expand_args* args,
	enum eunion_intent intent, size_t spelling_size)
{
	char spelling[4096];
	if (eunion_intent_creates(intent)) memcpy(spelling, args->path, spelling_size + 1);
	int status = vchroot_expand(args);
	if (status == -LINUX_ENOENT && eunion_intent_creates(intent))
		status = eunion_missing_leaf(args, spelling);
	if (status < 0) return eunion_mutation_fail(tx, status);
	struct eunion_resolver resolver = eunion_current_resolver();
	status = eunion_guest_path_from_host(&resolver, args->path, tx->guest, sizeof(tx->guest));
	if (status < 0) return eunion_mutation_fail(tx, -LINUX_ENAMETOOLONG);
	if (status > 0 || !eunion_manage(tx->guest)) {
		tx->visibility = EUNION_HOST;
		tx->action = EUNION_ACTION_HOST;
		memcpy(tx->guest, args->path, strlen(args->path) + 1);
		stat_t host;
		int named = eunion_lstat(args->path, &host);
		if (named < 0 && !eunion_intent_creates(intent)) return eunion_mutation_fail(tx, named);
		if (named == 0) {
			tx->mode = host.st_mode; tx->device = host.st_dev; tx->inode = host.st_ino;
			if ((tx->flags & EUNION_MUTATION_TRAILING_SLASH) && (host.st_mode & LINUX_S_IFMT) != LINUX_S_IFDIR)
				return eunion_mutation_fail(tx, -LINUX_ENOTDIR);
		}
		tx->phase = EUNION_PHASE_PLANNED;
		return 0;
	}
	tx->managed = 1;
	if (!strncmp(tx->guest, "/.union-work", 12) && (!tx->guest[12] || tx->guest[12] == '/'))
		return eunion_mutation_fail(tx, -LINUX_EPERM);
	char upper[4096], lower[4096];
	if (eunion_host_path(prefix_path, prefix_path_len, tx->guest, upper, sizeof(upper)) < 0 ||
		eunion_host_path(libexec_path, libexec_path_len, tx->guest, lower, sizeof(lower)) < 0)
		return eunion_mutation_fail(tx, -LINUX_ENAMETOOLONG);
	stat_t visible, ust, lst;
	int present = eunion_lstat(args->path, &visible);
	if (present < 0 && present != -LINUX_ENOENT) return eunion_mutation_fail(tx, present);
	int up = eunion_lstat(upper, &ust), lo = eunion_lstat(lower, &lst);
	if (up < 0 && up != -LINUX_ENOENT) return eunion_mutation_fail(tx, up);
	if (lo < 0 && lo != -LINUX_ENOENT) return eunion_mutation_fail(tx, lo);
	tx->lower_present = lo == 0;
	if (up == 0 && eunion_has_marker(upper, EUNION_WH_XATTR)) tx->visibility = EUNION_WHITEOUT;
	else if (present < 0) tx->visibility = EUNION_ABSENT;
	else if (up == 0) {
		if ((ust.st_mode & LINUX_S_IFMT) != LINUX_S_IFDIR) tx->visibility = EUNION_UPPER_FILE;
		else if (eunion_has_marker(upper, EUNION_OPAQUE_XATTR)) tx->visibility = EUNION_OPAQUE_DIRECTORY;
		else if (lo == 0 && (lst.st_mode & LINUX_S_IFMT) == LINUX_S_IFDIR) tx->visibility = EUNION_MERGED_DIRECTORY;
		else tx->visibility = EUNION_UPPER_DIRECTORY;
	} else tx->visibility = (visible.st_mode & LINUX_S_IFMT) == LINUX_S_IFDIR ? EUNION_LOWER_DIRECTORY : EUNION_LOWER_FILE;
	int exists = eunion_visibility_exists(tx->visibility);
	if (exists) {
		tx->mode = visible.st_mode;
		tx->device = visible.st_dev; tx->inode = visible.st_ino;
	}
	if (tx->visibility == EUNION_WHITEOUT) {
		tx->device = ust.st_dev; tx->inode = ust.st_ino;
	}
	int directory = exists && (tx->mode & LINUX_S_IFMT) == LINUX_S_IFDIR;
	if ((intent == EUNION_INTENT_CREATE_EXCLUSIVE || intent == EUNION_INTENT_LINK_DESTINATION) && exists)
		return eunion_mutation_fail(tx, -LINUX_EEXIST);
	if (!eunion_intent_creates(intent) && !exists) return eunion_mutation_fail(tx, -LINUX_ENOENT);
	if (!strcmp(tx->guest, "/") && (intent == EUNION_INTENT_REMOVE_DIRECTORY ||
		intent == EUNION_INTENT_RENAME_SOURCE || intent == EUNION_INTENT_RENAME_DESTINATION))
		return eunion_mutation_fail(tx, -LINUX_EBUSY);
	if (exists && !directory && (tx->flags & EUNION_MUTATION_TRAILING_SLASH))
		return eunion_mutation_fail(tx, -LINUX_ENOTDIR);
	if (intent == EUNION_INTENT_LINK_SOURCE && directory) return eunion_mutation_fail(tx, -LINUX_EPERM);
	if ((tx->flags & EUNION_MUTATION_OPEN_NOFOLLOW) && exists && (tx->mode & LINUX_S_IFMT) == LINUX_S_IFLNK)
		return eunion_mutation_fail(tx, -LINUX_ELOOP);
	if ((tx->flags & EUNION_MUTATION_OPEN_DIRECTORY) && exists && !directory)
		return eunion_mutation_fail(tx, -LINUX_ENOTDIR);
	if (intent == EUNION_INTENT_CONTENT_WRITE && directory) return eunion_mutation_fail(tx, -LINUX_EISDIR);
	if (intent == EUNION_INTENT_REMOVE_FILE && directory) return eunion_mutation_fail(tx, -LINUX_EISDIR);
	if (intent == EUNION_INTENT_REMOVE_DIRECTORY && !directory) return eunion_mutation_fail(tx, -LINUX_ENOTDIR);
	if (intent == EUNION_INTENT_REMOVE_DIRECTORY) {
		status = eunion_directory_empty(tx->guest);
		if (status < 0) return eunion_mutation_fail(tx, status);
	}
	if (intent == EUNION_INTENT_REMOVE_FILE || intent == EUNION_INTENT_REMOVE_DIRECTORY)
		tx->action = tx->visibility == EUNION_LOWER_FILE || tx->visibility == EUNION_LOWER_DIRECTORY ? EUNION_ACTION_WHITEOUT : EUNION_ACTION_REMOVE;
	else if (intent == EUNION_INTENT_RENAME_SOURCE || intent == EUNION_INTENT_RENAME_DESTINATION) tx->action = EUNION_ACTION_RENAME;
	else if (intent == EUNION_INTENT_READ_OPEN)
		tx->action = tx->visibility == EUNION_LOWER_FILE || tx->visibility == EUNION_LOWER_DIRECTORY
			? EUNION_ACTION_READ_LOWER : EUNION_ACTION_READ_UPPER;
	else if (!exists) tx->action = EUNION_ACTION_CREATE;
	else if (tx->visibility == EUNION_LOWER_FILE || tx->visibility == EUNION_LOWER_DIRECTORY) tx->action = EUNION_ACTION_COPYUP;
	else tx->action = EUNION_ACTION_UPPER;
	tx->phase = EUNION_PHASE_PLANNED;
	return 0;
}
static int eunion_mutation_work(struct eunion_mutation* tx)
{
	if (tx->work_fd >= 0) return 0;
	char path[4096];
	int length = __simple_snprintf(path, sizeof(path), "%s/.union-work", prefix_path);
	if (length < 0 || (size_t)length >= sizeof(path)) return -LINUX_ENAMETOOLONG;
	int status = eunion_mkdir(path, 0700);
	if (status < 0 && status != -LINUX_EEXIST) return status;
	tx->work_fd = eunion_retain_fd(LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, path, LINUX_O_RDONLY | LINUX_O_DIRECTORY | LINUX_O_NOFOLLOW | LINUX_O_CLOEXEC, 0), 0);
	if (tx->work_fd < 0) return tx->work_fd;
	static unsigned long sequence;
	unsigned long serial = __atomic_fetch_add(&sequence, 1, __ATOMIC_RELAXED);
	__simple_snprintf(tx->stage, sizeof(tx->stage), "mutation.%d.%lu", (int)LINUX_SYSCALL(__NR_gettid), serial);
	return 0;
}
#include "eunion_namespace.inc"
static int eunion_mutation_lock(struct eunion_mutation* tx)
{
	enum eunion_namespace_mode required = eunion_mutation_gate_mode(tx);
	if (tx->lock_fd >= 0) {
		if (tx->lock_mode == EUNION_NAMESPACE_NONE ||
			(required == EUNION_NAMESPACE_EXCLUSIVE && tx->lock_mode != required)) return -LINUX_EINVAL;
		return 0;
	}
	if (required == EUNION_NAMESPACE_NONE) return 0;
	if (tx->peer && tx->peer->phase == EUNION_PHASE_PREPARED && tx->peer->lock_fd >= 0) {
		if (tx->peer->lock_mode != EUNION_NAMESPACE_EXCLUSIVE) return -LINUX_EINVAL;
		tx->lock_mode = tx->peer->lock_mode;
		return 0;
	}
	int status = eunion_namespace_acquire_flags(&tx->lock_fd, required, 0);
	if (status >= 0 && tx->lock_fd >= 0) tx->lock_mode = required;
	return status;
}
static int eunion_mutation_revalidate(struct eunion_mutation* tx)
{
	if (!tx->managed) {
		stat_t st;
		int status = eunion_lstat(tx->guest, &st);
		if (!tx->mode) return status == -LINUX_ENOENT ? 0 : status < 0 ? status : -LINUX_ESTALE;
		if (status < 0) return status;
		return st.st_dev == tx->device && st.st_ino == tx->inode ? 0 : -LINUX_ESTALE;
	}
	struct eunion_resolver resolver = eunion_current_resolver();
	struct eunion_resolver_result current;
	int status = eunion_resolve_path(&resolver, tx->guest, &current);
	if (status < 0) return status;
	if (current.layer == EUNION_RESOLVER_ERROR) return current.error;
	if (tx->visibility == EUNION_ABSENT)
		return current.layer == EUNION_RESOLVER_MISSING ? 0 : -LINUX_ESTALE;
	if (tx->visibility == EUNION_WHITEOUT && current.layer != EUNION_RESOLVER_WHITEOUT) return -LINUX_ESTALE;
	if (current.layer == EUNION_RESOLVER_MISSING || current.layer == EUNION_RESOLVER_WHITEOUT)
		return tx->visibility == EUNION_WHITEOUT ? 0 : -LINUX_ESTALE;
	stat_t st;
	status = eunion_lstat(current.host_path, &st);
	if (status < 0) return status;
	return st.st_dev == tx->device && st.st_ino == tx->inode ? 0 : -LINUX_ESTALE;
}
static int eunion_mutation_pair_protocol(struct eunion_mutation* tx)
{
	if (tx->intent != EUNION_INTENT_RENAME_SOURCE && tx->intent != EUNION_INTENT_RENAME_DESTINATION &&
		tx->intent != EUNION_INTENT_LINK_SOURCE && tx->intent != EUNION_INTENT_LINK_DESTINATION) return 0;
	struct eunion_mutation* peer = tx->peer;
	int source_side = tx->intent == EUNION_INTENT_RENAME_SOURCE || tx->intent == EUNION_INTENT_LINK_SOURCE;
	enum eunion_intent counterpart = tx->intent == EUNION_INTENT_RENAME_SOURCE ? EUNION_INTENT_RENAME_DESTINATION :
		tx->intent == EUNION_INTENT_RENAME_DESTINATION ? EUNION_INTENT_RENAME_SOURCE :
		tx->intent == EUNION_INTENT_LINK_SOURCE ? EUNION_INTENT_LINK_DESTINATION : EUNION_INTENT_LINK_SOURCE;
	if (!peer || peer->peer != tx || peer->intent != counterpart ||
		peer->phase != (source_side ? EUNION_PHASE_PLANNED : EUNION_PHASE_PREPARED)) return -LINUX_EINVAL;
	return 0;
}
static int eunion_mutation_pair_namespace(struct eunion_mutation* tx)
{
	if (tx->intent != EUNION_INTENT_RENAME_SOURCE && tx->intent != EUNION_INTENT_RENAME_DESTINATION) return 0;
	struct eunion_mutation* peer = tx->peer;
	if (tx->intent == EUNION_INTENT_RENAME_DESTINATION && tx->managed && peer->pin_fd < 0) return -LINUX_EINVAL;
	struct eunion_mutation* source = tx->intent == EUNION_INTENT_RENAME_SOURCE ? tx : peer;
	struct eunion_mutation* destination = tx->intent == EUNION_INTENT_RENAME_DESTINATION ? tx : peer;
	int from_directory = (source->mode & LINUX_S_IFMT) == LINUX_S_IFDIR;
	int to_directory = (destination->mode & LINUX_S_IFMT) == LINUX_S_IFDIR;
	if (destination->mode && from_directory != to_directory)
		return to_directory ? -LINUX_EISDIR : -LINUX_ENOTDIR;
	if (from_directory && source->managed && destination->managed) {
		size_t length = strlen(source->guest);
		if (!strncmp(source->guest, destination->guest, length) && destination->guest[length] == '/')
			return -LINUX_EINVAL;
	}
	if (to_directory && destination->managed) return eunion_directory_empty(destination->guest);
	return 0;
}
static void eunion_mutation_marker_name(const struct eunion_mutation* tx, char* name)
{
	__simple_snprintf(name, 104, "%s%s", tx->stage,
		tx->intent == EUNION_INTENT_REMOVE_FILE || tx->intent == EUNION_INTENT_REMOVE_DIRECTORY ||
		tx->intent == EUNION_INTENT_RENAME_SOURCE ? "" : ".wh");
}
static int eunion_mutation_marker(struct eunion_mutation* tx)
{
	int status = eunion_mutation_work(tx);
	if (status < 0) return status;
#ifdef TEST
	if (eunion_test_fail_whiteout > 0) { eunion_test_fail_whiteout--; return -LINUX_EIO; }
#endif
	char name[104]; eunion_mutation_marker_name(tx, name);
	int fd = LINUX_SYSCALL(__NR_openat, tx->work_fd, name, LINUX_O_WRONLY | LINUX_O_CREAT | LINUX_O_EXCL | LINUX_O_CLOEXEC, 0600);
	if (fd < 0) return fd;
	fd = eunion_retain_fd(fd, 0);
	if (fd < 0) { LINUX_SYSCALL(__NR_unlinkat, tx->work_fd, name, 0); return fd; }
	status = LINUX_SYSCALL(__NR_fsetxattr, fd, EUNION_WH_XATTR, "y", 1, 0);
	int closed = eunion_release_fd(fd);
	if (status >= 0 && closed < 0) status = closed;
	if (status < 0) LINUX_SYSCALL(__NR_unlinkat, tx->work_fd, name, 0);
	else tx->marker_staged = 2;
	return status;
}
static int eunion_mutation_parent(struct eunion_mutation* tx, struct vchroot_expand_args* args)
{
	int status = eunion_copyup_parent(tx->guest);
	if (status < 0) return status;
	char parent[4096];
	const char* slash = strrchr(tx->guest, '/');
	size_t size = strlen(slash + 1);
	if (!size && !strcmp(tx->guest, "/")) memcpy(tx->leaf, ".", 2);
	else {
		if (!size || size >= sizeof(tx->leaf)) return -LINUX_ENAMETOOLONG;
		memcpy(tx->leaf, slash + 1, size + 1);
	}
	size = (size_t)(slash - tx->guest);
	if (!size) memcpy(parent, prefix_path, prefix_path_len + 1);
	else {
		if ((size_t)prefix_path_len + size + 1 > sizeof(parent)) return -LINUX_ENAMETOOLONG;
		memcpy(parent, prefix_path, prefix_path_len); memcpy(parent + prefix_path_len, tx->guest, size); parent[prefix_path_len + size] = 0;
	}
	tx->parent_fd = eunion_retain_fd(LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, parent, LINUX_O_PATH | LINUX_O_DIRECTORY | LINUX_O_NOFOLLOW | LINUX_O_CLOEXEC, 0), 0);
	if (tx->parent_fd < 0) return tx->parent_fd;
	int length = __simple_snprintf(args->path, sizeof(args->path), "/proc/self/fd/%d/%s%s",
		tx->parent_fd, tx->leaf, tx->flags & EUNION_MUTATION_TRAILING_SLASH ? "/" : "");
	if (length < 0 || (size_t)length >= sizeof(args->path)) return -LINUX_ENAMETOOLONG;
	args->dfd = LINUX_AT_FDCWD;
	return 0;
}
/* Namespace callbacks use the actual retained old/source inode, never an
 * unchecked plan or a name reopened after native publication. */
static int eunion_mutation_capture_namespace(struct eunion_mutation* tx,
	const struct vchroot_expand_args* args)
{
	char lower[4096];
	const char* path = args->path;
	int lower_operand = tx->managed && tx->intent != EUNION_INTENT_RENAME_SOURCE &&
		(tx->visibility == EUNION_LOWER_FILE || tx->visibility == EUNION_LOWER_DIRECTORY);
	if (lower_operand) {
		int status = eunion_host_path(libexec_path, libexec_path_len, tx->guest, lower, sizeof(lower));
		if (status < 0) return -LINUX_ENAMETOOLONG;
		path = lower;
	}
	tx->pin_fd = eunion_retain_fd(LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, path,
		LINUX_O_PATH | LINUX_O_NOFOLLOW | LINUX_O_CLOEXEC, 0), 0);
	if (tx->pin_fd < 0) return tx->pin_fd;
	stat_t st;
	int status = eunion_native_fstat(tx->pin_fd, &st);
	if (status < 0) return status;
	if ((st.st_mode & LINUX_S_IFMT) != (tx->mode & LINUX_S_IFMT)) return -LINUX_ESTALE;
	if (!(tx->managed && tx->intent == EUNION_INTENT_RENAME_SOURCE &&
		(tx->visibility == EUNION_LOWER_FILE || tx->visibility == EUNION_LOWER_DIRECTORY)) &&
		(st.st_dev != tx->device || st.st_ino != tx->inode)) return -LINUX_ESTALE;
	tx->namespace_device = st.st_dev;
	tx->namespace_inode = st.st_ino;
	return 0;
}
/* Rollback owns only inodes this transaction actually published. A concurrent
 * copy-up winner is never eligible for this cleanup. Detach before recursive
 * cleanup so changing private-directory permissions cannot affect the guest. */
static int eunion_remove_private_tree(int parent, const char* name)
{
	int pin = eunion_retain_fd(LINUX_SYSCALL(__NR_openat, parent, name, LINUX_O_PATH | LINUX_O_NOFOLLOW | LINUX_O_CLOEXEC, 0), 0);
	if (pin < 0) return pin;
	stat_t st; int status = eunion_native_fstat(pin, &st);
	if (status < 0) { eunion_release_fd(pin); return status; }
	if ((st.st_mode & LINUX_S_IFMT) == LINUX_S_IFDIR) {
		char authority[64]; __simple_snprintf(authority, sizeof(authority), "/proc/self/fd/%d", pin);
		status = LINUX_SYSCALL(__NR_fchmodat, LINUX_AT_FDCWD, authority, 0700);
		int directory = status < 0 ? status : eunion_retain_fd(LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, authority,
			LINUX_O_RDONLY | LINUX_O_DIRECTORY | LINUX_O_CLOEXEC, 0), 0);
		if (directory >= 0) {
			char entries[4096]; int count;
			while ((count = LINUX_SYSCALL(__NR_getdents64, directory, entries, sizeof(entries))) > 0) {
				for (int offset = 0; offset < count;) {
					struct linux_dirent64* entry = (void*)(entries + offset); offset += entry->d_reclen;
					if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
					status = eunion_remove_private_tree(directory, entry->d_name);
					if (status < 0) break;
				}
				if (status < 0) break;
			}
			if (status >= 0 && count < 0) status = count;
			eunion_release_fd(directory);
		} else status = directory;
	}
	eunion_release_fd(pin);
	if (status < 0) return status;
	return LINUX_SYSCALL(__NR_unlinkat, parent, name, (st.st_mode & LINUX_S_IFMT) == LINUX_S_IFDIR ? LINUX_AT_REMOVEDIR : 0);
}
static int eunion_mutation_discard_copy(struct eunion_mutation* tx)
{
	if (!tx->created_upper) return 0;
	if (tx->parent_fd < 0) {
		struct vchroot_expand_args authority;
		int status = eunion_mutation_parent(tx, &authority);
		if (status < 0) return status;
	}
	int status = eunion_mutation_work(tx);
	if (status < 0) return status;
	char name[104], authority[160]; stat_t st;
	__simple_snprintf(name, sizeof(name), "%s.abort", tx->stage);
	status = eunion_native_rename(tx->parent_fd, tx->leaf, tx->work_fd, name, EUNION_RENAME_NOREPLACE);
	if (status < 0) return status;
	__simple_snprintf(authority, sizeof(authority), "/proc/self/fd/%d/%s", tx->work_fd, name);
	status = eunion_lstat(authority, &st);
	if (status < 0 || st.st_dev != tx->published_device || st.st_ino != tx->published_inode) {
		int restore = eunion_native_rename(tx->work_fd, name, tx->parent_fd, tx->leaf, EUNION_RENAME_NOREPLACE);
		return restore < 0 ? restore : status < 0 ? status : -LINUX_ESTALE;
	}
	status = eunion_remove_private_tree(tx->work_fd, name);
	if (status >= 0) tx->created_upper = 0;
	return status;
}
static int eunion_mutation_copy(struct eunion_mutation* tx, int tree)
{
	int published = 0;
	int status = eunion_copyup_owned(tx->guest, &published);
	if (published) {
		char upper[4096]; stat_t st;
		tx->created_upper = 1;
		if (eunion_host_path(prefix_path, prefix_path_len, tx->guest, upper, sizeof(upper)) < 0)
			return -LINUX_ENAMETOOLONG;
		int captured = eunion_lstat(upper, &st);
		if (captured < 0) return captured;
		tx->published_device = st.st_dev; tx->published_inode = st.st_ino;
	}
	if (status >= 0 && tree) status = vchroot_copyup_tree(tx->guest);
	return status;
}
/* Directory removal sees logical emptiness, not the private whiteout files.
 * The detached directory is made opaque first: if cleanup fails and it must be
 * restored, removing any subset of whiteouts cannot resurrect lower children. */
static int eunion_remove_detached(struct eunion_mutation* tx)
{
	if ((tx->mode & LINUX_S_IFMT) != LINUX_S_IFDIR)
		return LINUX_SYSCALL(__NR_unlinkat, tx->work_fd, tx->stage, 0);
	int fd = eunion_retain_fd(LINUX_SYSCALL(__NR_openat, tx->work_fd, tx->stage, LINUX_O_RDONLY | LINUX_O_DIRECTORY | LINUX_O_NOFOLLOW | LINUX_O_CLOEXEC, 0), 0);
	if (fd < 0) return fd;
	int status = 0, opaque = 0, changed_mode = 0;
	char path[4096], entries[4096]; int count;
	while ((count = LINUX_SYSCALL(__NR_getdents64, fd, entries, sizeof(entries))) > 0) {
		for (int offset = 0; offset < count;) {
			struct linux_dirent64* de = (void*)(entries + offset); offset += de->d_reclen;
			if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
			__simple_snprintf(path, sizeof(path), "/proc/self/fd/%d/%s", fd, de->d_name);
			if (!eunion_has_marker(path, EUNION_WH_XATTR)) { status = -LINUX_ENOTEMPTY; break; }
			if (!opaque) {
				status = LINUX_SYSCALL(__NR_fsetxattr, fd, EUNION_OPAQUE_XATTR, "y", 1, 0);
				if (status == -LINUX_EACCES) {
					status = LINUX_SYSCALL(__NR_fchmod, fd, (tx->mode & 07777) | 0700);
					if (status >= 0) {
						changed_mode = 1;
						status = LINUX_SYSCALL(__NR_fsetxattr, fd, EUNION_OPAQUE_XATTR, "y", 1, 0);
					}
				}
				if (status < 0) break;
				opaque = 1;
			}
			status = LINUX_SYSCALL(__NR_unlinkat, fd, de->d_name, 0);
			if (status < 0) break;
		}
		if (status < 0) break;
	}
	if (status >= 0 && count < 0) status = count;
	if (status >= 0) status = LINUX_SYSCALL(__NR_unlinkat, tx->work_fd, tx->stage, LINUX_AT_REMOVEDIR);
	if (status < 0 && changed_mode) {
		int restored = LINUX_SYSCALL(__NR_fchmod, fd, tx->mode & 07777);
		if (restored < 0) status = restored;
	}
	eunion_release_fd(fd);
	return status;
}
int vchroot_mutation_prepare(struct eunion_mutation* tx, struct vchroot_expand_args* args, enum eunion_effect* effect)
{
	if (tx && tx->phase == EUNION_PHASE_PREPARED) {
		int cleanup = vchroot_mutation_finish(tx, -LINUX_EINVAL);
		return cleanup < 0 ? cleanup : -LINUX_EINVAL;
	}
	if (!tx || !args || !effect || tx->phase != EUNION_PHASE_PLANNED) return -LINUX_EINVAL;
	*effect = EUNION_EFFECT_NATIVE_REQUIRED;
	int status = eunion_mutation_pair_protocol(tx);
	if (status < 0) return eunion_mutation_fail(tx, status);
	if (eunion_mutation_gate_mode(tx) != EUNION_NAMESPACE_NONE) {
		status = signal_atomic_begin(&tx->saved_signals);
		if (status < 0) return eunion_mutation_fail(tx, status);
		tx->signals_held = 1;
	}
	status = eunion_mutation_lock(tx);
	if (status < 0) return eunion_mutation_fail(tx, status);
	int validated = 0;
	if (tx->visibility == EUNION_UNRESOLVED) {
		if (tx->action != EUNION_ACTION_RESOLVE) return eunion_mutation_fail(tx, -LINUX_EINVAL);
		/* Select creation visibility after EX admission, not before a concurrent
		 * creator commits. Readonly opens similarly resolve under SH admission. */
		status = eunion_mutation_resolve(tx, args, tx->intent,
			eunion_intent_creates(tx->intent) ? strlen(args->path) : 0);
		if (status < 0) return status;
		if (!tx->managed && !(tx->flags & EUNION_MUTATION_BIND)) {
			eunion_namespace_release(tx->lock_fd);
			tx->lock_fd = -1;
			tx->lock_mode = EUNION_NAMESPACE_NONE;
			/* Explicit HOST operations need no managed authority across native I/O. */
			eunion_mutation_restore_signals(tx);
		}
		validated = 1;
	}
	if ((tx->intent == EUNION_INTENT_RENAME_SOURCE || tx->intent == EUNION_INTENT_LINK_SOURCE) &&
		tx->lock_mode == EUNION_NAMESPACE_EXCLUSIVE) {
		status = eunion_mutation_revalidate(tx);
		if (status >= 0) status = eunion_mutation_revalidate(tx->peer);
		if (status < 0) return eunion_mutation_fail(tx, status);
		validated = 1;
		if (tx->intent == EUNION_INTENT_RENAME_SOURCE && tx->mode && tx->peer->mode &&
			tx->device == tx->peer->device && tx->inode == tx->peer->inode)
			tx->action = tx->peer->action = EUNION_ACTION_NOOP;
	}
	if (tx->action == EUNION_ACTION_NOOP) {
		/* COMPLETE has no native pathname, even when no upper name exists. */
		args->path[0] = 0;
		args->dfd = LINUX_AT_FDCWD;
		*effect = EUNION_EFFECT_COMPLETE;
		goto prepared;
	}
	status = eunion_mutation_pair_namespace(tx);
	if (status < 0) return eunion_mutation_fail(tx, status);
	if (!tx->managed) {
		if (tx->intent == EUNION_INTENT_RENAME_SOURCE && tx->peer && tx->peer->managed) {
			status = eunion_mutation_capture_namespace(tx, args);
			if (status < 0) return eunion_mutation_fail(tx, status);
		}
		goto prepared;
	}
	if (!validated) {
		status = eunion_mutation_revalidate(tx);
		if (status < 0) return eunion_mutation_fail(tx, status);
	}
	if (tx->intent == EUNION_INTENT_READ_OPEN) goto prepared;
	if (tx->intent == EUNION_INTENT_REMOVE_DIRECTORY) {
		status = eunion_directory_empty(tx->guest);
		if (status < 0) return eunion_mutation_fail(tx, status);
	}
	/* Re-resolve the same canonical name before effects; a plan snapshot never
	 * authorizes writing a lower path. Native effects use the retained parent. */
	if (tx->intent == EUNION_INTENT_RENAME_SOURCE) status = eunion_mutation_copy(tx, 1);
	else if (tx->action == EUNION_ACTION_COPYUP) status = eunion_mutation_copy(tx, 0);
	else status = 0;
	if (status < 0) return eunion_mutation_fail(tx, status);
	status = eunion_mutation_parent(tx, args);
	if (status < 0) return eunion_mutation_fail(tx, status);
	if (tx->intent == EUNION_INTENT_RENAME_SOURCE ||
		(tx->intent == EUNION_INTENT_RENAME_DESTINATION && eunion_visibility_exists(tx->visibility)) ||
		tx->intent == EUNION_INTENT_REMOVE_FILE || tx->intent == EUNION_INTENT_REMOVE_DIRECTORY) {
		status = eunion_mutation_capture_namespace(tx, args);
		if (status < 0) return eunion_mutation_fail(tx, status);
	}
	if (tx->intent == EUNION_INTENT_RENAME_SOURCE && tx->lower_present) {
		status = eunion_mutation_marker(tx);
		if (status < 0) return eunion_mutation_fail(tx, status);
		status = eunion_native_rename(tx->work_fd, tx->stage,
			tx->parent_fd, tx->leaf, EUNION_RENAME_EXCHANGE);
		if (status < 0) {
			tx->phase = EUNION_PHASE_PREPARED;
			int cleanup = vchroot_mutation_finish(tx, status);
			return cleanup < 0 ? cleanup : status;
		}
		tx->original_staged = 1; tx->marker_staged = 3;
		__simple_snprintf(args->path, sizeof(args->path), "/proc/self/fd/%d/%s", tx->work_fd, tx->stage);
	}
	/* With no resolver lower name to hide, rmdir itself is the namespace
	 * commit. Do not require a preceding rename into .union-work: an
	 * underlying overlay may legitimately reject renaming an inherited
	 * directory with EXDEV while supporting its removal. The retained
	 * parent and namespace pin above still authorize the native operation,
	 * and finish publishes fd detachment only after native success.
	 * Lower-present removal still needs the reversible whiteout protocol. */
	if (tx->intent == EUNION_INTENT_REMOVE_DIRECTORY && !tx->lower_present)
		goto prepared;
	if (tx->intent == EUNION_INTENT_REMOVE_FILE || tx->intent == EUNION_INTENT_REMOVE_DIRECTORY) {
		status = eunion_mutation_work(tx);
		if (status < 0) return eunion_mutation_fail(tx, status);
		if (tx->lower_present) {
			status = eunion_mutation_marker(tx);
			if (status < 0) return eunion_mutation_fail(tx, status);
		}
		if (tx->action == EUNION_ACTION_WHITEOUT) {
			char marker[104]; eunion_mutation_marker_name(tx, marker);
			status = eunion_native_rename(tx->work_fd, marker, tx->parent_fd, tx->leaf, EUNION_RENAME_NOREPLACE);
			if (status >= 0) tx->marker_staged = 3;
		} else if (tx->lower_present) {
			char marker[104]; eunion_mutation_marker_name(tx, marker);
			status = eunion_native_rename(tx->work_fd, marker, tx->parent_fd, tx->leaf, EUNION_RENAME_EXCHANGE);
			if (status >= 0) { tx->original_staged = 1; tx->marker_staged = 3; }
		} else {
			status = eunion_native_rename(tx->parent_fd, tx->leaf, tx->work_fd, tx->stage, EUNION_RENAME_NOREPLACE);
			if (status >= 0) tx->original_staged = 1;
		}
		if (status < 0) {
			tx->phase = EUNION_PHASE_PREPARED;
			int cleanup = vchroot_mutation_finish(tx, status);
			return cleanup < 0 ? cleanup : status;
		}
		*effect = EUNION_EFFECT_COMPLETE;
	} else if (tx->visibility == EUNION_WHITEOUT) {
		status = eunion_mutation_work(tx);
		if (status < 0) return eunion_mutation_fail(tx, status);
		status = eunion_native_rename(tx->parent_fd, tx->leaf, tx->work_fd, tx->stage, EUNION_RENAME_NOREPLACE);
		if (status < 0) return eunion_mutation_fail(tx, status);
		tx->marker_staged = 1;
	}
	else if (tx->intent == EUNION_INTENT_RENAME_DESTINATION &&
		eunion_visibility_exists(tx->visibility) &&
		tx->visibility != EUNION_LOWER_FILE && tx->visibility != EUNION_LOWER_DIRECTORY) {
		status = eunion_mutation_work(tx);
		if (status < 0) return eunion_mutation_fail(tx, status);
		status = eunion_native_rename(tx->parent_fd, tx->leaf, tx->work_fd, tx->stage, EUNION_RENAME_NOREPLACE);
		if (status < 0) return eunion_mutation_fail(tx, status);
		tx->original_staged = 1;
	}
	if (eunion_visibility_exists(tx->visibility) &&
		(tx->intent == EUNION_INTENT_METADATA_WRITE || tx->intent == EUNION_INTENT_CONTENT_WRITE ||
		((tx->flags & EUNION_MUTATION_OPEN) &&
		 (tx->intent == EUNION_INTENT_CREATE || tx->intent == EUNION_INTENT_CREATE_EXCLUSIVE)))) {
		tx->pin_fd = eunion_retain_fd(LINUX_SYSCALL(__NR_openat, tx->parent_fd, tx->leaf,
			LINUX_O_PATH | LINUX_O_NOFOLLOW | LINUX_O_CLOEXEC, 0), 0);
		if (tx->pin_fd < 0) return eunion_mutation_fail(tx, tx->pin_fd);
		stat_t pinned;
		status = eunion_native_fstat(tx->pin_fd, &pinned);
		if (status < 0) return eunion_mutation_fail(tx, status);
		if ((pinned.st_mode & LINUX_S_IFMT) != (tx->mode & LINUX_S_IFMT))
			return eunion_mutation_fail(tx, -LINUX_ESTALE);
		if (tx->visibility != EUNION_LOWER_FILE && tx->visibility != EUNION_LOWER_DIRECTORY &&
			(pinned.st_dev != tx->device || pinned.st_ino != tx->inode))
			return eunion_mutation_fail(tx, -LINUX_ESTALE);
		/* A symlink pin is authority for explicit nofollow operations, never
		 * permission to follow the guest symlink's contents as a native path. */
		if ((tx->mode & LINUX_S_IFMT) != LINUX_S_IFLNK) {
			char authority[64];
			__simple_snprintf(authority, sizeof(authority), "/proc/self/fd/%d", tx->pin_fd);
			if (!(tx->flags & EUNION_MUTATION_OPEN) &&
				((tx->mode & LINUX_S_IFMT) == LINUX_S_IFREG || (tx->mode & LINUX_S_IFMT) == LINUX_S_IFDIR)) {
				int flags = tx->intent == EUNION_INTENT_CONTENT_WRITE ? LINUX_O_WRONLY : LINUX_O_RDONLY;
				tx->target_fd = eunion_retain_fd(LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, authority,
					flags | LINUX_O_NONBLOCK | LINUX_O_CLOEXEC, 0), 0);
				if (tx->target_fd < 0 && (tx->intent != EUNION_INTENT_METADATA_WRITE || tx->target_fd != -LINUX_EACCES))
					return eunion_mutation_fail(tx, tx->target_fd);
			}
			if (tx->target_fd < 0) {
				tx->target_fd = -1;
				tx->flags |= EUNION_MUTATION_PINNED_PATH;
				memcpy(args->path, authority, strlen(authority) + 1);
			}
		}
	}
prepared:
	tx->phase = EUNION_PHASE_PREPARED;
#ifdef TEST
	if (eunion_test_after_prepare) eunion_test_after_prepare();
#endif
	return 0;
}
int vchroot_mutation_finish(struct eunion_mutation* tx, long native_result)
{
	if (!tx || tx->phase != EUNION_PHASE_PREPARED) return -LINUX_EINVAL;
	/* The source owns admission and its original native mask. A destination
	 * borrower must finish first; rejecting preserves the still-live scope. */
	if ((tx->intent == EUNION_INTENT_RENAME_SOURCE || tx->intent == EUNION_INTENT_LINK_SOURCE) &&
		tx->peer && tx->peer->phase == EUNION_PHASE_PREPARED) return -LINUX_EINVAL;
	if (tx->action == EUNION_ACTION_NOOP) {
		eunion_mutation_release(tx);
		tx->phase = native_result < 0 ? EUNION_PHASE_ABORTED : EUNION_PHASE_COMMITTED;
		return 0;
	}
	int status = 0;
	if (tx->managed) {
		/* A rename source was exchanged with its prepared whiteout before
		 * the native move. Success consumes the stage, not another publish. */
		if (native_result >= 0 && tx->intent == EUNION_INTENT_RENAME_SOURCE)
			tx->original_staged = 0;
		if (native_result >= 0 && tx->lower_present &&
			((tx->flags & EUNION_MUTATION_DIRECTORY) || tx->intent == EUNION_INTENT_RENAME_DESTINATION)) {
			char lower[4096], upper[4096]; stat_t st;
			if (eunion_host_path(libexec_path, libexec_path_len, tx->guest, lower, sizeof(lower)) < 0)
				status = -LINUX_ENAMETOOLONG;
			else if (eunion_lstat(lower, &st) == 0 && (st.st_mode & LINUX_S_IFMT) == LINUX_S_IFDIR) {
				__simple_snprintf(upper, sizeof(upper), "/proc/self/fd/%d/%s", tx->parent_fd, tx->leaf);
				if (eunion_lstat(upper, &st) == 0 && (st.st_mode & LINUX_S_IFMT) == LINUX_S_IFDIR)
					status = eunion_set_marker(upper, EUNION_OPAQUE_XATTR);
			}
		}
		if (native_result >= 0 && status >= 0 && tx->original_staged) {
			status = eunion_remove_detached(tx);
			if (status >= 0) tx->original_staged = 0;
		}
		int abort = native_result < 0 || status < 0;
		if (abort && native_result >= 0 && tx->intent == EUNION_INTENT_RENAME_DESTINATION && tx->peer) {
			struct eunion_mutation* source = tx->peer;
			int rollback = source->original_staged
				? eunion_native_rename(tx->parent_fd, tx->leaf, source->work_fd, source->stage, EUNION_RENAME_NOREPLACE)
				: eunion_native_rename(tx->parent_fd, tx->leaf, source->parent_fd, source->leaf, EUNION_RENAME_NOREPLACE);
			if (rollback < 0) status = rollback;
		} else if (abort && native_result >= 0 && (tx->flags & EUNION_MUTATION_DIRECTORY)) {
			int rollback = LINUX_SYSCALL(__NR_unlinkat, tx->parent_fd, tx->leaf, LINUX_AT_REMOVEDIR);
			if (rollback < 0) status = rollback;
		}
		if (abort && tx->original_staged) {
			int restore = eunion_native_rename(tx->work_fd, tx->stage, tx->parent_fd, tx->leaf,
				tx->marker_staged == 3 ? EUNION_RENAME_EXCHANGE : EUNION_RENAME_NOREPLACE);
			if (restore < 0) status = restore;
			else {
				tx->original_staged = 0;
				if (tx->marker_staged == 3) {
					int cleanup = LINUX_SYSCALL(__NR_unlinkat, tx->work_fd, tx->stage, 0);
					if (cleanup < 0) status = cleanup;
					tx->marker_staged = 0;
				}
			}
		}
		if (tx->marker_staged == 1) {
			int marker = abort
				? eunion_native_rename(tx->work_fd, tx->stage, tx->parent_fd, tx->leaf, EUNION_RENAME_NOREPLACE)
				: LINUX_SYSCALL(__NR_unlinkat, tx->work_fd, tx->stage, 0);
			if (marker < 0) status = marker;
			tx->marker_staged = 0;
		} else if (tx->marker_staged == 2) {
			char marker[104]; eunion_mutation_marker_name(tx, marker);
			int cleanup = LINUX_SYSCALL(__NR_unlinkat, tx->work_fd, marker, 0);
			if (cleanup < 0) status = cleanup;
			tx->marker_staged = 0;
		} else if (abort && tx->marker_staged == 3 && !tx->original_staged) {
			int cleanup = LINUX_SYSCALL(__NR_unlinkat, tx->parent_fd, tx->leaf, 0);
			if (cleanup < 0) status = cleanup;
			tx->marker_staged = 0;
		}
		if (abort && tx->created_upper && !tx->original_staged) {
			int cleanup = eunion_mutation_discard_copy(tx);
			if (cleanup < 0) status = cleanup;
		}
	}
	if (native_result >= 0 && status >= 0 && (tx->flags & EUNION_MUTATION_OPEN))
		status = vchroot_fd_opened((int)native_result);
	/* Namespace -> binding state: publish alias transitions before unlocking
	 * the directory namespace, never the reverse-order registry acquisition. */
	if (native_result >= 0 && status >= 0) eunion_fd_namespace_changed(tx);
	if (native_result >= 0 && status < 0 && (tx->flags & EUNION_MUTATION_OPEN)) {
		/* The fd never escaped to the caller. Retire its native capability and
		 * any partial registration BEFORE admission or signal delivery resumes. */
		int closed = vchroot_fd_close((int)native_result);
		if (closed < 0) status = closed;
	}
	eunion_mutation_release(tx);
	tx->phase = native_result < 0 || status < 0 ? EUNION_PHASE_ABORTED : EUNION_PHASE_COMMITTED;
	return status < 0 ? status : 0;
}
