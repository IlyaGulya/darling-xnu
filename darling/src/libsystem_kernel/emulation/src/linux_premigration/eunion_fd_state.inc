/* Same-process open-description bindings. No eager data copy on read opens.
 * Duplication, close and promotion hold directory -> binding authority across
 * native effects and publication. Explicit dup lineage, never inode equality,
 * identifies shared descriptions. A quiescent fork inherits a private registry;
 * upgrading an inherited lower fd does not upgrade another process's aliases. */
#ifndef LINUX_F_GETFD
#define LINUX_F_GETFD 1
#endif
#ifndef LINUX_F_SETFD
#define LINUX_F_SETFD 2
#endif
#ifndef LINUX_F_SETFL
#define LINUX_F_SETFL 4
#endif
#ifndef LINUX_F_DUPFD_CLOEXEC
#define LINUX_F_DUPFD_CLOEXEC 1030
#endif
#ifndef LINUX_O_RDWR
#define LINUX_O_RDWR 02
#endif
#ifndef LINUX_ENOTSOCK
#define LINUX_ENOTSOCK 88
#endif
#define EUNION_FD_BINDINGS 256
#define EUNION_FD_ALIASES 2048
#define EUNION_FD_UNTRACKED (-4096) /* outside the native errno interval */
static struct eunion_directory_alias* eunion_directory_alias_find(int fd);
static void eunion_directory_closed_locked(int fd);
static int eunion_directory_opened_locked(int fd);
static int eunion_directory_duplicate_prepare(struct eunion_fd_duplicate*);
static void eunion_directory_duplicate_finish(struct eunion_fd_duplicate*, long);
static int eunion_directory_promotion_prepare(struct eunion_fd_mutation*);
static void eunion_directory_promotion_commit(struct eunion_fd_mutation*);
static void eunion_signals_restore(unsigned long long* saved)
{
	if (signal_atomic_end(saved) < 0) __builtin_trap();
}
struct eunion_fd_binding {
	enum eunion_binding_state state;
	int references, upper;
	unsigned long long device, inode;
	char guest[4096];
};
struct eunion_fd_alias { int fd, binding, descriptor_flags, internal; };
static struct eunion_fd_binding eunion_fd_bindings[EUNION_FD_BINDINGS];
static struct eunion_fd_alias eunion_fd_aliases[EUNION_FD_ALIASES];
static int eunion_fd_initialized;
static unsigned int eunion_fd_lock_owner;
#ifdef TEST
static void (*eunion_test_fd_contended)(void);
static void (*eunion_test_after_fd_prepare)(void);
#endif
static void eunion_fd_lock(void)
{
	unsigned int pid = (unsigned int)LINUX_SYSCALL(__NR_getpid);
	for (;;) {
		unsigned int empty = 0;
		if (__atomic_compare_exchange_n(&eunion_fd_lock_owner, &empty, pid, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) break;
#ifdef TEST
		if (empty == pid && eunion_test_fd_contended) eunion_test_fd_contended();
#endif
		/* Only a COW child can see a different process owner in this private
		 * mapping. Concurrent fork while a transition is active is unsupported. */
		if (empty != pid) __atomic_compare_exchange_n(&eunion_fd_lock_owner, &empty, 0, 0, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
	}
	if (!eunion_fd_initialized) {
		for (int i = 0; i < EUNION_FD_ALIASES; i++) eunion_fd_aliases[i].fd = -1;
		eunion_fd_initialized = 1;
	}
}
static void eunion_fd_unlock(void) { __atomic_store_n(&eunion_fd_lock_owner, 0, __ATOMIC_RELEASE); }
static int eunion_fd_alias_find(int fd)
{
	for (int i = 0; i < EUNION_FD_ALIASES; i++) if (eunion_fd_aliases[i].fd == fd) return i;
	return -1;
}
static void eunion_fd_drop(int index)
{
	if (index < 0) return;
	struct eunion_fd_alias* alias = &eunion_fd_aliases[index];
	struct eunion_fd_binding* binding = &eunion_fd_bindings[alias->binding];
	alias->fd = -1;
	alias->internal = 0;
	if (--binding->references == 0) {
		binding->state = EUNION_BINDING_CLOSED;
		binding->guest[0] = 0;
	}
}
/* Product fork holds the inherited registry lock in its single-thread child.
 * A gate waiter may have left an internal alias here; loader postfork owns
 * closing that inherit=0 native copy, so only discard its bookkeeping. */
static void eunion_fd_postfork_child_locked(void)
{
	for (int i = 0; i < EUNION_FD_ALIASES; i++)
		if (eunion_fd_aliases[i].fd >= 0 && eunion_fd_aliases[i].internal) eunion_fd_drop(i);
}
static int eunion_fd_alias_add(int fd, int binding)
{
	for (int i = 0; i < EUNION_FD_ALIASES; i++) if (eunion_fd_aliases[i].fd < 0) {
		eunion_fd_aliases[i].fd = fd; eunion_fd_aliases[i].binding = binding;
		eunion_fd_aliases[i].internal = 0;
		eunion_fd_bindings[binding].references++;
		return i;
	}
	return -LINUX_EMFILE;
}
static int eunion_fd_adopt(int fd)
{
	int found = eunion_fd_alias_find(fd);
	if (found >= 0) return found;
	stat_t st;
	int status = eunion_native_fstat(fd, &st);
	if (status < 0) return status;
	unsigned mode = st.st_mode & LINUX_S_IFMT;
	if (mode != LINUX_S_IFREG && mode != LINUX_S_IFDIR) return EUNION_FD_UNTRACKED;
	char host[4096], guest[4096], route[4096];
	status = vchroot_read_fd_path(fd, host, sizeof(host));
	if (status < 0) return status;
	struct eunion_resolver resolver = eunion_current_resolver();
	status = eunion_guest_path_from_host(&resolver, host, guest, sizeof(guest));
	if (status < 0) return -LINUX_ENAMETOOLONG;
	if (status > 0 || !eunion_manage(guest)) return EUNION_FD_UNTRACKED;
	if (eunion_host_path(libexec_path, libexec_path_len, guest, route, sizeof(route)) < 0) return -LINUX_ENAMETOOLONG;
	int upper = strcmp(host, route) != 0;
	if (upper) {
		if (eunion_host_path(prefix_path, prefix_path_len, guest, route, sizeof(route)) < 0) return -LINUX_ENAMETOOLONG;
		if (strcmp(host, route)) return EUNION_FD_UNTRACKED;
	}
	for (int i = 0; i < EUNION_FD_BINDINGS; i++) if (!eunion_fd_bindings[i].references) {
		struct eunion_fd_binding* binding = &eunion_fd_bindings[i];
		binding->state = upper ? EUNION_BINDING_UPPER_BOUND : EUNION_BINDING_LOWER_BOUND;
		binding->upper = upper;
		binding->device = st.st_dev; binding->inode = st.st_ino;
		memcpy(binding->guest, guest, strlen(guest) + 1);
		int alias = eunion_fd_alias_add(fd, i);
		if (alias < 0) binding->state = EUNION_BINDING_CLOSED;
		return alias;
	}
	return -LINUX_EMFILE;
}
int vchroot_fd_opened(int fd)
{
	unsigned long long saved;
	int result = signal_atomic_begin(&saved);
	if (result < 0) return result;
	eunion_directory_lock();
	eunion_fd_lock();
	eunion_fd_drop(eunion_fd_alias_find(fd));
	eunion_directory_closed_locked(fd);
	result = eunion_fd_adopt(fd);
	if (result == EUNION_FD_UNTRACKED) result = 0;
	if (result >= 0) result = eunion_directory_opened_locked(fd);
	if (result < 0) {
		eunion_fd_drop(eunion_fd_alias_find(fd));
		eunion_directory_closed_locked(fd);
	}
	eunion_fd_unlock();
	eunion_directory_unlock();
	eunion_signals_restore(&saved);
	return result < 0 ? result : 0;
}
int vchroot_fd_close(int fd)
{
	unsigned long long saved;
	int status = signal_atomic_begin(&saved);
	if (status < 0) return status;
	eunion_directory_lock();
	eunion_fd_lock();
	status = LINUX_SYSCALL(__NR_close, fd);
	/* Linux consumes the fd even when reporting EINTR or late I/O failure.
	 * An already-invalid fd cannot retain live authority either. */
	eunion_fd_drop(eunion_fd_alias_find(fd));
	eunion_directory_closed_locked(fd);
	eunion_fd_unlock();
	eunion_directory_unlock();
	eunion_signals_restore(&saved);
	return status;
}
static void eunion_fd_duplicate_release(struct eunion_fd_duplicate* tx, long result)
{
	eunion_directory_duplicate_finish(tx, result);
	if (result < 0 && tx->source_adopted) eunion_fd_drop(tx->source_alias);
	eunion_fd_unlock();
	eunion_directory_unlock();
	tx->signals_held = 0;
	eunion_signals_restore(&tx->saved_signals);
}
int vchroot_fd_duplicate_prepare(struct eunion_fd_duplicate* tx, int oldfd, int newfd)
{
	if (!tx || tx->phase != EUNION_PHASE_INVALID) return -LINUX_EINVAL;
	tx->source_fd = oldfd; tx->target_fd = newfd;
	tx->source_alias = tx->target_alias = -1;
	tx->source_adopted = tx->directory_adopted = 0;
	tx->source_directory = tx->target_directory = 0;
	int status = signal_atomic_begin(&tx->saved_signals);
	if (status < 0) return status;
	tx->signals_held = 1;
	eunion_directory_lock();
	eunion_fd_lock();
	status = LINUX_SYSCALL(__NR_fcntl, oldfd, LINUX_F_GETFD, 0);
	if (status < 0) goto fail;
	if (oldfd != newfd) {
		int existing = eunion_fd_alias_find(oldfd);
		tx->source_alias = eunion_fd_adopt(oldfd);
		if (tx->source_alias < 0 && tx->source_alias != EUNION_FD_UNTRACKED) {
			status = tx->source_alias;
			goto fail;
		}
		tx->source_adopted = existing < 0 && tx->source_alias >= 0;
		tx->target_alias = newfd >= 0 ? eunion_fd_alias_find(newfd) : -1;
		if (tx->source_alias >= 0 && tx->target_alias < 0) {
			for (int i = 0; i < EUNION_FD_ALIASES; i++)
				if (eunion_fd_aliases[i].fd < 0) { tx->target_alias = i; break; }
			if (tx->target_alias < 0) { status = -LINUX_EMFILE; goto fail; }
		}
		status = eunion_directory_duplicate_prepare(tx);
		if (status < 0) goto fail;
	}
	tx->phase = EUNION_PHASE_PREPARED;
	return 0;
fail:
	eunion_fd_duplicate_release(tx, status);
	tx->phase = EUNION_PHASE_ABORTED;
	return status;
}
void vchroot_fd_duplicate_finish(struct eunion_fd_duplicate* tx, long native_result)
{
	if (!tx || tx->phase != EUNION_PHASE_PREPARED) __builtin_trap();
	if (native_result >= 0 && tx->source_fd != tx->target_fd) {
		/* All fallible adoption, pins and slots were reserved before native
		 * replacement. Never close a caller-owned successful dup2 result. */
		if (tx->target_alias >= 0 && eunion_fd_aliases[tx->target_alias].fd >= 0)
			eunion_fd_drop(tx->target_alias);
		if (tx->source_alias >= 0) {
			struct eunion_fd_alias* alias = &eunion_fd_aliases[tx->target_alias];
			alias->fd = (int)native_result;
			alias->binding = eunion_fd_aliases[tx->source_alias].binding;
			alias->internal = 0;
			++eunion_fd_bindings[alias->binding].references;
		}
	}
	eunion_fd_duplicate_release(tx, native_result);
	tx->phase = native_result < 0 ? EUNION_PHASE_ABORTED : EUNION_PHASE_COMMITTED;
}
/* Called under Namespace, before releasing native authority. Existing detached
 * descriptions never regain a pathname merely because an ancestor is renamed. */
static void eunion_fd_namespace_changed(const struct eunion_mutation* tx)
{
	if (!tx->managed || tx->guest[0] != '/' ||
		(tx->intent != EUNION_INTENT_REMOVE_FILE && tx->intent != EUNION_INTENT_REMOVE_DIRECTORY &&
		tx->intent != EUNION_INTENT_RENAME_SOURCE && tx->intent != EUNION_INTENT_RENAME_DESTINATION)) return;
	if (tx->intent == EUNION_INTENT_RENAME_DESTINATION && !eunion_visibility_exists(tx->visibility)) return;
	unsigned long long saved;
	if (signal_atomic_begin(&saved) < 0) __builtin_trap();
	eunion_fd_lock();
	size_t length = strlen(tx->guest);
	for (int i = 0; i < EUNION_FD_BINDINGS; i++) {
		struct eunion_fd_binding* binding = &eunion_fd_bindings[i];
		if (!binding->references || binding->state == EUNION_BINDING_DETACHED ||
			strncmp(binding->guest, tx->guest, length) ||
			(binding->guest[length] && binding->guest[length] != '/')) continue;
		if (tx->intent == EUNION_INTENT_RENAME_DESTINATION) {
			/* A replaced directory was logically empty. Its old root may have
			 * lower and promoted-upper descriptions, but new readers of the
			 * incoming inode must remain bound to the committed destination. */
			if (binding->guest[length]) continue;
			if (tx->peer && tx->peer->pin_fd >= 0 &&
				binding->device == tx->peer->namespace_device &&
				binding->inode == tx->peer->namespace_inode) continue;
			binding->state = EUNION_BINDING_DETACHED;
			continue;
		}
		if (!binding->guest[length] && binding->upper &&
			(binding->device != tx->namespace_device || binding->inode != tx->namespace_inode)) continue;
		if (tx->intent == EUNION_INTENT_RENAME_SOURCE && tx->peer &&
			tx->peer->managed && tx->peer->guest[0] == '/') {
			char moved[4096]; size_t destination = strlen(tx->peer->guest), suffix = strlen(binding->guest + length);
			if (destination + suffix < sizeof(moved)) {
				memcpy(moved, tx->peer->guest, destination); memcpy(moved + destination, binding->guest + length, suffix + 1);
				memcpy(binding->guest, moved, destination + suffix + 1);
			} else binding->state = EUNION_BINDING_DETACHED;
		} else binding->state = EUNION_BINDING_DETACHED;
	}
	eunion_fd_unlock();
	eunion_signals_restore(&saved);
}
static int eunion_fd_bound_guest(int fd, char* guest, int capacity)
{
	unsigned long long saved;
	int masked = signal_atomic_begin(&saved);
	if (masked < 0) return masked;
	eunion_fd_lock();
	int index = eunion_fd_alias_find(fd), status = 0;
	if (index >= 0) {
		struct eunion_fd_binding* binding = &eunion_fd_bindings[eunion_fd_aliases[index].binding];
		if (binding->state == EUNION_BINDING_DETACHED) status = -LINUX_ESTALE;
		else if (strlen(binding->guest) + 1 > (size_t)capacity) status = -LINUX_ENAMETOOLONG;
		else { memcpy(guest, binding->guest, strlen(binding->guest) + 1); status = 1; }
	}
	eunion_fd_unlock();
	eunion_signals_restore(&saved);
	return status;
}
static long long eunion_fd_offset(int fd, long long offset, int whence)
{
#ifdef __NR_lseek
	return LINUX_SYSCALL(__NR_lseek, fd, offset, whence);
#else
	unsigned long long result;
	int status = LINUX_SYSCALL(__NR__llseek, fd, (unsigned long long)offset >> 32, (unsigned long)offset, &result, whence);
	return status < 0 ? status : (long long)result;
#endif
}
/* Only fresh private open/dup results may transfer ownership here. A caller's
 * native descriptor must first be duplicated, never adopted or released.
 * The shared retain helper consumes the private input on success or failure. */
static int eunion_fd_retain_private(int fd)
{
	return fd < 0 ? fd : eunion_retain_fd(fd, 0);
}
static void eunion_fd_tx_release(struct eunion_fd_mutation* tx)
{
	if (tx->directory_pin >= 0) eunion_release_fd(tx->directory_pin);
	tx->directory_pin = -1; tx->directory = 0;
	if (tx->owns_effect && tx->effect_fd >= 0) eunion_release_fd(tx->effect_fd);
	if (tx->backup_fd >= 0) {
		eunion_fd_drop(eunion_fd_alias_find(tx->backup_fd));
		eunion_release_fd(tx->backup_fd);
	}
	if (tx->namespace_fd >= 0) eunion_namespace_release(tx->namespace_fd);
	tx->effect_fd = tx->backup_fd = tx->namespace_fd = -1;
	tx->owns_effect = 0;
}
static int eunion_fd_tx_fail(struct eunion_fd_mutation* tx, int status)
{
	if (tx->path.phase == EUNION_PHASE_PREPARED) {
		int cleanup = vchroot_mutation_finish(&tx->path, status);
		if (cleanup < 0) status = cleanup;
	}
	eunion_fd_tx_release(tx);
	tx->phase = EUNION_PHASE_ABORTED;
	eunion_fd_unlock();
	eunion_directory_unlock();
	tx->signals_held = 0;
	eunion_signals_restore(&tx->saved_signals);
	return status;
}
static int eunion_fd_detached_copy(struct eunion_fd_mutation* tx, int fd, int flags, const stat_t* st)
{
	if ((st->st_mode & LINUX_S_IFMT) != LINUX_S_IFREG &&
		(st->st_mode & LINUX_S_IFMT) != LINUX_S_IFDIR) return -LINUX_EPERM;
	struct eunion_copy_stage stage;
	int directory = (st->st_mode & LINUX_S_IFMT) == LINUX_S_IFDIR;
	int status = eunion_copy_stage_prepare(&stage, directory);
	if (status < 0) return status;
	/* Reopening retained authority gives an independent OFD; copying never
	 * advances the caller/dup cursor or consults its former guest name. */
	char source_path[64]; __simple_snprintf(source_path, sizeof(source_path), "/proc/self/fd/%d", fd);
	int source = eunion_fd_retain_private(LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, source_path, LINUX_O_RDONLY | LINUX_O_CLOEXEC, 0));
	if (source < 0) return source;
	if (directory) {
		status = eunion_mkdir(stage.path, 0700);
		if (status >= 0) {
			stage.state = EUNION_COPY_STAGED;
			int destination = eunion_fd_retain_private(LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, stage.path, LINUX_O_RDONLY | LINUX_O_DIRECTORY | LINUX_O_CLOEXEC, 0));
			if (destination < 0) status = destination;
			else {
				status = eunion_copy_metadata(source, destination, st, st->st_mode & 07777);
				int closed = eunion_release_fd(destination);
				if (status >= 0 && closed < 0) status = closed;
			}
		}
	} else {
		status = eunion_copy_regular(source, stage.path, st);
		if (status >= 0) stage.state = EUNION_COPY_STAGED;
	}
	int closed = eunion_release_fd(source);
	if (status >= 0 && closed < 0) status = closed;
	if (status < 0) return eunion_copy_stage_abort(&stage, status);
	tx->effect_fd = eunion_fd_retain_private(LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, stage.path, flags | LINUX_O_CLOEXEC | LINUX_O_NOFOLLOW, 0));
	if (tx->effect_fd < 0) return eunion_copy_stage_abort(&stage, tx->effect_fd);
	tx->owns_effect = 1;
	status = LINUX_SYSCALL(__NR_unlinkat, LINUX_AT_FDCWD, stage.path, directory ? LINUX_AT_REMOVEDIR : 0);
	return status < 0 ? eunion_copy_stage_abort(&stage, status) : 0;
}
int vchroot_fd_mutation_prepare(struct eunion_fd_mutation* tx, int fd, enum eunion_intent intent, int* effect_fd)
{
	if (tx && tx->phase == EUNION_PHASE_PREPARED) {
		int cleanup = vchroot_fd_mutation_finish(tx, -LINUX_EINVAL);
		return cleanup < 0 ? cleanup : -LINUX_EINVAL;
	}
	if (!tx || !effect_fd || tx->phase != EUNION_PHASE_INVALID ||
		(intent != EUNION_INTENT_METADATA_WRITE && intent != EUNION_INTENT_CONTENT_WRITE)) return -LINUX_EINVAL;
	tx->original_fd = fd; tx->effect_fd = tx->backup_fd = tx->namespace_fd = tx->directory_pin = -1;
	tx->binding = -1; tx->owns_effect = 0; tx->directory = 0;
	int masked = signal_atomic_begin(&tx->saved_signals);
	if (masked < 0) return masked;
	tx->signals_held = 1;
	eunion_directory_lock();
	eunion_fd_lock();
	int flags = LINUX_SYSCALL(__NR_fcntl, fd, LINUX_F_GETFL, 0);
	if (flags < 0) return eunion_fd_tx_fail(tx, flags);
	if (flags & LINUX_O_PATH) return eunion_fd_tx_fail(tx, -LINUX_EBADF);
	if (intent == EUNION_INTENT_CONTENT_WRITE && !(flags & (LINUX_O_WRONLY | LINUX_O_RDWR))) return eunion_fd_tx_fail(tx, -LINUX_EBADF);
	int alias = eunion_fd_adopt(fd);
	if (alias < 0 && alias != EUNION_FD_UNTRACKED) return eunion_fd_tx_fail(tx, alias);
	if (alias == EUNION_FD_UNTRACKED) {
		tx->effect_fd = fd; *effect_fd = fd; tx->phase = EUNION_PHASE_PREPARED;
		goto prepared;
	}
	if (!eunion_directory_alias_find(fd)) {
		int adopted = eunion_directory_opened_locked(fd);
		if (adopted < 0) return eunion_fd_tx_fail(tx, adopted);
	}
	tx->binding = eunion_fd_aliases[alias].binding;
	struct eunion_fd_binding* binding = &eunion_fd_bindings[tx->binding];
	tx->backup_fd = eunion_fd_retain_private(LINUX_SYSCALL(__NR_fcntl, fd, LINUX_F_DUPFD_CLOEXEC, 0));
	if (tx->backup_fd < 0) return eunion_fd_tx_fail(tx, tx->backup_fd);
	int backup_alias = eunion_fd_alias_add(tx->backup_fd, tx->binding);
	if (backup_alias < 0) return eunion_fd_tx_fail(tx, backup_alias);
	eunion_fd_aliases[backup_alias].internal = 1;
	stat_t original;
	/* Preserve the original OFD while waiting for admission, including an
	 * already-upper inode. Never acquire Namespace while holding this registry. */
	enum eunion_namespace_mode admission = binding->upper
		? EUNION_NAMESPACE_SHARED : EUNION_NAMESPACE_EXCLUSIVE;
	eunion_fd_unlock();
	eunion_directory_unlock();
	int status = eunion_namespace_acquire_flags(&tx->namespace_fd, admission, 0);
	eunion_directory_lock();
	eunion_fd_lock();
	if (status < 0) return eunion_fd_tx_fail(tx, status);
	backup_alias = eunion_fd_alias_find(tx->backup_fd);
	if (backup_alias < 0 || !eunion_fd_aliases[backup_alias].internal)
		return eunion_fd_tx_fail(tx, -LINUX_ESTALE);
	tx->binding = eunion_fd_aliases[backup_alias].binding;
	binding = &eunion_fd_bindings[tx->binding];
	flags = LINUX_SYSCALL(__NR_fcntl, tx->backup_fd, LINUX_F_GETFL, 0);
	if (flags < 0) return eunion_fd_tx_fail(tx, flags);
	status = eunion_native_fstat(tx->backup_fd, &original);
	if (status < 0) return eunion_fd_tx_fail(tx, status);
	if (original.st_dev != binding->device || original.st_ino != binding->inode)
		return eunion_fd_tx_fail(tx, -LINUX_ESTALE);
	if (binding->upper) {
		/* A completed upgrade while waiting already supplied the authoritative
		 * OFD, including its flags and shared position. No pathname fallback. */
		tx->effect_fd = tx->backup_fd; *effect_fd = tx->effect_fd;
		tx->phase = EUNION_PHASE_PREPARED;
		goto prepared;
	}
	if (binding->state == EUNION_BINDING_DETACHED) status = eunion_fd_detached_copy(tx, tx->backup_fd, flags, &original);
	else {
		struct vchroot_expand_args args;
		args.dfd = LINUX_AT_FDCWD; args.flags = 0;
		memcpy(args.path, binding->guest, strlen(binding->guest) + 1);
		status = vchroot_mutation_plan(&tx->path, &args, intent);
		if (status >= 0) {
			tx->path.lock_fd = tx->namespace_fd; tx->namespace_fd = -1;
			tx->path.lock_mode = admission;
			enum eunion_effect effect;
			status = vchroot_mutation_prepare(&tx->path, &args, &effect);
		}
		if (status >= 0) {
			char pinned[64];
			if (tx->path.target_fd < 0) status = -LINUX_ESTALE;
			else {
				__simple_snprintf(pinned, sizeof(pinned), "/proc/self/fd/%d", tx->path.target_fd);
				/* NOFOLLOW is an open-time creation policy, not mutable OFD
				 * status; this magic link already pins the chosen inode. */
				tx->effect_fd = eunion_fd_retain_private(LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, pinned,
					(flags & ~LINUX_O_NOFOLLOW) | LINUX_O_CLOEXEC, 0));
				if (tx->effect_fd < 0) status = tx->effect_fd;
				else tx->owns_effect = 1;
			}
		}
	}
	if (status < 0) return eunion_fd_tx_fail(tx, status);
	long long offset = eunion_fd_offset(tx->backup_fd, 0, 1);
	if (offset >= 0) {
		long long positioned = eunion_fd_offset(tx->effect_fd, offset, 0);
		if (positioned < 0) return eunion_fd_tx_fail(tx, (int)positioned);
	}
	status = eunion_directory_promotion_prepare(tx);
	if (status < 0) return eunion_fd_tx_fail(tx, status);
	/* Capture fallible per-alias flags before the caller's native mutation
	 * or any destructive rebinding. Waiting internal aliases retain CLOEXEC. */
	for (int i = 0; i < EUNION_FD_ALIASES; i++) if (eunion_fd_aliases[i].fd >= 0 &&
			eunion_fd_aliases[i].fd != tx->backup_fd && eunion_fd_aliases[i].binding == tx->binding) {
		int descriptor_flags = LINUX_SYSCALL(__NR_fcntl, eunion_fd_aliases[i].fd, LINUX_F_GETFD, 0);
		if (descriptor_flags < 0) return eunion_fd_tx_fail(tx, descriptor_flags);
		eunion_fd_aliases[i].descriptor_flags = descriptor_flags;
	}
	*effect_fd = tx->effect_fd; tx->phase = EUNION_PHASE_PREPARED;
prepared:
#ifdef TEST
	if (eunion_test_after_fd_prepare) eunion_test_after_fd_prepare();
#endif
	return 0;
}
int vchroot_fd_mutation_finish(struct eunion_fd_mutation* tx, long native_result)
{
	if (!tx || tx->phase != EUNION_PHASE_PREPARED) return -LINUX_EINVAL;
	int status = 0;
	if (native_result >= 0 && tx->owns_effect && tx->binding >= 0) {
		/* Native result publication uses only prepared identity/pins/flags. */
		struct eunion_fd_binding* binding = &eunion_fd_bindings[tx->binding];
		int through = -1;
		if (status >= 0) for (int i = 0; i < EUNION_FD_ALIASES; i++) if (eunion_fd_aliases[i].fd >= 0 &&
			eunion_fd_aliases[i].fd != tx->backup_fd && eunion_fd_aliases[i].binding == tx->binding) {
			status = LINUX_SYSCALL(__NR_dup3, tx->effect_fd, eunion_fd_aliases[i].fd, eunion_fd_aliases[i].descriptor_flags & 1 ? LINUX_O_CLOEXEC : 0);
			if (status < 0) break;
			through = i;
		}
		if (status < 0) {
			for (int i = 0; i <= through; i++) if (eunion_fd_aliases[i].fd >= 0 &&
				eunion_fd_aliases[i].fd != tx->backup_fd && eunion_fd_aliases[i].binding == tx->binding) {
				int restored = LINUX_SYSCALL(__NR_dup3, tx->backup_fd, eunion_fd_aliases[i].fd, eunion_fd_aliases[i].descriptor_flags & 1 ? LINUX_O_CLOEXEC : 0);
				if (restored < 0) status = restored;
			}
		} else {
			binding->upper = 1;
			if (binding->state != EUNION_BINDING_DETACHED) binding->state = EUNION_BINDING_UPPER_BOUND;
			binding->device = tx->effect_device; binding->inode = tx->effect_inode;
			eunion_directory_promotion_commit(tx);
		}
	}
	if (tx->path.phase == EUNION_PHASE_PREPARED) {
		int finished = vchroot_mutation_finish(&tx->path, status < 0 ? status : native_result);
		if (finished < 0) status = finished;
	}
	eunion_fd_tx_release(tx);
	tx->phase = native_result < 0 || status < 0 ? EUNION_PHASE_ABORTED : EUNION_PHASE_COMMITTED;
	eunion_fd_unlock();
	eunion_directory_unlock();
	tx->signals_held = 0;
	eunion_signals_restore(&tx->saved_signals);
	return status < 0 ? status : 0;
}

