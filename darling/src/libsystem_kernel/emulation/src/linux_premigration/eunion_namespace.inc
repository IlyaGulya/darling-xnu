/* Namespace execution gate, not a socket-address broker. Each acquisition opens
 * a NEW file description: SH admits ordinary capabilities concurrently; EX
 * excludes reversible namespace publication across threads, images and processes.
 * Never cache or duplicate an acquired gate description.
 * Product fork acquires Namespace -> directory state -> fd binding state before
 * the loader bitmap lock. BOTH branches unlock the OFD and image state before
 * loader postfork, then unregister/close the protected quiescence capability.
 * Kernel last-close/CLOEXEC handles process death/exec; errors release ownership.
 * Explicit native-host escapes are not a sandbox against arbitrary host writes. */
#ifndef LINUX_O_RDWR
#define LINUX_O_RDWR 02
#endif
static void eunion_directory_lock(void);
static void eunion_directory_unlock(void);
static void eunion_fd_lock(void);
static void eunion_fd_unlock(void);
static void eunion_fd_postfork_child_locked(void);
#ifdef TEST
static void (*eunion_test_namespace_contended)(void);
#endif
static int eunion_namespace_acquire_flags(int* capability, enum eunion_namespace_mode mode, int inherit)
{
	*capability = -1;
	if (mode != EUNION_NAMESPACE_SHARED && mode != EUNION_NAMESPACE_EXCLUSIVE) return -LINUX_EINVAL;
#ifndef TEST
	if (prefix_path_len == -1) init_vchroot_path();
#endif
	if (prefix_path_len < 0 || libexec_path_len <= 0) return 0;
	char path[4096];
	int length = __simple_snprintf(path, sizeof(path), "%s/.union-work", prefix_path);
	if (length < 0 || length >= (int)sizeof(path)) return -LINUX_ENAMETOOLONG;
	int status = eunion_mkdir(path, 0700);
	if (status < 0 && status != -LINUX_EEXIST) return status;
	int directory = eunion_retain_fd(LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, path,
		LINUX_O_PATH | LINUX_O_DIRECTORY | LINUX_O_NOFOLLOW | LINUX_O_CLOEXEC, 0), 0);
	if (directory < 0) return directory;
	int fd = eunion_retain_fd(LINUX_SYSCALL(__NR_openat, directory, ".namespace-lock",
		LINUX_O_RDWR | LINUX_O_CREAT | LINUX_O_NOFOLLOW | LINUX_O_CLOEXEC, 0600), inherit);
	eunion_release_fd(directory);
	if (fd < 0) return fd;
	stat_t st;
	status = eunion_native_fstat(fd, &st);
	if (status >= 0 && (st.st_mode & LINUX_S_IFMT) != LINUX_S_IFREG) status = -LINUX_EINVAL;
#ifdef TEST
	if (status >= 0 && eunion_test_namespace_contended) {
		int probe = LINUX_SYSCALL(__NR_flock, fd, (int)mode | 4); /* exact admission | LOCK_NB */
		if (probe == -EAGAIN) eunion_test_namespace_contended();
		else status = probe;
	}
#endif
	if (status >= 0) status = LINUX_SYSCALL(__NR_flock, fd, (int)mode);
	if (status < 0) { eunion_release_fd(fd); return status; }
	*capability = fd;
	return 0;
}
static void eunion_namespace_release(int capability)
{
	if (capability >= 0) {
		LINUX_SYSCALL(__NR_flock, capability, 8);
		eunion_release_fd(capability);
	}
}
int vchroot_namespace_prefork_prepare(struct eunion_fork_scope* scope)
{
	if (!scope || scope->signals_held) return -LINUX_EINVAL;
	scope->capability = -1;
	scope->locks_held = 0;
	int status = signal_atomic_begin(&scope->saved_signals);
	if (status < 0) return status;
	scope->signals_held = 1;
	status = eunion_namespace_acquire_flags(&scope->capability, EUNION_NAMESPACE_EXCLUSIVE, 1);
	if (status < 0) {
		vchroot_namespace_postfork_release(scope);
		return status;
	}
	if (scope->capability >= 0) {
		eunion_directory_lock();
		eunion_fd_lock();
		scope->locks_held = 1;
	}
	return 0;
}
void vchroot_namespace_postfork_unlock(struct eunion_fork_scope* scope, int child)
{
	if (!scope || !scope->signals_held) return;
	if (scope->locks_held) {
		if (child) eunion_fd_postfork_child_locked();
		eunion_fd_unlock();
		eunion_directory_unlock();
		scope->locks_held = 0;
	}
	/* Both branches unlock explicitly before loader postfork. In particular,
	 * no suspended parent must retain a gate that its child needs next. */
	if (scope->capability >= 0) LINUX_SYSCALL(__NR_flock, scope->capability, 8);
}
void vchroot_namespace_postfork_release(struct eunion_fork_scope* scope)
{
	if (!scope || !scope->signals_held) return;
	if (scope->locks_held) __builtin_trap();
	/* The caller has released/reset loader and bookkeeping authority. */
	eunion_namespace_release(scope->capability);
	scope->capability = -1;
	scope->signals_held = 0;
	if (signal_atomic_end(&scope->saved_signals) < 0) __builtin_trap();
}
static enum eunion_namespace_mode eunion_mutation_gate_mode(const struct eunion_mutation* tx)
{
	if (tx->flags & EUNION_MUTATION_BIND) return EUNION_NAMESPACE_EXCLUSIVE;
	if (tx->action == EUNION_ACTION_RESOLVE)
		return tx->intent == EUNION_INTENT_READ_OPEN
			? EUNION_NAMESPACE_SHARED : EUNION_NAMESPACE_EXCLUSIVE;
	if (!tx->managed)
		return tx->intent == EUNION_INTENT_RENAME_SOURCE && tx->peer && tx->peer->managed
			? EUNION_NAMESPACE_EXCLUSIVE : EUNION_NAMESPACE_NONE;
	switch (tx->intent) {
		case EUNION_INTENT_CREATE: case EUNION_INTENT_CREATE_EXCLUSIVE:
		case EUNION_INTENT_REMOVE_FILE: case EUNION_INTENT_REMOVE_DIRECTORY:
		case EUNION_INTENT_LINK_SOURCE: case EUNION_INTENT_LINK_DESTINATION:
		case EUNION_INTENT_RENAME_SOURCE: case EUNION_INTENT_RENAME_DESTINATION:
			return EUNION_NAMESPACE_EXCLUSIVE;
		default:
			return tx->action == EUNION_ACTION_COPYUP
				? EUNION_NAMESPACE_EXCLUSIVE : EUNION_NAMESPACE_SHARED;
	}
}
int vchroot_mutation_bind_path(struct eunion_mutation* tx,
	struct vchroot_expand_args* args, char* output, int capacity)
{
	if (!tx || !args || !output || capacity <= 0 || tx->phase != EUNION_PHASE_PREPARED ||
		!(tx->flags & EUNION_MUTATION_BIND)) return -LINUX_EINVAL;
	if (libexec_path_len > 0 && prefix_path_len >= 0 &&
		(tx->lock_fd < 0 || tx->lock_mode != EUNION_NAMESPACE_EXCLUSIVE)) return -LINUX_EINVAL;
	if (tx->flags & EUNION_MUTATION_TRAILING_SLASH) return -LINUX_ENOENT;
	if (tx->parent_fd < 0) {
		/* Unmanaged/explicit-host path: pin its native parent without applying
		 * union copy-up or treating it as a successful managed fallback. */
		const char* slash = strrchr(args->path, '/');
		if (!slash || !slash[1] || strlen(slash + 1) >= sizeof(tx->leaf)) return -LINUX_ENOENT;
		char parent[4096]; size_t length = (size_t)(slash - args->path);
		if (!length) { parent[0] = '/'; parent[1] = 0; }
		else { memcpy(parent, args->path, length); parent[length] = 0; }
		memcpy(tx->leaf, slash + 1, strlen(slash + 1) + 1);
		tx->parent_fd = eunion_retain_fd(LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, parent,
			LINUX_O_PATH | LINUX_O_DIRECTORY | LINUX_O_CLOEXEC, 0), 0);
		if (tx->parent_fd < 0) return tx->parent_fd;
	}
	char parent[4096];
	int status = vchroot_read_fd_path(tx->parent_fd, parent, sizeof(parent));
	if (status < 0) return status;
	size_t length = strlen(parent);
	if (length >= 10 && !strcmp(parent + length - 10, " (deleted)")) return -LINUX_ESTALE;
	if (tx->managed) {
		struct eunion_resolver resolver = eunion_current_resolver();
		char guest[4096], upper[4096];
		status = eunion_guest_path_from_host(&resolver, parent, guest, sizeof(guest));
		if (status != 0 || eunion_host_path(prefix_path, prefix_path_len, guest, upper, sizeof(upper)) < 0 ||
			strcmp(parent, upper)) return -LINUX_ESTALE;
	}
	int probe = eunion_retain_fd(LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, parent,
		LINUX_O_PATH | LINUX_O_DIRECTORY | LINUX_O_NOFOLLOW | LINUX_O_CLOEXEC, 0), 0);
	if (probe < 0) return probe;
	stat_t retained, named;
	status = eunion_native_fstat(tx->parent_fd, &retained);
	if (status >= 0) status = eunion_native_fstat(probe, &named);
	eunion_release_fd(probe);
	if (status < 0) return status;
	if (retained.st_dev != named.st_dev || retained.st_ino != named.st_ino) return -LINUX_ESTALE;
	char concrete[4096];
	int size = __simple_snprintf(concrete, sizeof(concrete), "%s%s%s", parent,
		length == 1 && parent[0] == '/' ? "" : "/", tx->leaf);
	if (size < 0 || size >= (int)sizeof(concrete)) return -LINUX_ENAMETOOLONG;
	int limit = capacity < 108 ? capacity : 108;
	if (size >= limit) {
		/* The existing relative-native-cwd case needs no rewritten address.
		 * Identity is checked, no cwd changes or capacity relaxation occur. */
		if ((tx->flags & EUNION_MUTATION_RELATIVE) && strlen(tx->leaf) < (size_t)limit) {
			int cwd = eunion_retain_fd(LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, ".", LINUX_O_PATH | LINUX_O_DIRECTORY | LINUX_O_CLOEXEC, 0), 0);
			if (cwd >= 0) {
				stat_t here;
				int same = eunion_native_fstat(cwd, &here) == 0 && here.st_dev == retained.st_dev && here.st_ino == retained.st_ino;
				eunion_release_fd(cwd);
				if (same) { memcpy(output, tx->leaf, strlen(tx->leaf) + 1); return 0; }
			}
		}
		return -LINUX_ENAMETOOLONG;
	}
	memcpy(output, concrete, size + 1);
	return 0;
}
