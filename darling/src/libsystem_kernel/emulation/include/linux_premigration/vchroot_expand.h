#ifndef _VCHROOT_EXPAND_H
#define _VCHROOT_EXPAND_H

#define VCHROOT_FOLLOW	1
struct vchroot_expand_args
{
	char path[4096]; // contains evaluated path on return
	unsigned int flags;
	int dfd; // base directory when path is relative
};

struct vchroot_fdpath_args
{
	int fd;
	char* path;
	unsigned int maxlen;
};

struct vchroot_unexpand_args
{
	char path[4096];
};

int vchroot_expand(struct vchroot_expand_args* args);
int vchroot_unexpand(struct vchroot_unexpand_args* args);
int vchroot_fdpath(struct vchroot_fdpath_args* args);

#ifdef EUNION
// E-UNION: writable-upper / read-only-lower union by path translation.
enum eunion_intent {
	EUNION_INTENT_CONTENT_WRITE, EUNION_INTENT_METADATA_WRITE,
	EUNION_INTENT_CREATE, EUNION_INTENT_CREATE_EXCLUSIVE,
	EUNION_INTENT_REMOVE_FILE, EUNION_INTENT_REMOVE_DIRECTORY,
	EUNION_INTENT_LINK_SOURCE, EUNION_INTENT_LINK_DESTINATION,
	EUNION_INTENT_RENAME_SOURCE, EUNION_INTENT_RENAME_DESTINATION,
	EUNION_INTENT_READ_OPEN,
};
enum eunion_visibility {
	EUNION_ABSENT, EUNION_WHITEOUT, EUNION_LOWER_FILE, EUNION_LOWER_DIRECTORY,
	EUNION_UPPER_FILE, EUNION_UPPER_DIRECTORY, EUNION_MERGED_DIRECTORY,
	EUNION_OPAQUE_DIRECTORY, EUNION_HOST, EUNION_UNRESOLVED,
};
enum eunion_action {
	EUNION_ACTION_REJECT, EUNION_ACTION_HOST, EUNION_ACTION_COPYUP,
	EUNION_ACTION_CREATE, EUNION_ACTION_WHITEOUT, EUNION_ACTION_REMOVE,
	EUNION_ACTION_RENAME, EUNION_ACTION_UPPER, EUNION_ACTION_NOOP,
	EUNION_ACTION_RESOLVE, EUNION_ACTION_READ_LOWER, EUNION_ACTION_READ_UPPER,
};
enum eunion_phase {
	EUNION_PHASE_INVALID, EUNION_PHASE_PLANNED, EUNION_PHASE_PREPARED,
	EUNION_PHASE_COMMITTED, EUNION_PHASE_ABORTED,
};
enum eunion_effect { EUNION_EFFECT_NATIVE_REQUIRED, EUNION_EFFECT_COMPLETE };
enum eunion_namespace_mode {
	EUNION_NAMESPACE_NONE = 0, EUNION_NAMESPACE_SHARED = 1,
	EUNION_NAMESPACE_EXCLUSIVE = 2,
};
enum {
	EUNION_MUTATION_DIRECTORY = 1u,
	EUNION_MUTATION_OPEN_NOFOLLOW = 2u,
	EUNION_MUTATION_OPEN_DIRECTORY = 4u,
	EUNION_MUTATION_PINNED_PATH = 8u, /* output: follow args' procfs inode authority */
	EUNION_MUTATION_OPEN = 16u, /* native open owns access-mode validation */
	EUNION_MUTATION_RELATIVE = 32u, /* output: caller supplied a relative spelling */
	EUNION_MUTATION_BIND = 64u, /* hold namespace execution authority through bind */
	EUNION_MUTATION_TRAILING_SLASH = 128u, /* output: retain native leaf type requirement */
};
/* Zero-initialize before plan; input flags may be supplied first. prepare/finish
 * own all retained native descriptors, including failed preparation. READ_OPEN
 * and single-path creation defer resolution until SH/EX admission respectively.
 * Only readonly opens may return an explicit lower route; mutations name upper
 * authority. target_fd serves fd effects; pin_fd may also retain a nofollow
 * symlink without enabling PINNED_PATH. Every successful prepare requires exactly
 * one finish, including COMPLETE; OPEN finish registers the native fd before
 * releasing admission. */
struct eunion_mutation {
	enum eunion_intent intent;
	enum eunion_visibility visibility;
	enum eunion_action action;
	enum eunion_phase phase;
	enum eunion_namespace_mode lock_mode;
	unsigned long long saved_signals;
	int signals_held;
	unsigned int flags;
	int parent_fd, target_fd, work_fd, pin_fd, lock_fd;
	int managed, lower_present, marker_staged, original_staged;
	unsigned int mode;
	unsigned long long device, inode;
	unsigned long long namespace_device, namespace_inode;
	int created_upper;
	unsigned long long published_device, published_inode;
	struct eunion_mutation* peer; /* counterpart borrowed through paired finish */
	char guest[4096]; /* canonical guest name, or canonical native name for HOST */
	char leaf[256];
	char stage[96];
};
int vchroot_mutation_plan(struct eunion_mutation*, struct vchroot_expand_args*,
	enum eunion_intent);
int vchroot_mutation_prepare(struct eunion_mutation*, struct vchroot_expand_args*,
	enum eunion_effect*);
int vchroot_mutation_finish(struct eunion_mutation*, long native_result);
int vchroot_mutation_bind_path(struct eunion_mutation*,
	struct vchroot_expand_args*, char* output, int capacity);
struct eunion_fork_scope {
	int capability;
	unsigned long long saved_signals;
	int signals_held, locks_held;
};
int vchroot_namespace_prefork_prepare(struct eunion_fork_scope*);
void vchroot_namespace_postfork_unlock(struct eunion_fork_scope*, int child);
void vchroot_namespace_postfork_release(struct eunion_fork_scope*);
enum eunion_binding_state {
	EUNION_BINDING_CLOSED, EUNION_BINDING_LOWER_BOUND,
	EUNION_BINDING_UPPER_BOUND, EUNION_BINDING_DETACHED,
};
struct eunion_directory;
struct eunion_directory_alias;
struct eunion_fd_mutation {
	enum eunion_phase phase;
	int original_fd, effect_fd, binding, owns_effect, backup_fd, namespace_fd;
	unsigned long long saved_signals;
	int signals_held, directory_pin;
	unsigned long long effect_device, effect_inode;
	struct eunion_directory* directory;
	struct eunion_mutation path;
};
int vchroot_fd_mutation_prepare(struct eunion_fd_mutation*, int,
	enum eunion_intent, int*);
int vchroot_fd_mutation_finish(struct eunion_fd_mutation*, long native_result);
int vchroot_fd_opened(int fd);
/* Reserve both registries before native duplication. target_fd == -1 means an
 * allocated destination (dup/F_DUPFD); successful finish cannot fail bookkeeping. */
struct eunion_fd_duplicate {
	enum eunion_phase phase;
	int source_fd, target_fd, source_alias, target_alias;
	int source_adopted, directory_adopted;
	struct eunion_directory_alias *source_directory, *target_directory;
	unsigned long long saved_signals;
	int signals_held;
};
int vchroot_fd_duplicate_prepare(struct eunion_fd_duplicate*, int source_fd, int target_fd);
void vchroot_fd_duplicate_finish(struct eunion_fd_duplicate*, long native_result);
/* Execute native close and registry removal under one ordered authority. */
int vchroot_fd_close(int fd);
// Marker-namespace isolation: 1 if `name` is in the reserved `user.union.*`
// overlay-private namespace. The xattr syscall sites use this to reject guest
// attempts to forge a marker (setxattr/removexattr -> EPERM) and to hide markers
// from the guest (getxattr -> ENOATTR, listxattr -> filtered out).
int vchroot_xattr_is_marker(const char* name);
// Same-process aliases share a cursor through atomic native descriptor transitions.
// A quiescent fork inherits a private snapshot, not a cross-process cursor.
int vchroot_getdents_merge(int fd, char* out, int cap);
// Handle a seek in an existing merged stream. Returns 1 with a Linux result,
// or 0 when the descriptor has no merged stream and needs the host syscall.
int vchroot_dir_seek(int fd, long long offset, int whence, long long* result);
#endif // EUNION

#endif // _VCHROOT_EXPAND_H
