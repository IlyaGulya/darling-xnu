#include <darling/emulation/xnu_syscall/bsd/impl/audit/audit_addr.h>

#include <libsimple/lock.h>
#include <darling/emulation/common/fork_locks.h>

#include <darling/emulation/xnu_syscall/bsd/impl/unistd/geteuid.h>
#include <darling/emulation/xnu_syscall/bsd/impl/misc/getentropy.h>

#define min(a, b) ((a < b) ? a : b)

extern void* memcpy(void* dest, const void* src, __SIZE_TYPE__ n);

// global variable because we need to inherit this across child processes
static auditinfo_addr_t info = {
	.ai_auid = AU_DEFAUDITID,
	.ai_mask = {0},
	.ai_termid = { .at_type = AU_IPv4 },
	.ai_asid = AU_DEFAUDITSID,
	.ai_flags = 0,
};
// should be a rw lock but *shrug*
// Private to this file: it serialises this file's own state, so it must not be the PUBLIC os_unfair_lock
// symbol that a guest process dispatches on.
static libsimple_lock_t info_lock = LIBSIMPLE_LOCK_INITIALIZER;

long sys_getaudit_addr(struct auditinfo_addr* auditinfo_addr, int length) {
	libsimple_lock_lock(&info_lock);

	memcpy(auditinfo_addr, &info, min(length, sizeof(auditinfo_addr_t)));

	libsimple_lock_unlock(&info_lock);
	return 0;
};

long sys_setaudit_addr(struct auditinfo_addr* auditinfo_addr, int length) {
	libsimple_lock_lock(&info_lock);

	memcpy(&info, auditinfo_addr, min(length, sizeof(auditinfo_addr_t)));

	if (info.ai_asid == AU_ASSIGN_ASID) {
		// generate a new session ID
		sys_getentropy(&info.ai_asid, sizeof(info.ai_asid));
	}

	libsimple_lock_unlock(&info_lock);
	return 0;
};

// Called by fork.c around the fork: the child must not inherit this lock held.
void darling_audit_bookkeeping_prefork_prepare(void) { libsimple_lock_lock(&info_lock); }
void darling_audit_bookkeeping_prefork_release(void) { libsimple_lock_unlock(&info_lock); }
