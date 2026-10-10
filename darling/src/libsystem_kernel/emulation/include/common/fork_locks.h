#ifndef COMMON_FORK_LOCKS_H
#define COMMON_FORK_LOCKS_H

//
// The emulation's own bookkeeping locks, for the fork path.
//
// Each of these lock objects is private to the file that owns it (see the comment at each definition):
// they serialise saved-reference, audit and parked-workqueue state, and they must NOT be the public
// os_unfair_lock symbol -- a guest process dispatches that symbol by name, so a definition here would
// silently take the primitive away from the real implementation in libplatform.
//
// Being real locks, they carry a lifecycle obligation the no-ops they replaced did not: a fork must not
// snapshot one of them held. fork.c acquires all three before the loader is told to prepare and before
// the raw fork, then releases them in both parent and child, so neither side inherits a lock it cannot
// release. Acquisition order is audit, saved-ref, workqueue; release is the reverse. Keep one order.
//

#include <darling/emulation/common/base.h>

CPP_EXTERN_BEGIN

void darling_audit_bookkeeping_prefork_prepare(void);
void darling_audit_bookkeeping_prefork_release(void);

void darling_savedref_bookkeeping_prefork_prepare(void);
void darling_savedref_bookkeeping_prefork_release(void);

void darling_workq_bookkeeping_prefork_prepare(void);
void darling_workq_bookkeeping_prefork_release(void);

CPP_EXTERN_END

#endif // COMMON_FORK_LOCKS_H
