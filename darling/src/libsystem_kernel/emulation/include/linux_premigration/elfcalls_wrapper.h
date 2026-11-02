#ifndef _ELFCALLS_WRAPPER_H
#define _ELFCALLS_WRAPPER_H

#include <elfcalls.h>

#include <darling/emulation/common/base.h>

CPP_EXTERN_BEGIN

// Native library loading
void* native_dlopen(const char* path);
char* native_dlerror(void);
void* native_dlsym(void* module, const char* name);
int native_dlclose(void* module);

void native_exit(int ec);

long native_sysconf(int name);
void __mldr_postfork_child(void);
void __mldr_prefork_prepare(void);
void __mldr_postfork_parent(void);
int darling_vm_operation(const struct darling_vm_request*, struct darling_vm_result*);

// Native thread wrapping
void* __darling_thread_create(unsigned long stack_size, unsigned long pthobj_size,
			void* entry_point, uintptr_t arg3,
			uintptr_t arg4, uintptr_t arg5, uintptr_t arg6,
			darling_thread_create_callbacks_t callbacks, void* dthread);

int __darling_thread_terminate(void* stackaddr,
			unsigned long freesize, unsigned long pthobj_size);

void* __darling_thread_get_stack(void);

const void* __dserver_socket_address(void);
const void* __dserver_fd_courier_address(void);
uint64_t __dserver_process_generation(void);
int __dserver_fd_courier_socket(void);
void* __dserver_process_control_page(void);
// The PURE (signal-safe, non-creating) view of the same page; NULL when this incarnation has none yet.
void* __dserver_process_control_page_existing(void);
// perf#30 (directive section 3): the guest image's generic process-management-plane publisher. Returns the
// server's status for a completed request, or -1 meaning "not published / not completed" (fall back).
int __dserver_plane_request(uint32_t op, uint64_t p0, uint64_t p1, uint64_t p2, uint64_t p3);
// The SIGNAL-SAFE, non-blocking publisher for the urgent pool (interrupt_enter). Returns
// DSERVER_URGENT_TRANSPORT_OK when the publication was made, DSERVER_URGENT_NOT_PUBLISHED when nothing was
// enqueued (no transport / no free slot / protocol corruption), so the caller may fall back without repeating
// an operation the server may already have seen.
int __dserver_plane_urgent_publish(uint32_t op, uint64_t p0, uint64_t p1, uint64_t p2, uint64_t p3);
// interrupt_exit is SYNCHRONOUS, unlike interrupt_enter: the server pops the innermost interrupt context and
// restores its saved state, and it serializes EXITs per thread, so the guest must not unwind past a queued EXIT.
// Publishing the five-deep unwind fire-and-forget filled the four slots before the serialized server could
// retire them and the fifth declined into the retired datagram fallback. This holds the one request until its
// ACTUAL terminal state and then releases the slot; it adds no capacity, retry or timeout.
//
// Returns DSERVER_URGENT_TRANSPORT_OK once the request was ADMITTED and reached its terminal state, with the
// server's signed operation status in *outStatus (a negative status there is a REAL server answer, never a
// transport decline). Returns DSERVER_URGENT_NOT_PUBLISHED only when nothing was admitted (reserve or commit
// declined; commit already rolled the reservation back exactly once), so the caller runs its pre-publication
// route exactly once. Signal-safe: the wait is a raw atomic poll with sched_yield pacing.
int __dserver_plane_urgent_interrupt_exit(uint32_t arch, int32_t* outStatus);
// A synchronous urgent request has TWO dispositions, and neither of them is the operation's own status:
// NOT_PUBLISHED means nothing was enqueued, so the caller may take its existing pre-publication route;
// TRANSPORT_OK means the step succeeded (a slot was reserved, or the request was admitted to the queue).
// The SIGNED operation status only ever travels through *outStatus in __dserver_plane_urgent_wait.
#define DSERVER_URGENT_NOT_PUBLISHED (-1)
#define DSERVER_URGENT_TRANSPORT_OK    0
// The page type and frame type are the public wire types in <darlingserver/rpc-supplement.h>; only their
// pointers appear here.
struct dserver_process_control;
struct dserver_urgent_signal_state;

// ONE synchronous urgent request. It captures the page mapping this incarnation resolved at reserve time and
// carries it through conversion, commit, wait and release, so no phase re-resolves -- or can silently switch --
// the mapping. The page belongs to this process incarnation (the pure accessor refuses a page whose
// `owner_pid` is another process, e.g. an inherited parent page in a fork child) and, like the rest of the
// management plane, it stays mapped for as long as the process publishes; the loader owns that lifetime and
// never unmaps it underneath a live reservation.
struct dserver_urgent_request {
	struct dserver_process_control* page;
	struct dserver_urgent_signal_state* frame;
	uint32_t slot;
	uint32_t seq;   // the per-slot identity commit published; 0 before commit
};
// Reserve a slot BEFORE converting the interrupted context. The conversion writes straight into
// request->frame's own aligned bytes (no stack copy on this path), and no other publisher can take the slot
// until the caller releases it.
int __dserver_plane_urgent_reserve(struct dserver_urgent_request* request);
// Fill the immutable fields from `words`, release-store PENDING and append the slot to the acceptance queue.
// On DSERVER_URGENT_TRANSPORT_OK the request is ADMITTED exactly once and no field may be written after it
// returns. On DSERVER_URGENT_NOT_PUBLISHED nothing was enqueued and the reservation was rolled back exactly
// once here (the caller may use its pre-publication route).
int __dserver_plane_urgent_commit(struct dserver_urgent_request* request, uint32_t op,
	const uint64_t* words, uint32_t wordCount);
// Wait for the request's ACTUAL terminal state -- no spin bound, no abandonment, and no NOT_PUBLISHED answer:
// this may only be called with a handle whose commit returned TRANSPORT_OK, which makes the wait's termination
// an invariant rather than a fallible transport. On return *outStatus is the signed server status and
// *outReply6 the returned payload word 6 (the new BSD signal for sigprocess; signal 0 is a valid answer).
// The waiter still owns the slot and its frame: it reads the frame, then calls release.
void __dserver_plane_urgent_wait(struct dserver_urgent_request* request, int32_t* outStatus, uint64_t* outReply6);
// The waiter alone releases DONE -> IDLE, after it has converted the returned state. Never called for a request
// that was not admitted.
void __dserver_plane_urgent_release(struct dserver_urgent_request* request);
// The variant that also returns the reply payload, for the descriptor-bearing routes whose courier token is
// published there (reply_payload[1]).
int __dserver_plane_request_ex(uint32_t op, uint64_t p0, uint64_t p1, uint64_t p2, uint64_t p3,
	uint64_t* outReply0, uint64_t* outReply1);
void __dserver_fd_courier_reset(void);
int __dserver_process_socket(void);
void __dserver_close_socket(int socket);
int __dserver_adopt_ring_fd(int fd);
void __dserver_release_ring_fd(int fd);
// Negative Linux errno on failure; only successful adopt consumes the source.
// DSERVER_UNION_FD_KEEP_ON_FORK retains a protected pin in the fork child.
int __dserver_adopt_union_fd(int fd, unsigned flags);
int __dserver_release_union_fd(int fd);
// perf#28 (ONE doorbell): consume the wake fd the server just sent (a dup of its single doorbell) and
// return the canonical process-wide doorbell fd, closing the received dup when one is already held.
int __dserver_ring_doorbell(int fd);
bool __dserver_fd_is_internal(int fd);

int __dserver_get_process_lifetime_pipe(void);
int __dserver_process_lifetime_pipe_refresh(void);
void __dserver_close_process_lifetime_pipe(int fd);

// perf#30 (PROCESS-GLOBAL LANE DIRECTORY): the loader's record array and its capacity. A NULL registry
// means an older loader: the caller must degrade to its per-image behavior, never to a bad pointer.
void* __dserver_ring_lane_registry(void);
int __dserver_ring_lane_slots(void);

// perf#30 OPERATION LEDGER: the loader's immutable, process-wide ledger limit (0 = off), snapshotted from
// this process's exec-time environment before any guest code ran. Reading the environment here instead is
// what killed the guest (MEASURED 2026-10-10: SIGSEGV at addr 0x0 at the first ring publish), so the
// transport path must only read this value. A NULL function pointer means an older loader, and the caller
// then keeps the ledger off rather than guessing.
uint32_t __dserver_op_ledger_limit(void);

CPP_EXTERN_END

#endif // _ELFCALLS_WRAPPER_H
