#ifndef DARLING_EMULATION_COMMON_NATIVE_SIGNAL_ATOMIC_H
#define DARLING_EMULATION_COMMON_NATIVE_SIGNAL_ATOMIC_H

/* The transport must return native negative errno, not a BSD status. */
#ifndef SIGNAL_ATOMIC_NATIVE_MASK
#error Missing native rt_sigprocmask transport
#endif

typedef unsigned long long signal_atomic_mask_t;

/* Linux signal numbers, independent of the including image's signal ABI. */
enum {
	SIGNAL_ATOMIC_LINUX_SIGILL = 4,
	SIGNAL_ATOMIC_LINUX_SIGTRAP = 5,
	SIGNAL_ATOMIC_LINUX_SIGABRT = 6,
	SIGNAL_ATOMIC_LINUX_SIGBUS = 7,
	SIGNAL_ATOMIC_LINUX_SIGFPE = 8,
	SIGNAL_ATOMIC_LINUX_SIGSEGV = 11,
	SIGNAL_ATOMIC_LINUX_SIGSYS = 31,
	SIGNAL_ATOMIC_LINUX_SIG_BLOCK = 0,
	SIGNAL_ATOMIC_LINUX_SIG_SETMASK = 2,
};

static inline int signal_atomic_begin(signal_atomic_mask_t* saved_mask) {
	/* Defer only low-31 asynchronous signals. Synchronous faults must remain
	 * deliverable; native signals 32/33 and every RT mask bit stay untouched.
	 * The kernel saves the complete original 64-bit mask, including RT bits. */
	const signal_atomic_mask_t synchronous =
		(1ULL << (SIGNAL_ATOMIC_LINUX_SIGILL - 1)) |
		(1ULL << (SIGNAL_ATOMIC_LINUX_SIGTRAP - 1)) |
		(1ULL << (SIGNAL_ATOMIC_LINUX_SIGABRT - 1)) |
		(1ULL << (SIGNAL_ATOMIC_LINUX_SIGBUS - 1)) |
		(1ULL << (SIGNAL_ATOMIC_LINUX_SIGFPE - 1)) |
		(1ULL << (SIGNAL_ATOMIC_LINUX_SIGSEGV - 1)) |
		(1ULL << (SIGNAL_ATOMIC_LINUX_SIGSYS - 1));
	const signal_atomic_mask_t deferred = ((1ULL << 31) - 1) & ~synchronous;
	return SIGNAL_ATOMIC_NATIVE_MASK(SIGNAL_ATOMIC_LINUX_SIG_BLOCK, &deferred, saved_mask);
}

static inline int signal_atomic_end(const signal_atomic_mask_t* saved_mask) {
	return SIGNAL_ATOMIC_NATIVE_MASK(SIGNAL_ATOMIC_LINUX_SIG_SETMASK, saved_mask, (signal_atomic_mask_t*)0);
}

#endif
