#ifndef DARLING_EMULATION_COMMON_SIGNAL_ATOMIC_H
#define DARLING_EMULATION_COMMON_SIGNAL_ATOMIC_H

#include <stddef.h>
#include <darling/emulation/xnu_syscall/bsd/impl/signal/sigprocmask.h>

static inline void signal_atomic_begin(sigset_t* saved_mask) {
	// Defer standard Unix handlers without blocking runtime real-time signals.
	//
	// THE SYNCHRONOUS FAULT SIGNALS ARE EXCLUDED, and that exclusion is a correctness
	// requirement, not tuning. A synchronous hardware fault (SIGILL, SIGTRAP, SIGABRT, SIGBUS,
	// SIGFPE, SIGSEGV, SIGSYS) is delivered to the faulting thread at the instruction that
	// raised it; if the signal is blocked at that moment, the kernel does not queue it and
	// does not run a handler -- it kills the process. Measured: with SIGILL blocked, an
	// explicit ud2 produced "signaled=1 signal=4" and the installed handler never ran, while
	// the same program with SIGILL unblocked ran the handler. That is exactly the shape of a
	// silent death observed in this tree (a guest ld died with rc=132 and Darling reported
	// nothing), because this helper blankets every standard signal around an RPC.
	// Async signals (the ones a handler may legitimately defer) stay blocked.
	sigset_t set = (sigset_t)(0x7fffffffULL & ~0x400004F8ULL);
	sys_sigprocmask(SIG_BLOCK, &set, saved_mask);
}

static inline void signal_atomic_end(const sigset_t* saved_mask) {
	sys_sigprocmask(SIG_SETMASK, saved_mask, NULL);
}

#endif
