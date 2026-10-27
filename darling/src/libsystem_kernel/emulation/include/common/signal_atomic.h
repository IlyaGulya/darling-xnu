#ifndef DARLING_EMULATION_COMMON_SIGNAL_ATOMIC_H
#define DARLING_EMULATION_COMMON_SIGNAL_ATOMIC_H

#include <darling/emulation/common/base.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

/* Bypass BSD conversion and save all eight bytes of the native kernel mask. */
#define SIGNAL_ATOMIC_NATIVE_MASK(how, set, saved) \
	((int)LINUX_SYSCALL4(__NR_rt_sigprocmask, how, set, saved, 8))
#include "native_signal_atomic.h"
#undef SIGNAL_ATOMIC_NATIVE_MASK

#endif
