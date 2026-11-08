#if defined(__x86_64__)
#define DSERVER_URGENT_ARCH 2u
#elif defined(__i386__)
#define DSERVER_URGENT_ARCH 1u
#elif defined(__aarch64__) || defined(__arm64__)
#define DSERVER_URGENT_ARCH 4u
#elif defined(__arm__)
#define DSERVER_URGENT_ARCH 3u
#else
#define DSERVER_URGENT_ARCH 0u
#endif
#include <darling/emulation/linux_premigration/signal/sigexc.h>

#include <stddef.h>
#include <sys/signal.h>
#include <sys/mman.h>
#include <_libkernel_init.h>

#include <darling/emulation/xnu_syscall/bsd/impl/signal/sigaction.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/exit.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/signal/sigaltstack.h>
#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/xnu_syscall/bsd/impl/mman/mman.h>
#include <darling/emulation/xnu_syscall/bsd/impl/signal/kill.h>
#include <darling/emulation/common/simple.h>

#include <darlingserver/rpc.h>
#include <darling/emulation/linux_premigration/resources/dserver-ring.h>
#include <darlingserver/rpc-supplement.h>
#include <darling/emulation/linux_premigration/elfcalls_wrapper.h>

// perf#30 URGENT SIGNAL FRAME LAYOUT: the slot-owned frame is sized from the AUTHORITATIVE x86 state types of
// THIS guest build, never from a restated ABI constant. Each build proves its own native types fit the shared
// page bytes (the page is one layout for both flavours, so the 32-bit build asserts its smaller thread state
// fits too), and the direct conversion in sigexc_handler depends on exactly those types.
#if defined(__x86_64__)
_Static_assert(sizeof(x86_thread_state64_t) == 168, "x86_thread_state64_t is not 168 bytes");
_Static_assert(sizeof(x86_float_state64_t) == 524, "x86_float_state64_t is not 524 bytes");
_Static_assert(sizeof(x86_thread_state64_t) <= sizeof(((struct dserver_urgent_signal_state*)0)->thread_state),
	"the urgent signal frame cannot hold an x86_thread_state64_t");
_Static_assert(sizeof(x86_float_state64_t) <= sizeof(((struct dserver_urgent_signal_state*)0)->float_state),
	"the urgent signal frame cannot hold an x86_float_state64_t");
#elif defined(__i386__)
_Static_assert(sizeof(x86_thread_state32_t) == 64, "x86_thread_state32_t is not 64 bytes");
_Static_assert(sizeof(x86_float_state32_t) == 524, "x86_float_state32_t is not 524 bytes");
_Static_assert(sizeof(x86_thread_state32_t) <= sizeof(((struct dserver_urgent_signal_state*)0)->thread_state),
	"the urgent signal frame cannot hold an x86_thread_state32_t");
_Static_assert(sizeof(x86_float_state32_t) <= sizeof(((struct dserver_urgent_signal_state*)0)->float_state),
	"the urgent signal frame cannot hold an x86_float_state32_t");
#endif
// perf#30 (directive sections 19-21): the interrupt calls ride the URGENT pool. ENTER is fire-and-forget
// (the interrupt context outlives its transport reservation); EXIT is SYNCHRONOUS because the server pops the
// innermost context and serializes EXITs per thread, and the five-deep nested unwind publishes five exits in a
// tight burst -- fire-and-forget filled all four slots before the serialized server retired them and the fifth
// declined into the retired datagram fallback. Only when no request was admitted does the datagram path run.
static inline int __dserver_urgent_enter(void) {
	if (__dserver_plane_urgent_publish(DSERVER_PROCESS_CONTROL_OP_INTERRUPT_ENTER, 0, 0, 0, DSERVER_URGENT_ARCH) == DSERVER_URGENT_TRANSPORT_OK) {
		return 0;
	}
	return dserver_rpc_interrupt_enter();
}
static inline int __dserver_urgent_exit(void) {
	int32_t status = 0;
	if (__dserver_plane_urgent_interrupt_exit(DSERVER_URGENT_ARCH, &status) == DSERVER_URGENT_TRANSPORT_OK) {
		// ADMITTED and terminal: `status` is the server's real answer (never a transport decline).
		return (int)status;
	}
	return dserver_rpc_interrupt_exit();
}


// Support for Darwin debugging.
// Unlike other Unix-like systems, macOS doesn't use wait() to handle events in the debugged process.
// wait() only receives termination events.

static volatile bool am_i_ptraced = false;
static void handle_rt_signal(int signum);
static void sigexc_fake_suspend(struct linux_ucontext* ctxt);
extern void sig_restorer(void);
extern int getpid(void);

extern _libkernel_functions_t _libkernel_functions;

void darling_sigexc_uninstall(void);
void sigrt_handler(int signum, struct linux_siginfo* info, struct linux_ucontext* ctxt);

#define SIGEXC_STACK_SIZE (48ULL * 1024ULL)

#ifndef SIGALTSTACK_GUARD
	#define SIGALTSTACK_GUARD 1
#endif

#if SIGALTSTACK_GUARD
// align it on a page boundary so mprotect works properly
static char sigexc_altstack[SIGEXC_STACK_SIZE + 4096ULL] __attribute__((aligned(4096)));
#else
static char sigexc_altstack[SIGEXC_STACK_SIZE];
#endif
size_t default_sigaltstack_size = SIGEXC_STACK_SIZE;

#if defined(__x86_64__)
static void mcontext_to_thread_state(const struct linux_gregset* regs, x86_thread_state64_t* s);
static void mcontext_to_float_state(const linux_fpregset_t fx, x86_float_state64_t* s);
static void thread_state_to_mcontext(const x86_thread_state64_t* s, struct linux_gregset* regs);
static void float_state_to_mcontext(const x86_float_state64_t* s, linux_fpregset_t fx);
#elif defined(__i386__)
static void mcontext_to_thread_state(const struct linux_gregset* regs, x86_thread_state32_t* s);
static void mcontext_to_float_state(const linux_fpregset_t fx, x86_float_state32_t* s);
static void thread_state_to_mcontext(const x86_thread_state32_t* s, struct linux_gregset* regs);
static void float_state_to_mcontext(const x86_float_state32_t* s, linux_fpregset_t fx);
#endif

static void state_from_kernel(struct linux_ucontext* ctxt, const void* tstate, const void* fstate);
static void state_to_kernel(struct linux_ucontext* ctxt, void* tstate, void* fstate);

// DEBUG_SIGEXC routes every kern_printf() in the signal/suspend path through
// __simple_kprintf(), which is a synchronous RPC round-trip to darlingserver.
// The sigexc handler and its state save/restore helpers emit dozens of these
// per signal (dump_gregs alone logs 23 lines), so leaving this on turns any
// signal-heavy or suspend-heavy workload (e.g. a fork/exec storm) into a flood
// of thousands of blocking RPCs that collapses guest throughput. Keep it off by
// default; define it (e.g. via the build) only when actively debugging sigexc.
#ifdef DEBUG_SIGEXC
#define kern_printf(...) __simple_kprintf(__VA_ARGS__)
#else
#define kern_printf(...)
#endif

void sigexc_setup1(void)
{
	handle_rt_signal(SIGNAL_SIGEXC_SUSPEND);
	handle_rt_signal(SIGNAL_S2C);
}

void sigexc_setup2(void)
{
	linux_sigset_t set;
	set = (1ull << (SIGNAL_SIGEXC_SUSPEND-1));
	set |= (1ull << (SIGNAL_S2C-1));

	LINUX_SYSCALL(__NR_rt_sigprocmask, 1 /* LINUX_SIG_UNBLOCK */,
		&set, NULL, sizeof(linux_sigset_t));
}

static void dump_gregs(const struct linux_gregset* regs)
{
	unsigned long long* p = (unsigned long long*) regs;
	for (int i = 0; i < 23; i++)
	{
		kern_printf("sigexc:   gregs 0x%llx\n", p[i]);
	}
}

static void handle_rt_signal(int signum)
{
	int rv;
	struct linux_sigaction sa;

	sa.sa_sigaction = (linux_sig_handler*)sigrt_handler;
	sa.sa_mask = (1ull << (SIGNAL_SIGEXC_SUSPEND-1)) | (1ull << (signum-1));
	sa.sa_flags = LINUX_SA_RESTORER | LINUX_SA_SIGINFO | LINUX_SA_RESTART | LINUX_SA_ONSTACK;
	sa.sa_restorer = sig_restorer;

	rv = LINUX_SYSCALL(__NR_rt_sigaction, signum,
			&sa, NULL,
			sizeof(sa.sa_mask));

	//char buf[128];
	//__simple_sprintf(xyzbuf, "Setting handler for RT signal %d: %d", signum, rv);
	//external/lkm_call(0x1028, buf);
}

/* Diagnostic only: a fault ADDRESS is unusable without the mapping that contains it, and a guest that dies
 * takes its /proc/self/maps with it. One bounded read of /proc/self/maps, printing the single line whose range
 * contains the fault address, turns "addr=0x..." into "image+offset next to the file name", which is what makes
 * the next question a symbol lookup instead of a guess. Raw syscalls only: this runs in a raw handler. */
static void
sigexc_report_map(unsigned long addr, const char* tag)
{
	extern void __simple_fprintf(int, const char*, ...);
	/* NOT the altstack: the handler is RUNNING on it. A separate static buffer is required. */
	static char fault_map_buf[16384];
	char* buf = fault_map_buf;
	long n;
	int fd = (int)LINUX_SYSCALL(__NR_openat, -100, (const char*)"/proc/self/maps", 0, 0);
	if (fd < 0) {
		return;
	}
	while ((n = (long)LINUX_SYSCALL(__NR_read, fd, buf, sizeof fault_map_buf - 1)) > 0) {
		char* p = buf;
		buf[n] = 0;
		while (*p) {
			char* e = p;
			unsigned long s = 0, t = 0;
			char* q;
			while (*e && *e != '\n') {
				++e;
			}
			{
				char save = *e;
				*e = 0;
				q = p;
				while (*q && *q != '-' && *q != ' ') {
					char c = *q++;
					if (c >= '0' && c <= '9') s = (s << 4) + (unsigned long)(c - '0');
					else if (c >= 'a' && c <= 'f') s = (s << 4) + (unsigned long)(c - 'a' + 10);
				}
				if (*q == '-') {
					++q;
					while (*q && *q != ' ') {
						char c = *q++;
						if (c >= '0' && c <= '9') t = (t << 4) + (unsigned long)(c - '0');
						else if (c >= 'a' && c <= 'f') t = (t << 4) + (unsigned long)(c - 'a' + 10);
					}
				}
				if (s && addr >= s && addr < t) {
					stream_tag(2, "[%s %s]\n", tag, p);
					*e = save;
					(void)LINUX_SYSCALL(__NR_close, fd);
					return;
				}
				*e = save;
			}
			if (!*e) {
				break;
			}
			p = e + 1;
		}
	}
	(void)LINUX_SYSCALL(__NR_close, fd);
}

/* Fault-free read of the guest's OWN memory: /proc/self/mem via pread64 returns an error for an unmapped
 * page instead of taking a nested fault inside a raw handler. One fd per process. */
static long
sigexc_read_self(unsigned long addr, void* buf, unsigned long nbytes)
{
	static int memfd = -2;
	if (memfd == -2) {
		memfd = (int)LINUX_SYSCALL(__NR_openat, -100, (const char*)"/proc/self/mem", 0, 0);
	}
	if (memfd < 0) {
		return memfd;
	}
	return (long)LINUX_SYSCALL(__NR_pread64, memfd, buf, nbytes, (long)addr);
}

/* LOCATE THE SOURCE OF A KERNEL-FORCED SIGNAL'S BAD ADDRESS (rung 2026-10-15).
 * MEASURED: the `-xcb` arm's SIGSEGV is `SI_KERNEL`/`addr=0` from a user-mode #GP at
 * `libunwind::LocalAddressSpace::get64+0x10` (`movq (%rax),%rax`) whose ADDRESS REGISTER holds a
 * NON-CANONICAL value; the unwinder computed that address from a register whose top 16 bits are 0x1000
 * over an otherwise stack-like pointer. `si_addr` is 0 and no mapping owns the fault address, so the
 * value's *slot* is the only remaining evidence: scan this thread's own stack for the exact value and
 * print, for each hit, the two words that follow it -- for a saved {rbp, return-address} pair the second
 * one names the frame that wrote it. Bounded: one scan per fatal signal per process. */
static void
sigexc_scan_stack_for(unsigned long needle, unsigned long rsp)
{
	static unsigned long window[1024];   /* 8 KiB chunks, NOT the altstack: the handler runs on it */
	unsigned long lo, hi, a;
	int hits = 0;
	if (rsp == 0 || needle == 0) {
		return;
	}
	lo = (rsp - 0x4000) & ~0x7UL;
	hi = (rsp + 0x8000) & ~0x7UL;
	for (a = lo; a < hi && hits < 6; a += sizeof(window)) {
		long got = sigexc_read_self(a, window, sizeof(window));
		if (got <= 0) {
			continue;
		}
		unsigned long n = (unsigned long)got / 8;
		for (unsigned long i = 0; i + 2 < n; ++i) {
			int exact = (window[i] == needle);
			/* The unwinder computed the bad address from a register, so the SLOT holds the cursor's RBP,
			 * whose top 16 bits carry the same 0x1000 tag over a stack-like low 48 bits. Match the tag too. */
			int tagged = (((unsigned long long)window[i] >> 48) == 0x1000ULL);
			if (exact || tagged) {
				++hits;
				stream_tag(2,
					"[sigexc-badaddr-slot at=%p kind=%s value=%p next1=%p next2=%p rsp=%p]\n",
					(void*)(a + i * 8), exact ? "exact" : "tagged",
					(void*)(uintptr_t)window[i],
					(void*)(uintptr_t)window[i + 1], (void*)(uintptr_t)window[i + 2],
					(void*)(uintptr_t)rsp);
				/* WHAT THE VALUE POINTS AT: if it is a saved frame pointer, the words at its LOW 48
				 * BITS are {saved bp, return address} and the second one names the function whose frame
				 * pointer carries the foreign top 16 bits. */
				{
					unsigned long low = window[i] & 0xFFFFFFFFFFFFULL;
					unsigned long at[3];
					at[0] = 0; at[1] = 0; at[2] = 0;
					long g2 = sigexc_read_self(low, at, sizeof(at));
					stream_tag(2,
						"[sigexc-badaddr-deref at=%p low=%p read=%ld w0=%p w1=%p w2=%p]\n",
						(void*)(a + i * 8), (void*)(uintptr_t)low, g2,
						(void*)(uintptr_t)at[0], (void*)(uintptr_t)at[1], (void*)(uintptr_t)at[2]);
					if (at[1] >= 0x1000UL && at[1] < 0x800000000000UL) {
						sigexc_report_map(at[1], "sigexc-deref-map");
					}
				}
				if (hits >= 6) {
					break;
				}
			}
		}
	}
	if (!hits) {
		stream_tag(2, "[sigexc-badaddr-slot none-in-window rsp=%p lo=%p hi=%p]\n",
			(void*)(uintptr_t)rsp, (void*)(uintptr_t)lo, (void*)(uintptr_t)hi);
	}
}

/* IN-GUEST MEASUREMENT OF THE KERNEL'S PER-THREAD SIGNAL STACK (rung 2026-10-15).
 * `sas_ss_sp`/`sas_ss_size` are kernel-internal: in neither /proc nor a core, so the recorded lead ("is the
 * alternate signal stack laid out for the faulting thread, and did sigexc_thread_setup()'s mmap succeed?")
 * cannot be answered from outside. They ARE observable from inside, two independent ways, and this probe
 * prints both for the thread that actually received a fatal signal:
 *   (a) `ctxt->uc_stack` -- the ucontext of THIS frame: the kernel fills it with __save_altstack(), i.e.
 *       {sas_ss_sp, sas_ss_size, sas_ss_flags(sp)} for the faulting thread as the kernel saw it at delivery;
 *   (b) `sigaltstack(NULL, &cur)` -- the live per-thread state, read by the thread itself.
 * Plus the interrupted rip/rsp and the GPRs: a kernel-FORCED signal (SI_KERNEL) has addr=0 and no mapping
 * line, so the register state at the trap is what names the event. Bounded: one line per fatal signal. */
static void
sigexc_report_delivery(int linux_signum, struct linux_siginfo* info, struct linux_ucontext* ctxt)
{
	struct bsd_stack cur;
	cur.ss_sp = NULL;
	cur.ss_size = 0;
	cur.ss_flags = -1;
	long live_ret = sys_sigaltstack(NULL, &cur);

	unsigned long rip = 0, rsp = 0;
	unsigned long usp = 0, uss = 0;
	int ufl = -1;
	if (ctxt != NULL) {
#if defined(__x86_64__)
		rip = (unsigned long)(uintptr_t)ctxt->uc_mcontext.gregs.rip;
		rsp = (unsigned long)(uintptr_t)ctxt->uc_mcontext.gregs.rsp;
#else
		rip = (unsigned long)(uintptr_t)(unsigned int)ctxt->uc_mcontext.gregs.eip;
		rsp = (unsigned long)(uintptr_t)(unsigned int)ctxt->uc_mcontext.gregs.esp;
#endif
		usp = (unsigned long)(uintptr_t)ctxt->uc_stack.ss_sp;
		uss = (unsigned long)ctxt->uc_stack.ss_size;
		ufl = ctxt->uc_stack.ss_flags;
	}
	stream_tag(2,
		"[sigexc-deliver-stk sig=%d code=%d addr=%p tid=%d rip=%p rsp=%p live_ret=%ld live_ss_sp=%p live_ss_size=%lu live_ss_flags=%d uc_ss_sp=%p uc_ss_size=%lu uc_ss_flags=%d]\n",
		linux_signum, info ? (int)info->si_code : -1,
		info ? (void*)(uintptr_t)info->si_addr : (void*)0,
		(int)LINUX_SYSCALL(__NR_gettid), (void*)(uintptr_t)rip, (void*)(uintptr_t)rsp,
		live_ret, cur.ss_sp, (unsigned long)cur.ss_size, cur.ss_flags,
		(void*)(uintptr_t)usp, uss, ufl);
	sigexc_report_map(rip, "sigexc-fault-map");

	/* The GPRs of the INTERRUPTED context. For a kernel-FORCED signal (SI_KERNEL/addr=0) si_addr carries
	 * nothing, so the only statement of the event is the register state at the trap: a user-mode #GP on a
	 * memory operand means the ADDRESS register holds a non-canonical value, and printing it names the
	 * event concretely instead of by inference. */
	if (ctxt != NULL) {
#if defined(__x86_64__)
		stream_tag(2,
			"[sigexc-fatal-regs sig=%d tid=%d rax=%p rbx=%p rcx=%p rdx=%p rsi=%p rdi=%p rbp=%p r8=%p r9=%p r10=%p r11=%p r12=%p r13=%p r14=%p r15=%p]\n",
			linux_signum, (int)LINUX_SYSCALL(__NR_gettid),
			(void*)(uintptr_t)ctxt->uc_mcontext.gregs.rax,
			(void*)(uintptr_t)ctxt->uc_mcontext.gregs.rbx,
			(void*)(uintptr_t)ctxt->uc_mcontext.gregs.rcx,
			(void*)(uintptr_t)ctxt->uc_mcontext.gregs.rdx,
			(void*)(uintptr_t)ctxt->uc_mcontext.gregs.rsi,
			(void*)(uintptr_t)ctxt->uc_mcontext.gregs.rdi,
			(void*)(uintptr_t)ctxt->uc_mcontext.gregs.rbp,
			(void*)(uintptr_t)ctxt->uc_mcontext.gregs.r8,
			(void*)(uintptr_t)ctxt->uc_mcontext.gregs.r9,
			(void*)(uintptr_t)ctxt->uc_mcontext.gregs.r10,
			(void*)(uintptr_t)ctxt->uc_mcontext.gregs.r11,
			(void*)(uintptr_t)ctxt->uc_mcontext.gregs.r12,
			(void*)(uintptr_t)ctxt->uc_mcontext.gregs.r13,
			(void*)(uintptr_t)ctxt->uc_mcontext.gregs.r14,
			(void*)(uintptr_t)ctxt->uc_mcontext.gregs.r15);
		/* The #GP address register is non-canonical (no mapping can own it), so the slot that holds it is
		 * the only evidence of where the unwinder got it. */
		sigexc_scan_stack_for((unsigned long)(uintptr_t)ctxt->uc_mcontext.gregs.rax, rsp);

		/* The faulting frame's own stack words, plus the mapping each one belongs to: the interruption is
		 * inside `get64`, so word 1 IS that function's return address (its caller, named by the mapping),
		 * and the words after it are the unwinder's own frames. */
		{
			static unsigned long frame_words[16];
			long got = sigexc_read_self(rsp, frame_words, sizeof(frame_words));
			if (got > 0) {
				unsigned long n = (unsigned long)got / 8;
				stream_tag(2, "[sigexc-fatal-stk rsp=%p n=%lu]\n", (void*)(uintptr_t)rsp, n);
				for (unsigned long i = 0; i < n; ++i) {
					stream_tag(2, "[sigexc-fatal-stk w%lu=%p]\n", i,
						(void*)(uintptr_t)frame_words[i]);
				}
				for (unsigned long i = 0; i < n && i < 8; ++i) {
					if (frame_words[i] >= 0x1000UL && frame_words[i] < 0x800000000000UL) {
						sigexc_report_map(frame_words[i], "sigexc-stk-map");
					}
				}
			}
		}
		/* MANUAL FRAME-POINTER WALK from the interrupted frame. `get64`'s prologue is `push rbp; mov rsp,rbp`
		 * with no further adjustment, so `rbp` IS the address of its own saved caller-rbp slot and `[rbp+8]`
		 * is its return address (MEASURED against the disassembly: 52a0/52a1, fault at 52b0). Walking that
		 * chain with fault-free /proc/self/mem reads reconstructs exactly the frame chain the UNWINDER was
		 * walking, which is what decides whether the bogus value came from a real frame or from a misstep:
		 * each link prints {saved bp, return address} and the mapping that owns the return address. */
		{
			unsigned long bp = (unsigned long)(uintptr_t)ctxt->uc_mcontext.gregs.rbp;
			for (int i = 0; i < 24 && bp != 0; ++i) {
				unsigned long two[2];
				two[0] = 0;
				two[1] = 0;
				long got = sigexc_read_self(bp, two, 16);
				if (got < 16) {
					stream_tag(2, "[sigexc-rbp-walk i=%d bp=%p STOP read=%ld]\n",
						i, (void*)(uintptr_t)bp, got);
					break;
				}
				stream_tag(2, "[sigexc-rbp-walk i=%d bp=%p saved_bp=%p ret=%p]\n",
					i, (void*)(uintptr_t)bp, (void*)(uintptr_t)two[0], (void*)(uintptr_t)two[1]);
				if (two[1] >= 0x1000UL && two[1] < 0x800000000000UL) {
					sigexc_report_map(two[1], "sigexc-walk-map");
				}
				if (two[0] == 0) {
					stream_tag(2, "[sigexc-rbp-walk END i=%d]\n", i);
					break;
				}
				if (((unsigned long long)two[0] >> 48) == 0x1000ULL) {
					stream_tag(2, "[sigexc-rbp-walk TAGGED-LINK i=%d next=%p]\n",
						i, (void*)(uintptr_t)two[0]);
					break;
				}
				if (two[0] <= bp || two[0] - bp > 0x100000UL) {
					stream_tag(2, "[sigexc-rbp-walk UNREASONABLE-LINK i=%d from=%p to=%p]\n",
						i, (void*)(uintptr_t)bp, (void*)(uintptr_t)two[0]);
					break;
				}
				bp = two[0];
			}
		}
#endif
	}
}

void sigexc_setup(void)
{
	// SETUP PROBE. sigexc_setup() is the ONE place that makes Darling's delivery handler the kernel
	// disposition for every signal, and it is called from _libkernel_init for a mapped image. Measured need:
	// a guest process has the SIGSEGV bit in SigCgt while the process it spawns does NOT, and the spawned one
	// dies of a real SIGSEGV in silence -- so the question is whether this setup runs for the exec'd image at
	// all. Bounded, and it prints the process so the answer is attributable.
	{
		static int emitted_setup = 0;
		if (emitted_setup < 12) {
			++emitted_setup;
			// The address of this static is printed as a per-PROCESS identity: the library is mapped at a
			// different base in every process, so the address is a handle that can be matched against the
			// library's mapping range in /proc/PID/maps for the process that is being asked about -- which is
			// how the emitter is attributed without relying on the guest's pid, the trap that has already
			// misled this hunt twice.
			stream_tag(2, "[sigexc-setup pid=%d tid=%d seq=%d libpage=%p]\n",
				(int)LINUX_SYSCALL(__NR_getpid), (int)LINUX_SYSCALL(__NR_gettid), emitted_setup,
				(const void*)((unsigned long)&emitted_setup & ~0xfffUL));
		}
	}
	darling_sigexc_self();
	sigexc_setup1();
	sigexc_setup2();

#ifdef VARIANT_DYLD
	bool started_suspended;
	// perf #18 D11 (dar-1il.6): ride the ring (Tier-1 generic fiber); on any ring miss fall back to UDS.
	int code;
	if (__dserver_ring_started_suspended(&started_suspended, &code) != 0) {
		code = dserver_rpc_started_suspended(&started_suspended);
	}
	if (code < 0) {
		__simple_printf("Failed to get started_suspended status: %d\n", code);
		__simple_abort();
	}
	if (started_suspended) {
		kern_printf("sigexc: start_suspended -> suspending (ret to %p)\n", __builtin_return_address(0));
		task_suspend(mach_task_self());
		kern_printf("sigexc: start_suspended -> wokenup (ret to %p)\n", __builtin_return_address(0));
	} else {
		int32_t tracer;
		// perf #18 D11 (dar-1il.6): ride the ring; on any ring miss fall back to UDS.
		if (__dserver_ring_get_tracer(&tracer, &code) != 0) {
			code = dserver_rpc_get_tracer(&tracer);
		}
		if (code < 0) {
			__simple_printf("Failed to get tracer status: %d\n", code);
			__simple_abort();
		}
		if (tracer != 0) {
			kern_printf("sigexc: already traced -> SIGTRAP\n");
			sys_kill(0, SIGTRAP, 0);
		}
	}
#else

#endif
}

void sigrt_handler(int signum, struct linux_siginfo* info, struct linux_ucontext* ctxt)
{
	int status = __dserver_urgent_enter();

	if (status != 0) {
		__simple_printf("*** dserver_rpc_interrupt_enter failed with code %d ***\n", status);
		__simple_abort();
	}

	if (signum == SIGNAL_SIGEXC_SUSPEND) {
#if defined(__x86_64__)
	x86_thread_state64_t tstate;
	x86_float_state64_t fstate;
#elif defined(__i386__)
	x86_thread_state32_t tstate;
	x86_float_state32_t fstate;
#endif

	kern_printf("sigexc: sigrt_handler SUSPEND\n");

	thread_t thread = mach_thread_self();
	state_to_kernel(ctxt, &tstate, &fstate);

	int ret = dserver_rpc_thread_suspended(
		(uint64_t)(uintptr_t)&tstate, (uint64_t)(uintptr_t)&fstate);
	if (ret < 0) {
		__simple_printf("dserver_rpc_thread_suspended failed internally: %d", ret);
		__simple_abort();
	}

	state_from_kernel(ctxt, &tstate, &fstate);
	} else if (signum == SIGNAL_S2C) {
		kern_printf("sigexc: sigrt_handler S2C");

		int ret = dserver_rpc_s2c_perform();
		if (ret < 0) {
			__simple_printf("dserver_rpc_s2c_perform failed internally: %d", ret);
			__simple_abort();
		}
	} else {
		__simple_printf("Unknown/unrecognized real-time signal: %d", signum);
	}

	status = __dserver_urgent_exit();

	if (status != 0) {
		__simple_printf("*** dserver_rpc_interrupt_exit failed with code %d ***\n", status);
		__simple_abort();
	}
}


void darling_sigexc_self(void)
{
	am_i_ptraced = true;

	// Routed through kern_printf (gated by DEBUG_SIGEXC, off by default) instead of a
	// bare __simple_kprintf: sigexc_setup() runs on EVERY process startup, so this
	// once-per-process marker was a synchronous RPC round-trip per process -- part of the
	// kprintf 14.5% of a build's reply-wait measured by perf #9-decompose. No data, pure
	// trace; compiled out by default.
	kern_printf("darling_sigexc_self()\n");
	// Make sigexc_handler the handler for all signals in the process
	for (int i = 1; i <= 31; i++)
	{
		if (i == LINUX_SIGSTOP || i == LINUX_SIGKILL || i == LINUX_SIGCHLD)
			continue;

		struct linux_sigaction sa;
		sa.sa_sigaction = (linux_sig_handler*) sigexc_handler;
		sa.sa_mask = 0x7fffffff; // all other standard Unix signals should be blocked while the handler is run
		sa.sa_mask |= (1ull << (SIGNAL_SIGEXC_SUSPEND-1));
		// FLAGS AND RESTORER WERE NEVER INITIALISED HERE, which the disassembly of the deployed
		// binary confirmed (stores only to the handler and the mask, nothing between them). The
		// kernel reads the whole sigaction struct, so garbage in these fields took effect: a
		// random SA_RESETHAND/SA_NODEFER or a bogus restorer changes how every signal this
		// process receives is delivered. The RT-signal path below already sets them; do the same.
		sa.sa_flags = LINUX_SA_RESTORER | LINUX_SA_SIGINFO | LINUX_SA_RESTART | LINUX_SA_ONSTACK;
		sa.sa_restorer = sig_restorer;

		LINUX_SYSCALL(__NR_rt_sigaction, i,
				&sa, NULL,
				sizeof(sa.sa_mask));
	}

#if SIGALTSTACK_GUARD
	sys_mprotect(sigexc_altstack, 4096, PROT_NONE);
#endif

	struct bsd_stack newstack = {
#if SIGALTSTACK_GUARD
		.ss_sp = sigexc_altstack + 4096,
#else
		.ss_sp = sigexc_altstack,
#endif
		.ss_size = SIGEXC_STACK_SIZE,
		.ss_flags = 0
	};
	sys_sigaltstack(&newstack, NULL);
	{
		/* PROCESS-ALTSTACK PROBE (rung 2026-10-15): the main thread's altstack is the static array, not
		 * the per-thread mmap; print it too, with the readback the thread itself performs. */
		struct bsd_stack cur;
		cur.ss_sp = NULL; cur.ss_size = 0; cur.ss_flags = -1;
		long rb_ret = sys_sigaltstack(NULL, &cur);
		stream_tag(2,
			"[sigexc-pstack tid=%d ss_sp=%p ss_size=%lu rb_ret=%ld rb_sp=%p rb_size=%lu rb_flags=%d]\n",
			(int)LINUX_SYSCALL(__NR_gettid), newstack.ss_sp, (unsigned long)newstack.ss_size,
			rb_ret, cur.ss_sp, (unsigned long)cur.ss_size, cur.ss_flags);
	}
}

long sigexc_set_restart(int linux_signum, bool restart)
{
	struct linux_sigaction sa;

	sa.sa_sigaction = (linux_sig_handler*) sigexc_handler;
	sa.sa_mask = 0x7fffffff;
	sa.sa_mask |= (1ull << (SIGNAL_SIGEXC_SUSPEND-1));
	sa.sa_flags = LINUX_SA_RESTORER | LINUX_SA_SIGINFO | LINUX_SA_ONSTACK;
	if (restart)
		sa.sa_flags |= LINUX_SA_RESTART;
	sa.sa_restorer = sig_restorer;

	// INSTALL RESULT PROBE. This is the call that installs Darling's delivery handler for a signal the GUEST
	// asked for -- for SIGSEGV it is reached through sys_sigaction's else-branch, not through the
	// SIGCHLD/SIGTTOU branch. MEASURED contradiction it exists to settle: the guest's sigaction(SIGSEGV, ...)
	// reports a real handler, this install should therefore make SigCgt's bit 0x400 set, and yet /proc shows
	// the bit CLEAR for every sample of that process's life. The return value is the only thing between those
	// two statements, so print it.
	long install_ret = LINUX_SYSCALL(__NR_rt_sigaction, linux_signum, &sa, NULL, sizeof(sa.sa_mask));
	if (linux_signum == 11) {
		static int emitted_install = 0;
		if (emitted_install < 12) {
			++emitted_install;
			// libpage identifies the IMAGE that performed the install: its address is a static of this
			// library, so it lies inside that library's mapping in WHATEVER process ran it. Comparing it with
			// the mapping base an outside /proc sample reports says whether the install and the sample are the
			// same process -- the question the SigCgt contradiction turns on.
			stream_tag(2, "[setrestart sig=%d ret=%ld host_tid=%d libpage=%p]\n", linux_signum, install_ret,
				(int)LINUX_SYSCALL(__NR_gettid),
				(const void*)((unsigned long)&emitted_install & ~0xfffUL));
		}
	}
	return install_ret;
}


static void state_to_kernel(struct linux_ucontext* ctxt, void* tstate, void* fstate)
{
#if defined(__x86_64__)

	dump_gregs(&ctxt->uc_mcontext.gregs);
	mcontext_to_thread_state(&ctxt->uc_mcontext.gregs, (x86_thread_state64_t*) tstate);
	mcontext_to_float_state(ctxt->uc_mcontext.fpregs, (x86_float_state64_t*) fstate);

#elif defined(__i386__)
	mcontext_to_thread_state(&ctxt->uc_mcontext.gregs, (x86_thread_state32_t*) tstate);
	mcontext_to_float_state(ctxt->uc_mcontext.fpregs, (x86_float_state32_t*) fstate);
#endif

}

static void state_from_kernel(struct linux_ucontext* ctxt, const void* tstate, const void* fstate)
{
#if defined(__x86_64__)

	thread_state_to_mcontext((const x86_thread_state64_t*) tstate, &ctxt->uc_mcontext.gregs);
	float_state_to_mcontext((const x86_float_state64_t*) fstate, ctxt->uc_mcontext.fpregs);

	dump_gregs(&ctxt->uc_mcontext.gregs);

#elif defined(__i386__)
	thread_state_to_mcontext((const x86_thread_state32_t*) tstate, &ctxt->uc_mcontext.gregs);
	float_state_to_mcontext((const x86_float_state32_t*) fstate, ctxt->uc_mcontext.fpregs);
#endif
}

void sigexc_handler(int linux_signum, struct linux_siginfo* info, struct linux_ucontext* ctxt)
{

	int status = __dserver_urgent_enter();

	if (status != 0) {
		__simple_printf("*** dserver_rpc_interrupt_enter failed with code %d ***\n", status);
		__simple_abort();
	}

	kern_printf("sigexc_handler(%d, %p, %p)\n", linux_signum, info, ctxt);

	// perf#30 DIAGNOSIS: A GUEST THAT DIES OF A SIGNAL MUST NAME IT. MEASURED: the default build compiles every
	// kern_printf() in this file to NOTHING (DEBUG_SIGEXC only), so the fatal path was invisible -- `basic 2`/`basic 3`
	// died with rc=139 and no line anywhere in the guest log said which signal arrived, on which thread, or from which
	// address. The port teardown that provokes it was then read as a transport deadlock for a long stretch.
	// One RAW, BOUNDED line per signal number per process: __simple_fprintf is a plain write syscall (safe in a raw
	// handler on sigexc_altstack) and the bound keeps a signal storm from turning the death into a log flood.
	if (linux_signum == LINUX_SIGSEGV || linux_signum == LINUX_SIGBUS || linux_signum == LINUX_SIGILL ||
	    linux_signum == LINUX_SIGABRT || linux_signum == LINUX_SIGFPE || linux_signum == LINUX_SIGTRAP ||
	    linux_signum == LINUX_SIGKILL || linux_signum == LINUX_SIGTERM) {
		static unsigned char reported_fatal[64];
		if (linux_signum >= 0 && linux_signum < 64 && !reported_fatal[linux_signum]) {
			reported_fatal[linux_signum] = 1;
			sigexc_report_map((unsigned long)(uintptr_t)info->si_addr, "sigexc-fault-map");
			sigexc_report_delivery(linux_signum, info, ctxt);
			stream_tag(2, "[sigexc-fatal sig=%d code=%d addr=%p pid=%d tid=%d]\n",
				linux_signum, info ? (int)info->si_code : -1,
				info ? (void*)(uintptr_t)info->si_addr : (void*)0,
				(int)LINUX_SYSCALL(__NR_getpid), (int)LINUX_SYSCALL(__NR_gettid));
		}
	}


	if (linux_signum == LINUX_SIGCONT)
		goto out;

	int bsd_signum = signum_linux_to_bsd(linux_signum);
	if (bsd_signum <= 0)
	{
		kern_printf("sigexc: Unmapped signal!\n");
		goto out;
	}

#ifdef __x86_64__
	kern_printf("sigexc: have RIP 0x%llx\n", ctxt->uc_mcontext.gregs.rip);
#endif

	thread_t thread = mach_thread_self();

	// perf#30 (directive section 20 / doc sections 87-88): sigprocess runs in a RAW signal handler (this
	// function is on sigexc_altstack) and needs a COMPLETION. The request is RESERVED before the interrupted
	// context is converted, so the conversion below writes DIRECTLY into the slot's own aligned frame bytes --
	// the server's execution therefore never points at a handler stack that has already returned, and a later
	// use of the same slot cannot borrow the same dead bytes. The handle then carries that page mapping, the
	// slot and the identity through commit, wait and release, so no phase can re-resolve a different mapping:
	// the page belongs to this process incarnation (the pure accessor refuses a page whose owner is another
	// process, so a fork child never publishes into its parent's page) and the loader keeps it mapped for the
	// life of the process. The completion is awaited to its ACTUAL terminal state (no bounded guess, no
	// abandonment), the returned frame is converted back, and only after that does this waiter release the
	// slot. The stack copy and the datagram survive ONLY for the pre-publication case, where nothing was
	// admitted.
	int ret = -1;
	int completed = 0;
	{
		struct dserver_urgent_request urgent = { 0 };
		int32_t urgentStatus = 0;
		uint64_t urgentSignal = 0;
		if (__dserver_plane_urgent_reserve(&urgent) == DSERVER_URGENT_TRANSPORT_OK) {
			uint64_t words[4];
			state_to_kernel(ctxt, urgent.frame->thread_state, urgent.frame->float_state);
			words[0] = (uint64_t)(uint32_t)bsd_signum | ((uint64_t)(uint32_t)linux_signum << 32);
			words[1] = (uint64_t)(uint32_t)info->si_pid | ((uint64_t)(uint32_t)info->si_code << 32);
			words[2] = (uint64_t)(uintptr_t)info->si_addr;
			words[3] = (uint64_t)DSERVER_URGENT_ARCH;
			if (__dserver_plane_urgent_commit(&urgent, DSERVER_PROCESS_CONTROL_OP_SIGPROCESS, words, 4) ==
			    DSERVER_URGENT_TRANSPORT_OK) {
				// ADMITTED. The wait has no failure answer by contract: it returns only once this request
				// reached its ACTUAL terminal state, and the handle's captured page and frame stay owned
				// until after the conversion below. Nothing here can fabricate a completion.
				__dserver_plane_urgent_wait(&urgent, &urgentStatus, &urgentSignal);
				// The frame is converted back BEFORE the release: the waiter owns the bytes until then.
				state_from_kernel(ctxt, urgent.frame->thread_state, urgent.frame->float_state);
				__dserver_plane_urgent_release(&urgent);
				completed = 1;
				ret = (int)urgentStatus;
				// The returned signal applies in FULL: 0 is a valid answer (drop the signal), not "unset".
				bsd_signum = (int)(uint32_t)urgentSignal;
			}
			// NOT_PUBLISHED: commit rolled this reservation back exactly once and nothing was admitted, so
			// the pre-publication route below still runs the operation exactly once.
		}
	}
	if (!completed) {
		// PRE-PUBLICATION: no request exists on any transport yet, so this is not a retry of an admitted
		// operation. This is the only path that needs a stack copy of the signal frame.
#if defined(__x86_64__)
		x86_thread_state64_t tstate;
		x86_float_state64_t fstate;
#elif defined(__i386__)
		x86_thread_state32_t tstate;
		x86_float_state32_t fstate;
#endif
		state_to_kernel(ctxt, &tstate, &fstate);
		ret = dserver_rpc_sigprocess(bsd_signum, linux_signum, info->si_pid, info->si_code,
			(uint64_t)(uintptr_t)info->si_addr, (uint64_t)(uintptr_t)&tstate,
			(uint64_t)(uintptr_t)&fstate, &bsd_signum);
		if (ret < 0) {
			__simple_printf("sigprocess failed internally while processing Linux signal %d: %d", linux_signum, ret);
			__simple_abort();
		}
		state_from_kernel(ctxt, &tstate, &fstate);
	} else if (ret < 0) {
		// A COMPLETED request may legitimately carry a negative operation status; that is not
		// NOT_PUBLISHED, and it keeps the original failure semantics of this handler.
		__simple_printf("sigprocess failed internally while processing Linux signal %d: %d", linux_signum, ret);
		__simple_abort();
	}

	if (!bsd_signum)
	{
		kern_printf("sigexc: drop signal\n");
		goto out;
	}

	linux_signum = signum_bsd_to_linux(bsd_signum);

	if (sig_handlers[linux_signum] != SIG_IGN)
	{
		if (sig_handlers[linux_signum])
		{
			kern_printf("sigexc: will forward signal to app handler (%p)\n", sig_handlers[linux_signum]);

			// Preserve the interrupted mask and add the translated application mask.
			linux_sigset_t set;
			sigset_bsd_to_linux(&sig_masks[linux_signum], &set);
			set |= ctxt->uc_sigmask;

			// Keep the current signal blocked, which is the default behavior
			if (!(sig_flags[linux_signum] & BSD_SA_NODEFER))
				set |= (1ull << (linux_signum-1));

			LINUX_SYSCALL(__NR_rt_sigprocmask, 2 /* LINUX_SIG_SETMASK */,
				&set, NULL, sizeof(linux_sigset_t));

			// DELIVERY PROBE AT THE FINAL DISPATCH. A probe at sigexc_handler's function entry printed only for
			// signal 15 while the host disposition for the fatal SIGSEGV was measured to be a handler 0x20 bytes
			// inside sigexc_handler -- so the entry a probe must occupy is the one every delivery path reaches,
			// this dispatch, not the prologue. Bounded, and it prints what the guest is being told to deliver.
			{
				static int emitted_deliver = 0;
				if (emitted_deliver < 24) {
					++emitted_deliver;
					stream_tag(2, "[sigexc-deliver linux_sig=%d si_code=%d]\n", linux_signum, (int)info->si_code);
				}
			}
			handler_linux_to_bsd(linux_signum, info, ctxt);
		}
		else
		{
			if (bsd_signum == SIGTSTP || bsd_signum == SIGSTOP)
			{
				kern_printf("sigexc: emulating SIGTSTP/SIGSTOP\n");
				LINUX_SYSCALL(__NR_kill, 0, LINUX_SIGSTOP);
			}
			else
			{
				kern_printf("sigexc: emulating default signal effects\n");
				stream_tag(2, "[sigexc-default sig=%d tid=%d]\n", linux_signum, (int)LINUX_SYSCALL(__NR_gettid));
				// Set handler to SIG_DFL
				struct linux_sigaction sa;
				sa.sa_sigaction = (linux_sig_handler*) NULL; // SIG_DFL
				sa.sa_mask = 0x7fffffff; // all other standard Unix signals should be blocked while the handler is run
				sa.sa_flags = LINUX_SA_RESTORER | LINUX_SA_SIGINFO | LINUX_SA_RESTART | LINUX_SA_ONSTACK;
				sa.sa_restorer = sig_restorer;

				LINUX_SYSCALL(__NR_rt_sigaction, linux_signum,
						&sa, NULL,
						sizeof(sa.sa_mask));

				// Resend signal to self. NOTE: kill(0, sig) targets the
				// CALLER'S ENTIRE PROCESS GROUP, not just this process, so a
				// fatal default signal (e.g. SIGSEGV from a crashing conftest)
				// would be broadcast to parent/sibling processes sharing the
				// pgid and kill them too (observed: gnulib's printf-OOM conftest
				// taking down its parent bash/configure with a spurious SI_USER
				// SIGSEGV; dar-gwn.1.5 / dar-gwn.6.4). macOS terminates only the
				// faulting process. Re-raise to THIS thread (raise() semantics)
				// via tgkill(pid, tid, sig) so only this process is affected.
				int self_pid = LINUX_SYSCALL(__NR_getpid);
				int self_tid = LINUX_SYSCALL(__NR_gettid);
				LINUX_SYSCALL(__NR_tgkill, self_pid, self_tid, linux_signum);
			}
		}
	}

	kern_printf("sigexc: handler (%d) returning\n", linux_signum);

out:
	status = __dserver_urgent_exit();

	if (status != 0) {
		__simple_printf("*** dserver_rpc_interrupt_exit failed with code %d ***\n", status);
		__simple_abort();
	}
}

#define DUMPREG(regname) kern_printf("sigexc:   " #regname ": 0x%llx\n", regs->regname);

#if defined(__x86_64__)
void mcontext_to_thread_state(const struct linux_gregset* regs, x86_thread_state64_t* s)
{
	s->__rax = regs->rax;
	s->__rbx = regs->rbx;
	s->__rcx = regs->rcx;
	s->__rdx = regs->rdx;
	s->__rdi = regs->rdi;
	s->__rsi = regs->rsi;
	s->__rbp = regs->rbp;
	s->__rsp = regs->rsp;
	s->__r8 = regs->r8;
	s->__r9 = regs->r9;
	s->__r10 = regs->r10;
	s->__r11 = regs->r11;
	s->__r12 = regs->r12;
	s->__r13 = regs->r13;
	s->__r14 = regs->r14;
	s->__r15 = regs->r15;
	s->__rip = regs->rip;
	s->__rflags = regs->efl;
	s->__cs = regs->cs;
	s->__fs = regs->fs;
	s->__gs = regs->gs;

	kern_printf("sigexc: saving to kernel:\n");
	DUMPREG(rip);
	DUMPREG(efl);
	DUMPREG(rax);
	DUMPREG(rbx);
	DUMPREG(rcx);
	DUMPREG(rdx);
	DUMPREG(rdi);
	DUMPREG(rsi);
	DUMPREG(rbp);
	DUMPREG(rsp);
}

void mcontext_to_float_state(const linux_fpregset_t fx, x86_float_state64_t* s)
{
	// fpregs is NULL on WSL1. See https://github.com/microsoft/WSL/issues/2555.
	if (fx == NULL)
	{
		memset(s, 0, sizeof(x86_float_state64_t));
		return;
	}

	kern_printf("sigexc: fcw out: 0x%x", fx->cwd);
	kern_printf("sigexc: xmm0 out: 0x%x", fx->_xmm[0].element[0]);
	*((uint16_t*)&s->__fpu_fcw) = fx->cwd;
	*((uint16_t*)&s->__fpu_fsw) = fx->swd;
	s->__fpu_ftw = fx->ftw;
	s->__fpu_fop = fx->fop;
	s->__fpu_ip = fx->rip;
	s->__fpu_cs = 0;
	s->__fpu_dp = fx->rdp;
	s->__fpu_ds = 0;
	s->__fpu_mxcsr = fx->mxcsr;
	s->__fpu_mxcsrmask = fx->mxcr_mask;

	memcpy(&s->__fpu_stmm0, fx->_st, 128);
	memcpy(&s->__fpu_xmm0, fx->_xmm, 256);
}

void thread_state_to_mcontext(const x86_thread_state64_t* s, struct linux_gregset* regs)
{
	regs->rax = s->__rax;
	regs->rbx = s->__rbx;
	regs->rcx = s->__rcx;
	regs->rdx = s->__rdx;
	regs->rdi = s->__rdi;
	regs->rsi = s->__rsi;
	regs->rbp = s->__rbp;
	regs->rsp = s->__rsp;
	regs->r8 = s->__r8;
	regs->r9 = s->__r9;
	regs->r10 = s->__r10;
	regs->r11 = s->__r11;
	regs->r12 = s->__r12;
	regs->r13 = s->__r13;
	regs->r14 = s->__r14;
	regs->r15 = s->__r15;
	regs->rip = s->__rip;
	regs->efl = s->__rflags;
	regs->cs = s->__cs;
	regs->fs = s->__fs;
	regs->gs = s->__gs;

	kern_printf("sigexc: restored from kernel:\n");
	DUMPREG(rip);
	DUMPREG(efl);
	DUMPREG(rax);
	DUMPREG(rbx);
	DUMPREG(rcx);
	DUMPREG(rdx);
	DUMPREG(rdi);
	DUMPREG(rsi);
	DUMPREG(rbp);
	DUMPREG(rsp);
}

void float_state_to_mcontext(const x86_float_state64_t* s, linux_fpregset_t fx)
{
	if (fx == NULL)
	{
		return;
	}

	fx->cwd = *((uint16_t*)&s->__fpu_fcw);
	fx->swd = *((uint16_t*)&s->__fpu_fsw);
	fx->ftw = s->__fpu_ftw;
	fx->fop = s->__fpu_fop;
	fx->rip = s->__fpu_ip;
	fx->rdp = s->__fpu_dp;
	fx->mxcsr = s->__fpu_mxcsr;
	fx->mxcr_mask = s->__fpu_mxcsrmask;

	memcpy(fx->_st, &s->__fpu_stmm0, 128);
	memcpy(fx->_xmm, &s->__fpu_xmm0, 256);
	kern_printf("sigexc: fcw in: 0x%x", fx->cwd);
	kern_printf("sigexc: xmm0 in: 0x%x", fx->_xmm[0].element[0]);
}

#elif defined(__i386__)
void mcontext_to_thread_state(const struct linux_gregset* regs, x86_thread_state32_t* s)
{
	s->__eax = regs->eax;
	s->__ebx = regs->ebx;
	s->__ecx = regs->ecx;
	s->__edx = regs->edx;
	s->__edi = regs->edi;
	s->__esi = regs->esi;
	s->__ebp = regs->ebp;
	s->__esp = regs->esp;
	s->__ss = regs->ss;
	s->__eflags = regs->efl;
	s->__eip = regs->eip;
	s->__cs = regs->cs;
	s->__ds = regs->ds;
	s->__es = regs->es;
	s->__fs = regs->fs;
	s->__gs = regs->gs;
}

void mcontext_to_float_state(const linux_fpregset_t fx, x86_float_state32_t* s)
{
	*((uint16_t*)&s->__fpu_fcw) = fx->cw;
	*((uint16_t*)&s->__fpu_fsw) = fx->sw;
	s->__fpu_ftw = fx->tag;
	s->__fpu_fop = 0;
	s->__fpu_ip = fx->ipoff;
	s->__fpu_cs = fx->cssel;
	s->__fpu_dp = fx->dataoff;
	s->__fpu_ds = fx->datasel;
	s->__fpu_mxcsr = fx->mxcsr;
	s->__fpu_mxcsrmask = 0;

	memcpy(&s->__fpu_stmm0, fx->_st, 128);
	memcpy(&s->__fpu_xmm0, fx->_xmm, 128);
	memset(((char*) &s->__fpu_xmm0) + 128, 0, 128);
}

void thread_state_to_mcontext(const x86_thread_state32_t* s, struct linux_gregset* regs)
{
	regs->eax = s->__eax;
	regs->ebx = s->__ebx;
	regs->ecx = s->__ecx;
	regs->edx = s->__edx;
	regs->edi = s->__edi;
	regs->esi = s->__esi;
	regs->ebp = s->__ebp;
	regs->esp = s->__esp;
	regs->ss = s->__ss;
	regs->efl = s->__eflags;
	regs->eip = s->__eip;
	regs->cs = s->__cs;
	regs->ds = s->__ds;
	regs->es = s->__es;
	regs->fs = s->__fs;
	regs->gs = s->__gs;
}

void float_state_to_mcontext(const x86_float_state32_t* s, linux_fpregset_t fx)
{
	fx->cw = *((uint16_t*)&s->__fpu_fcw);
	fx->sw = *((uint16_t*)&s->__fpu_fsw);
	fx->tag = s->__fpu_ftw;
	fx->ipoff = s->__fpu_ip;
	fx->cssel = s->__fpu_cs;
	fx->dataoff = s->__fpu_dp;
	fx->datasel = s->__fpu_ds;
	fx->mxcsr = s->__fpu_mxcsr;

	memcpy(fx->_st, &s->__fpu_stmm0, 128);
	memcpy(fx->_xmm, &s->__fpu_xmm0, 128);
}
#endif

void sigexc_thread_setup(void)
{
	struct bsd_stack newstack = {
		.ss_size = default_sigaltstack_size,
		.ss_flags = 0
	};

	void* mm = NULL;
#if SIGALTSTACK_GUARD
	mm = (void*) sys_mmap(NULL, newstack.ss_size + 4096, PROT_READ | PROT_WRITE,
			MAP_ANON | MAP_PRIVATE, -1, 0);
	long prot_ret = (long) sys_mprotect(mm, 4096, PROT_NONE);
	newstack.ss_sp = (char*)mm + 4096;
#else
	mm = (void*) sys_mmap(NULL, newstack.ss_size, PROT_READ | PROT_WRITE,
			MAP_ANON | MAP_PRIVATE, -1, 0);
	long prot_ret = 0;
	newstack.ss_sp = mm;
#endif
	long set_ret = (long) sys_sigaltstack(&newstack, NULL);

	/* THREAD-ALTSTACK PROBE (rung 2026-10-15). This is the ONLY per-thread altstack the process ever
	 * installs (bsdthread_register.c calls it from both thread entry points), and its mmap result was
	 * UNCHECKED -- a failed mmap would install ss_sp=0x1000/ss_size=48K, which sigaltstack() ACCEPTS and
	 * which makes every SA_ONSTACK delivery write its frame into an unmapped page. So print the mmap
	 * result, the install result, and the readback the thread itself performs. Bounded per process. */
	{
		static int emitted_tstack = 0;
		if (emitted_tstack < 40) {
			++emitted_tstack;
			struct bsd_stack cur;
			cur.ss_sp = NULL; cur.ss_size = 0; cur.ss_flags = -1;
			long rb_ret = sys_sigaltstack(NULL, &cur);
			stream_tag(2,
				"[sigexc-tstack seq=%d tid=%d mmap=%p size=%lu prot_ret=%ld set_ret=%ld ss_sp=%p rb_ret=%ld rb_sp=%p rb_size=%lu rb_flags=%d]\n",
				emitted_tstack, (int)LINUX_SYSCALL(__NR_gettid), mm,
				(unsigned long)(newstack.ss_size + 4096), prot_ret, set_ret,
				newstack.ss_sp, rb_ret, cur.ss_sp, (unsigned long)cur.ss_size, cur.ss_flags);
		}
	}

	if (set_ret < 0) {
		/* A thread with NO alternate stack is a thread whose SA_ONSTACK deliveries the kernel cannot
		 * place on a stack of our choosing. That is a real (if degraded) condition, not a silent one. */
		static int emitted_tstack_fail = 0;
		if (emitted_tstack_fail < 8) {
			++emitted_tstack_fail;
			stream_tag(2, "[sigexc-tstack-FAIL tid=%d set_ret=%ld ss_sp=%p]\n",
				(int)LINUX_SYSCALL(__NR_gettid), set_ret, newstack.ss_sp);
		}
	}
}

void sigexc_thread_exit(void)
{
	struct bsd_stack oldstack;
	sys_sigaltstack(NULL, &oldstack);

#if SIGALTSTACK_GUARD
	sys_munmap((char*)oldstack.ss_sp - 4096, oldstack.ss_size + 4096);
#else
	sys_munmap(oldstack.ss_sp, oldstack.ss_size);
#endif
}
