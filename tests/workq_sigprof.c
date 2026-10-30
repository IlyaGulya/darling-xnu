#include <pthread.h>
#include <stdbool.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/time.h>
#include <mach/mach_time.h>
#include <dispatch/dispatch.h>

#include <darwintest.h>


static void
workq_count_completion(void *context)
{
	__atomic_fetch_add((unsigned int *)context, 1, __ATOMIC_RELAXED);
}

T_DECL(workq_retirement_reuse, "dispatch work completes before and after idle worker retirement")
{
	dispatch_queue_t queue = dispatch_get_global_queue(0, 0);
	dispatch_group_t group = dispatch_group_create();
	unsigned int completed = 0;
	for (unsigned int phase = 0; phase < 3; ++phase) {
		// Exercise reuse first, then submission after Darling's 15-second park expiry.
		if (phase == 2) {
			sleep(16);
		}
		for (unsigned int item = 0; item < 128; ++item) {
			dispatch_group_async_f(group, queue, &completed, workq_count_completion);
		}
		long result = dispatch_group_wait(group,
				dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC));
		T_ASSERT_EQ(result, 0L, "phase %u finishes all submitted work", phase);
		T_ASSERT_EQ(__atomic_load_n(&completed, __ATOMIC_RELAXED),
				(phase + 1) * 128, "phase %u completes every item exactly once", phase);
	}
	dispatch_release(group);
}
#if !defined(__arm__)

T_GLOBAL_META(T_META_RUN_CONCURRENTLY(true));

static pthread_t workq_thread;
static bool signal_received;

static void
signal_handler(int sig __unused, siginfo_t *b __unused, void* unused __unused)
{
	if (pthread_self() == workq_thread) {
		signal_received = true;
	}
}

static void
workq_block(void *unused __unused)
{
	workq_thread = pthread_self();

	/*
	 *  sigset_t set;
	 *  sigemptyset(&set);
	 *  sigaddset(&set, SIGPROF);
	 *  pthread_sigmask(SIG_UNBLOCK, &set, NULL);
	 */

	uint64_t spin_start = mach_absolute_time();
	while (mach_absolute_time() - spin_start < 30 * NSEC_PER_SEC) {
		if (signal_received) {
			T_PASS("Got SIGPROF!");
			T_END;
		}
	}
}

T_DECL(workq_sigprof, "test that workqueue threads can receive sigprof")
{
	struct sigaction sa = {
		.sa_sigaction = signal_handler
	};
	sigfillset(&sa.sa_mask);
	T_ASSERT_POSIX_ZERO(sigaction(SIGPROF, &sa, NULL), NULL);

	dispatch_queue_t q = dispatch_get_global_queue(0, 0);
	dispatch_async_f(q, NULL, workq_block);

	struct itimerval timerval = {
		.it_interval = {.tv_usec = 10000},
		.it_value = {.tv_usec = 10000}
	};
	T_ASSERT_POSIX_ZERO(setitimer(ITIMER_PROF, &timerval, NULL), NULL);

	dispatch_main();
}

#else //!defined(__arm__)

T_DECL(workq_sigprof, "test that workqueue threads can receive sigprof")
{
	T_EXPECTFAIL;
	T_FAIL("<rdar://problem/25864196> setitimer/sigprof not supported on 32bit arm platforms");
}

#endif //!defined(__arm__)
