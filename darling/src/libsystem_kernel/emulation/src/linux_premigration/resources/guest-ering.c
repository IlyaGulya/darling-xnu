/*
 * The guest-side event ring. See guest-ering.h for why it exists and what it deliberately is not.
 *
 * The slot layout is the SERVER's, word for word: seq, tag, a, b, c, d. One atomic reservation per event, then
 * PLAIN stores -- so a torn record is possible under concurrency and is accepted, because dropping a diagnostic
 * event must never block the path it observes.
 *
 * `tag` holds the ADDRESS of the caller's tag string rather than an interned id. Every call site passes a string
 * literal, so the pointer stays valid for the life of the process and the dump can print the NAME directly: a
 * reader then never maps a number back to a meaning, and an unrecognized tag stays visible. This is why the dump's
 * text form is the server's, even though the two sides number their tags differently -- the reader only ever sees
 * the resolved name.
 */

#include "linux_premigration/resources/guest-ering.h"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
	unsigned long long seq;
	unsigned long long tag;
	unsigned long long a;
	unsigned long long b;
	unsigned long long c;
	unsigned long long d;
} darling_guest_ering_record_t;

static darling_guest_ering_record_t darling_guest_ering[DARLING_GUEST_ERING_CAP];
static volatile unsigned long long darling_guest_ering_reserved = 0;

void darling_guest_ering_record(const char *tag, uint64_t a, uint64_t b, uint64_t c)
{
	/* One reservation, then plain stores: the ordering that makes this lock-free is the same one the server
	 * ring uses, and the same one that makes a torn record possible. */
	unsigned long long seq = __atomic_fetch_add(&darling_guest_ering_reserved, 1, __ATOMIC_RELAXED);
	darling_guest_ering_record_t *r = &darling_guest_ering[seq & (DARLING_GUEST_ERING_CAP - 1)];

	r->seq = seq;
	r->tag = (unsigned long long)(uintptr_t)tag;
	r->a = a;
	r->b = b;
	r->c = c;
	r->d = 0;
}

/* Write the ring in the SAME text form the server's dump uses, so `dwdiag ring` reads a guest dump and a server
 * dump with one reader and the same arithmetic (a record whose seq no longer matches is reported by omission). */
static void darling_guest_ering_write_dump(void)
{
	/* The DECISION lives here, not in the instrument: this runs at process exit, where a libc call is ordinary,
	 * while the instrument path may run before the runtime exists. */
	const char *value = getenv("DARLING_GUEST_ERING");
	if (value == NULL || value[0] == '\0' || (value[0] == '0' && value[1] == '\0')) {
		return;
	}
	unsigned long long reserved = __atomic_load_n(&darling_guest_ering_reserved, __ATOMIC_ACQUIRE);
	unsigned long long count = reserved < (unsigned long long)DARLING_GUEST_ERING_CAP
	    ? reserved
	    : (unsigned long long)DARLING_GUEST_ERING_CAP;
	char line[192];
	int n = 0;
	/* One buffer per line and a plain write: the dump runs OFF the measured path (at exit), so it may spend a
	 * syscall per line -- what it must not do is spend one per EVENT, which is what it replaces. */
	n += __builtin_snprintf(line + n, sizeof(line) - (size_t)n,
	    "dtape.ering dump events=%llu shown=%llu guest=1\n", reserved, count);
	if (n > 0) {
		(void)!write(2, line, (size_t)n);
	}
	for (unsigned long long i = reserved - count; i < reserved; ++i) {
		darling_guest_ering_record_t *r = &darling_guest_ering[i & (DARLING_GUEST_ERING_CAP - 1)];
		if (r->seq != i) {
			/* Overwritten or read while being written: reported by omission, never guessed. */
			continue;
		}
		const char *name = (const char *)(uintptr_t)r->tag;
		n = __builtin_snprintf(line, sizeof(line),
		    "dtape.ering seq=%llu tag=%s a=0x%llx b=0x%llx c=0x%llx d=0x%llx\n",
		    r->seq, name != NULL ? name : "?", r->a, r->b, r->c, r->d);
		if (n > 0) {
			(void)!write(2, line, (size_t)n);
		}
	}
}

void darling_guest_ering_dump(int fd)
{
	(void)fd;
	darling_guest_ering_write_dump();
}
