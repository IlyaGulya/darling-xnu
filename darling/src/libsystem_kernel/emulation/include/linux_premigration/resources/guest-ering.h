/*
 * A guest-side event ring, so a guest instrument can record WITHOUT a syscall on the path it measures.
 *
 * WHY THIS EXISTS. The guest instruments used `__simple_fprintf(2, ...)`: one write syscall per event, into the
 * same descriptor as the measured output. That is exactly what an in-path instrument must not do -- it perturbs
 * the path it observes and its lines cannot be told from the program's own output. The server side already has
 * this ring (`dtape_test_ring_record` in duct-tape); this is the guest half the bead asks for.
 *
 * THE SCHEMA IS DELIBERATELY THE SERVER'S, word for word: one slot is (seq, tag, a, b, c, d), reserved with a
 * single atomic RMW and then filled with PLAIN stores. Two consequences are on purpose:
 *   * `dwdiag ring` decodes a guest dump and a server dump with the SAME reader and the same arithmetic -- a
 *     torn record and an overwritten slot are reported the same way on both sides;
 *   * a torn record stays possible under concurrency, which is accepted: dropping a diagnostic event must never
 *     block, and the dump reports what it could not read back instead of guessing it.
 *
 * WHAT IT IS NOT. It is not shared memory: this ring lives in the guest's own address space. Making the two sides
 * share ONE ring needs the transport's ABI block extended (magic/abi_version/slot geometry/total_size are all
 * validated on attach), so that is a separate, versioned change -- not something to slip in beside this one.
 *
 * DUMPING. Off unless the environment asks, and then ONCE at process exit: a dump writes, so it belongs off the
 * measured path, and a run that did not ask must behave exactly as before.
 */

#ifndef _DARLING_GUEST_ERING_H_
#define _DARLING_GUEST_ERING_H_

#include <stdint.h>

/* 2048 slots, like the server's ring: enough for the instrument volumes this replaces (a compiler run produced
 * thousands of `[pc-*]` lines) while staying small enough to be a static array. */
#define DARLING_GUEST_ERING_CAP 2048u

/* Record one event. `tag` is an interned STRING, not a number: the dump prints names, so a reader never has to
 * map a number back to a meaning, and an unknown tag stays visible instead of becoming `?`. */
void darling_guest_ering_record(const char *tag, uint64_t a, uint64_t b, uint64_t c);

/* Write the whole ring to `fd` in the same text form the server's dump uses, so `dwdiag ring` reads both. */
void darling_guest_ering_dump(int fd);

#endif /* _DARLING_GUEST_ERING_H_ */
