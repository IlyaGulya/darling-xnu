# darling-xnu

## Upstream URL

https://github.com/apple-oss-distributions/xnu/tree/xnu-7195.141.2

## Updating Source

When updating the source code, make sure to refer to the [`Updating Sources`](https://docs.darlinghq.org/contributing/updating-sources/index.html#updating-sources) section from the Darling Docs website. Additional details (if any) can be found in [`darling/notes/UPDATE_SOURCE.md`](darling/notes/UPDATE_SOURCE.md).

## Darling workqueue synchronization

Workqueue admission and kevent completion use a nonnegative atomic token count.
Posting a token must never overwrite a concurrent acquisition; finite waits retain
one monotonic deadline across interrupted or spurious futex wakes. Parked-worker
claims are serialized with list removal, independently of the wake token, so a
timeout cannot retire a worker already assigned new work.

The `workq_retirement_reuse` case in `tests/workq_sigprof.c` checks consumer-visible
dispatch completion and exact item counts across reuse and idle retirement. It is
a guest runtime smoke test, not a deterministic reproducer of every race schedule.

## Pathname bounds

Both `fstatat` inode layouts bound pathname length before copying into the
vchroot expansion buffer. A pathname that cannot fit with its terminating NUL
returns `ENAMETOOLONG`; it never truncates the pathname or overwrites the
stack. Ordinary paths, missing files and the existing descriptor/flag semantics
retain their normal behavior. This also lets pathname-probing consumers reject
oversized non-path input without preventing their subsequent content parser.