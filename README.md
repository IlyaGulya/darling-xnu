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

Each workqueue upcall also restores the stack pointer to the 16-byte-aligned
pthread allocation top, matching the vendored libpthread kernel's
`workq_set_register_state`. The third entry argument remains the stack's low
address. Reusing a worker must discard its previous return/park frames rather
than accumulating them until a normal consumer reaches the guard page.
The i386 trampoline loads its entry pointer from the old frame before replacing
the frame/stack pointers, preserving all six argument registers without a
seventh PIC-addressing register or an operand relative to the discarded stack.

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

Path resolution's native stat producer must match its buffer layout:
`struct linux_stat` is Linux `stat64` on i386, so native component and
case-corrected symlink inspection use `lstat64`, not legacy `lstat`.
The x86_64 native `lstat` layout remains unchanged. Union directory callbacks
return native errors unchanged; only successful inspection yields a directory
or non-directory classification. Public Darwin wrappers translate the raw
negative error separately into `-1` and thread-local `errno`.

An upper-visible directory with no runtime-lower counterpart is removed by
native `rmdir` under exclusive namespace admission, without a preliminary
staging rename. A prefix's overlay may reject inherited-directory rename with
`EXDEV` while supporting empty-directory removal and ordinary `mv` fallback.
Retained-parent and inode checks precede removal; descriptor detachment is
published only after native success. Runtime-lower names retain the reversible
staging and whiteout protocol.

## Native mount metadata

Filesystem-stat and file-handle emulation reads Linux `/proc/self/mounts` and
`/proc/self/mountinfo` with native `openat(O_RDONLY | O_CLOEXEC)` and native
`close`. These internal descriptors never acquire guest union admission or
enter guest fd binding state. Opening kernel metadata through guest `sys_open`
can otherwise deadlock a filesystem daemon's `statfs` callback against the
exclusive admission held by the guest create it is servicing.

Guest pathname resolution, native filesystem-stat calls and ordinary union
create/publication/rollback and fork ordering are unchanged. `getfsstat` decodes
Linux procfs mount-field escapes, then reverses native mount paths into guest
paths without re-entering union admission. In particular, a mounted volume's
name is usable by guest filesystem APIs, not a private backing-prefix path.
Native metadata-open errors are translated to Darwin errors; absence of a
guest procfs bind is not absence of the native Linux mount table.

`statfs` also reverse-translates its selected native mount name. Callers may
use that result directly as a guest path, including the host-escape volume
root; a native `/` is not confused with the guest's own root.

File identity attributes use Linux `statx` inode and reported birth time,
never ctime substituted for creation time. Block-volume UUIDs come from the
actual root-owned udev filesystem metadata. Missing filesystem capabilities
remain unsupported, not random or pathname-derived identities.

`fsgetpath` detects distinct native filesystems sharing the requested fsid
before searching and returns `ENOTSUP` for that ambiguity. Same-device mount
aliases are searched without crossing child mounts or following symlinks.
A candidate pathname must resolve through the guest namespace to the same
native device and inode; incomplete traversal remains an error.

The x86_64 guest fixture
`darling/src/libsystem_kernel/tests/statfs_namespace_guest.c` requires an
isolated E-UNION prefix and `DARLING_PREFIX` set to its native absolute path.
It forks before locking the actual namespace inode, then requires separate
children's real `statfs`, `fstatfs`, and `getfsstat` calls to complete while the
parent retains EX. A bounded native poll rejects completion after unlock;
cleanup releases EX and reaps the child even on failure. Successful queries
must retain nonempty mount fields/counts, and ordinary missing-path and bad-fd
errors are checked after unlock. This is runtime evidence only when executed
against the selected installed image; the complete cold readonly mounted-
filesystem consumer remains necessary to prove its own `O_CREAT`/`EROFS` result.

## Memory advice capability contract

The Linux-backed `madvise` implementation dispatches the implemented Darwin
advice values `MADV_NORMAL`, `MADV_RANDOM`, `MADV_SEQUENTIAL`, `MADV_WILLNEED`
and `MADV_DONTNEED` to their Linux equivalents. Other advice values, including
unimplemented BSD-specific operations and unknown or negative values, return
`EINVAL`; they must not report successful operations that did not occur.

In particular, `MADV_ZERO` (11 in newer Darwin SDKs) is not implemented.
Success would promise zeroed storage, which allocators can subsequently reuse
without explicitly clearing it. Apple XNU `xnu-12377.1.9` routes it through
`VM_BEHAVIOR_ZERO` with writable/non-executable/non-JIT and mapping/object
preflight checks. Neither the vendored XNU nor the checked Darling upstream
and sibling implementations supply that behavior. A no-op or unchecked
`memset` is not a substitute.

Compile and run
`darling/src/libsystem_kernel/tests/madvise_advice_guest.c` inside the selected
Darling image. Its oracle checks dirty private anonymous memory: zero advice
must either actually zero the selected bytes or fail honestly without changing
them; unknown advice must fail; implemented advice remains usable; neighbouring
private writes survive. This fixture is a runtime oracle only when executed
against the selected installed image, not when merely compiled or inspected.

## i386 ring bootstrap

The shared ring control block uses the same wire offsets on i386 and x86_64.
Its opcode-set hash is at byte 40; explicit padding, not native `uint64_t`
alignment, preserves that contract for 32-bit clients.

Anonymous lane-catalog pages use Linux `mmap2` where provided. On i386,
`old_mmap` takes an argument-block pointer rather than six register arguments.
Management-plane requests identify i386 with architecture value 1, including
native 32-bit loaders and 32-bit guests hosted by the 64-bit loader.

Loader reattachment may reuse a canonical process doorbell already delivered
by the FD courier. An accepted attach need not carry a fresh descriptor; the
loader must resolve the existing owned descriptor and reject only a genuinely
missing doorbell.

The descriptor courier uses the native Linux ancillary ABI on each architecture.
`LINUX_CMSG_LEN` and `LINUX_CMSG_SPACE` describe exactly one `SCM_RIGHTS`
descriptor: length/space are 16/16 bytes on i386 and 20/24 bytes on x86_64.
The packed courier envelope is unchanged. Descriptor-count admission and
transport failures remain enforced; a malformed bundle cannot fall back to a
successful retired RPC socket.

## i386 native syscall entry

BSD, Mach and machdep dispatchers align the outgoing C-call stack to 16 bytes
without changing the guest's cdecl argument order. Their saved frame restores
the exact incoming stack and frame pointers while retaining the `EAX`/`EDX`
return value and the ABI-preserved registers. Unknown-call handlers obey the
same alignment rule. Workqueue upcall-stack restoration is a separate contract.
