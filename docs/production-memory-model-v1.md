# Production Memory Model v1

## Safety Target

- Safe-by-default semantics are mandatory for production run/test/build pipelines within the shipped safe-language surface and documented verifier rule scope.
- Unsafe behavior is allowed only through first-class unsafe islands/functions.
- Production policy target is enforceable high-assurance default safety with no unsound default fallback path.
- The implementation intentionally does not claim full theorem-proved equivalence to Rust’s borrow checker.

## Ownership

- Heap values are single-owner by default.
- Ownership transfers on assignment, return, and on argument passing only when the callee contract/body proves consumption of the owned value.
- Ownership consumption APIs: `free(...)`, `close(...)`.
- `alloc(...)` / `free(...)` remain part of safe code when the compiler can still track ownership, provenance, and cleanup.
- Use-after-move and double-consume are verifier errors.

## Explicit Native Allocation

- `alloc(size: usize)` returns a uniquely owned `*mut u8` aligned for native scalar types and at least 16 bytes for phase-1 SIMD.
- `mem.alloc_zeroed(size: usize)` returns an owned zero-filled block.
- `mem.alloc_aligned(size: usize, alignment: usize)` returns an owned block with the requested power-of-two alignment. Alignment must be at least the native pointer size.
- Allocation failure, invalid alignment, arithmetic overflow, and a frozen explicit-allocation phase return a null pointer. Use `mem.is_null(ptr)` to observe failure without transferring ownership. `free(null)` is valid.
- Pair every successful owner with `free(ptr)` or `defer free(ptr)`. The verifier tracks the new allocation entry points just like `alloc`.
- `free` requires the original base pointer of a live FZY allocation. Foreign allocations require their provider's deallocator. Interior, stale, and foreign pointers fail closed in the native runtime.
- `mem.freeze()` and `mem.unfreeze()` synchronize a process-wide gate for explicit native allocations. Freeing existing allocations remains permitted while frozen. `mem.is_frozen()` reports the gate state. Strict compilation also rejects allocating calls along frozen control-flow paths.
- `mem.live_bytes()`, `mem.peak_bytes()`, and `mem.live_allocations()` report explicit allocation payload bytes/counts under the same native lock. Zero-size allocations have a non-null, independently freeable address and contribute zero payload bytes.
- Payload counters exclude registry/header overhead, allocator rounding, runtime containers, intern tables, GPU allocations, and foreign-library allocations. These APIs do not establish a bound on total heap or process resident memory. Physical FzBounds enforcement must include those separate owners and their backing reservations.
- Deterministic test execution models the explicit ownership/counter/freeze contract with deterministic addresses; the native backend regression exercises real allocation, zeroing, alignment, SIMD pointer access, and concurrent allocation/free.

## Physically Backed Regions And Arenas

- `mem.region_open(name, capacity, started_ms)` and `mem.arena_open(capacity)` reserve independent backing of exactly `capacity` bytes from the managed heap, plus allocator and pool metadata. Invalid/non-positive capacity, explicit allocation freeze, and physical heap exhaustion return handle `0`.
- `RegionHandle` and `ArenaHandle` are non-copyable, owned, linear, closable, non-send-safe, and non-async-stable. Every nonzero handle must be consumed exactly once by its matching close operation; close of `0` is valid.
- Allocation is a checked, 16-byte-aligned bump operation. It returns an offset or `-1`; failure increments the pool overflow counter and leaves the used extent unchanged. Capacity includes alignment padding and cannot be exceeded.
- FzBounds exposes allocation results as `MemorySlice { offset, len, generation, valid }`. A slice is non-owning and cannot access memory without its live originating handle. Read/write validates handle kind, generation, offset, length, index, and byte value before touching storage.
- Arena reset zeroes its used prefix, advances generation, invalidates prior slices, and reuses the existing backing from offset zero. Region backing has no reset. Close removes the pool from the synchronized registry, zeroes its used prefix, and returns backing and metadata to the managed allocator.
- Pool backing is charged to `mem.heap_*` physical metrics, not the explicit-payload-only `mem.live_bytes()` counters. The deterministic evaluator models capacity, alignment, exhaustion, generation invalidation, zeroing, and reuse but does not claim physical host allocation.

## Borrowing And Aliasing

- Borrowed references are non-owning.
- Mutable references are exclusive.
- Shared references are read-only.
- Mutable borrows across async suspension points are rejected.
- Partial move from owned aggregates is rejected in v1 baseline.

## Provenance

- Pointer values created by `alloc(...)` are treated as unique provenance roots.
- `free(...)` consumes pointer provenance and invalidates further uses.
- Pointer parameters at FFI boundaries must carry ownership tags via parameter name suffix:
  - `_owned`
  - `_borrowed`
  - `_out`

## Drop And Cleanup

- Deterministic drop model is LIFO via lexical `defer` registration.
- `defer` is a runtime semantic guarantee, not just a verifier hint.
- `defer` runs on lexical scope fallthrough, `return`, `break`, `continue`, and inside `unsafe { ... }` bodies.
- Linear/resource values must be consumed exactly once.
- Missing cleanup is a verifier error under production memory safety.

## Panic And Unwind

- Panic must not cross C ABI boundaries.
- `#[ffi_panic(abort|error)]` is required on exported `pubext c fn` functions.

## Atomics And Ordering

- Supported ordering model: Relaxed, Acquire, Release, AcqRel, SeqCst.
- Deterministic scheduler does not weaken ordering semantics.

## Concurrency And Send/Sync-Class Rules

- Thread-capable functions (async or thread-required) must not expose mutable pointer/reference parameters without Send/Sync-safe wrapping.
- Returning borrowed references from thread-capable boundaries is rejected.

## FFI Boundary Rules

- Only FFI-stable types are accepted.
- The stable aggregate marker is exactly `#[repr(C)]`; similarly named or combined repr components are not C ABI contracts.
- `repr(C)` struct fields are limited to the shipped fixed-width scalar and raw-pointer field contract, with checked layout arithmetic. Nested by-value aggregates, void/callback fields, and unsupported scalar widths fail closed.
- Raw pointers nested in supported `repr(C)` structs are discovered structurally and require `ext unsafe c fn` imports. Field-level ownership-transfer metadata remains part of the unfinished raw-pointer boundary audit.
- `repr(C)` enums are fieldless C-style enums; tuple and named payload variants are rejected consistently by verification, audit, headers, and native export generation.
- Callback parameters require explicit context parameter (`*_ctx` or `*_context`) for lifetime anchoring.

## Unsafe Islands

- Unsafe surface:
  - `unsafe fn ...`
  - `unsafe { ... }`
  - compiler-generated unsafe contracts/docs:
    - `reason`, `invariant`, `owner`, `scope`, `risk_class`, `proof_ref`
- Compiler-generated unsafe contracts/docs are structural audit artifacts by default; stronger safety assurance requires linked proof artifacts that survive strict validation.
- `unsafe` is reserved for operations the compiler cannot fully justify, not for every explicit heap allocation.
- Raw pointer dereference, pointer arithmetic, aliasing hazards, and unsafe FFI mutation stay inside `unsafe`.
- Calls to unsafe functions/imports must be inside unsafe context.
- Contract enforcement is profile-driven through `[unsafe]` policy in `fozzy.toml`.

## Production Gates

Mandatory for memory safety releases:

- `fz doctor --deep --scenario tests/compiler_verify_thread_boundary.pass.fozzy.json --runs 5 --seed <seed> --json`
- `fz doctor --deep --scenario tests/compiler_verify_memory_surface.pass.fozzy.json --runs 5 --seed <seed> --json`
- `fz test --det --strict-verify tests/compiler_verify_thread_boundary.pass.fozzy.json tests/compiler_verify_memory_surface.pass.fozzy.json --json`
- `fz run tests/compiler_verify_memory_surface.pass.fozzy.json --det --record <trace.fozzy> --json`
- `fz trace verify <trace.fozzy> --strict --json`
- `fz replay <trace.fozzy> --json`
- `fz ci <trace.fozzy> --json`
- host-backed parity run for the compiler memory-surface scenario
- unsafe budget gate (strict mode enforces missing/invalid metadata = 0 and unsafe-context violations = 0)

## Native managed-heap bounds

The native allocator owns page-granular mappings and charges mapped capacity, block headers, alignment and free pool storage. Ordinary runtime allocations and explicit owned payloads use the same synchronized allocator. Coalescing and segregated free lists allow reuse without additional mappings. Heap reservation touches pages before exposure. `mem.heap_set_limit`, `mem.heap_reserve`, `mem.heap_require_limit`, and the checked i32 budget bridge expose control; `mem.heap_*_bytes` exposes allocation-free metrics. A limit below existing mapped storage is rejected. Internal allocation exhaustion fails closed; explicit allocation requests return null.

This is a managed-heap contract, separate from process RSS, static data, stacks, foreign provider allocations, GPU memory, and kernel resources. `mem.live_bytes` continues to count explicit requested payload bytes; it must not be used as total heap accounting. Interpreted tests report no native heap and reject physical measurement/control operations rather than invent native measurements.

## Fixed-array indexing

Native fixed-array element access checks the original integer index before address calculation. Negative indices, indices at or above the length, and accesses to zero-length arrays trap. The guard uses the full 64-bit index; converting a large index to i32 cannot bypass it. This applies to indexed reads and writes through both LLVM and Cranelift, including fixed-array parameters. Bounds-check elimination requires actual local range evidence; a counter-reset pattern elsewhere in a function does not supply that evidence.

Supported native literal, returned, grouped, and conditional array expressions retain their storage in the caller while the index is evaluated and checked. The base evaluates once before the index, and only the selected conditional branch evaluates. Caller storage also covers returned SIMD arrays; their element stride/alignment follows the actual vector width. Unsupported native array representations produce a lowering error rather than an invented indexed value.

For supported scalar and SIMD fixed arrays, value bindings and assignments snapshot the contents rather than alias the source's mutable storage. Saved return values are captured before deferred cleanup. Explicit lifetime-qualified references retain borrowing semantics and point to the source storage. Indexed mutation requires a mutable array binding; an immutable array parameter can be copied into a `let mut` local before mutation. Ordinary FZY array arguments have value semantics, while explicit C pointer/borrow contracts remain separate.

Borrow liveness applies to calls wherever they execute inside an evaluated expression, not only to standalone call statements. A consuming call nested in a binding, condition, return, match arm, or other evaluated expression cannot consume an owner while a later reference to that owner remains live. The same traversal recognizes nested shared and mutable reference parameters, so expression shape cannot bypass alias-exclusivity checks. Closure bodies and deferred expressions are analyzed at their execution boundary rather than when their values are created or registered.

Deferred actions execute in reverse registration order. Borrow analysis retains references used by registered defers and rejects an owner-consuming defer that would run before an earlier registered defer accesses the owner through either a named reference or a direct borrowed call. Registering owner cleanup first and the deferred borrow use second remains valid: LIFO execution uses the borrow before releasing its owner.

Mutable references require mutable owner storage. An implicit `&mut T` borrow from a local or global value is accepted only when the root binding was declared with `let mut` (or as a mutable static). This applies through grouped expressions, fields, indexes, annotated bindings, call arguments, returned match arms, and indexed reference storage. Shared `&T` borrows remain valid from immutable bindings. Reborrowing an existing `&mut T` does not require the reference binding itself to be mutable because the referent's exclusivity is carried by its type and the borrow checker.
