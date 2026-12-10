# Remaining compiler production work

This is the authoritative work-left ledger for the active compiler-hardening goal. It records only unfinished or not-yet-qualified work. Completed batches and their evidence live in `COMPILER-HARDENING.md`.

Scope decisions already made:

- Formal Rocq/Iris proofs are not required for this goal. The required bar is executable soundness, negative tests, backend parity, deterministic traces, host-backed tests, and reproducible portability checks.
- Project and file naming conventions may remain as optional, useful guidance. They must not be required by compiler, tooling, templates, or validation.
- Production support requires clean target adapters for Linux and macOS on ARM64 and x86_64. Target-specific SIMD and toolchain behavior must stay behind those adapters.
- GitHub Actions CI/CD is intentionally absent. Portability and release qualification must remain reproducible through the local Fozzy/Cargo harness and explicit release evidence rather than repository workflows.

## P0: Memory accounting and safety

- [x] Bound telemetry, trace, intern, and diagnostic retention so long-running processes cannot grow outside the managed-memory contract.
  - [x] Bound scenario, fuzz, and distributed-exploration diagnostic event traces by configurable event-count and serialized-byte budgets; retain a deterministic tail and record machine-readable loss accounting in trace files and findings.
  - [x] Bound replay-critical scenario and distributed-exploration decision logs with configurable fail-closed count/byte budgets; incomplete traces are marked, rejected by strict verification, and refused by replay rather than silently truncated.
  - [x] Bound deterministic-executor task traces by configurable event-count and retained-payload budgets; retain a deterministic tail and expose explicit eviction/rejection accounting with saturation soak coverage.
  - [x] Bound observability cardinality and retained payload bytes with explicit saturation/loss accounting and soak coverage for logs, metrics, spans, and baggage.
  - [x] Bound compiler/runtime intern tables with explicit saturation/loss accounting and long-lived unique-value soak coverage.
    - [x] Bound the shared native-runtime string interner with configurable entry/payload ceilings, fail-closed admission, allocation-free saturation counters, and entry/byte-limit soak coverage; duplicate IDs remain stable after saturation on both native backends.
    - [x] Bound long-lived compiler process caches by configurable entry/estimated-payload budgets with deterministic insertion-order eviction, public retention snapshots, and 10,000-entry saturation coverage.
  - [x] Bound accumulated diagnostics with configurable count/estimated-payload ceilings, root-cause-prefix retention, post-enrichment remeasurement, explicit machine-readable loss accounting, and 10,000-failure soak coverage across parser, verifier, and driver paths.
- [ ] Define and enforce memory contracts for capability providers, worker/thread stacks, foreign calls, GPU allocations, static storage, and other resources outside the managed heap. Reports must distinguish each resource class and must never imply that managed-heap limits equal RSS limits.
- [ ] Complete checked-arithmetic and ownership auditing across every runtime allocation, growth, resize, serialization, collection, string, channel, task, HTTP/RPC/SSE, and GPU path.
- [ ] Finish the manual-memory surface end to end: allocation families, alignment, zeroing, resizing, ownership transfer, free, null/failure behavior, provenance, double-free/use-after-free prevention, freeze interaction, unsafe boundaries, diagnostics, and both-backend ABI parity.
- [ ] Complete the executable memory-soundness audit for moves/copies, aliases, borrows, projections, dereferences, raw pointers, slices, fixed arrays, structs/enums/tuples, collections, closures, async suspension, defer/drop, thread crossings, FFI, RPC/SSE, GPU boundaries, and manual allocation.
- [ ] Add systematic negative regressions for remaining SSE/GPU/raw-pointer escape carriers and optimizer-sensitive ABI cases, plus invalid transfers, double drops, use after move/free, mutable-alias conflicts, suspension lifetime violations, and ABI lifetime mismatches.
- [ ] Finish fixed-array and aggregate semantics beyond the current scalar/SIMD snapshot batch: contextual element typing, checked layout arithmetic, computed struct/array fields, nested aggregates, compound lvalues, non-copy values, slices, collections, and all escape/lifetime paths.

## P0: One canonical native semantic path

- [ ] Replace remaining backend-local AST expression lowering and aggregate bookkeeping with one typed canonical native IR/plan used by Cranelift and LLVM.
- [ ] Make evaluation order, value categories, ownership transfer, copy/move decisions, drop/defer scheduling, control-flow merges, cleanup on every exit, bounds behavior, and ABI lowering explicit in that shared representation.
- [ ] Eliminate remaining backend semantic forks rather than maintaining equivalent implementations by convention.
- [ ] Audit pattern-source substitution and destructuring so the source evaluates once, side effects occur in source order, and ownership/projections remain valid.
- [ ] Complete SIMD temporary, layout, alignment, lifetime, call/return, spill, and drop handling through the canonical path.
- [ ] Qualify development and optimized code generation for all canonical-lowering cases, including optimizer-sensitive LLVM IR and Cranelift lowering.

## P0: Parallelism and concurrency safety

- [ ] Complete synchronization of every shared runtime store and handle table; document lock ordering and prove it with race/deadlock stress tests.
- [ ] Define the language data-race model and enforce Send/Sync-equivalent transfer and sharing rules across spawned workers, task groups, channels, callbacks, and capability handles.
- [ ] Finish cancellation, async suspension/resumption, join/detach, task-local state, cleanup, and ownership behavior under every race and failure ordering.
- [ ] Replace or clearly specify the HIR interpreter's synchronous spawn behavior so deterministic tests do not silently claim native parallel semantics.
- [ ] Expand deterministic schedule exploration, replay, shrinking, and host stress coverage for actual parallel execution on all supported OS/architecture cells.

## P1: Capabilities, standard surface, networking, and tooling

- [ ] Collapse the public standard-library/runtime split into one coherent capability model: pure language operations stay capability-free; effectful APIs require explicit, minimal capabilities; the standard surface is the typed way to reference those runtime capabilities.
- [ ] Remove duplicate registries, shadow APIs, and backend-specific capability knowledge. Keep one source of truth for compiler, runtime, documentation, and tooling.
- [ ] Production-qualify SSE alongside RPC: framing, multiline data, IDs, retry fields, comments, UTF-8 boundaries, partial reads, EOF, reconnect policy, backpressure, timeout, cancellation, error mapping, cleanup, capability checks, and both-backend behavior.
- [ ] Audit RPC transport, serialization, streaming, cancellation, error, timeout, compatibility, capability, and resource-lifetime contracts alongside SSE.
- [ ] Finish LSP/CLI coverage for every real core module, capability, type, trait family, associated item, alias, callable, import, generated source, and diagnostic. Completion, hover, definition, references, rename, signature help, parameter hints, semantic tokens, and diagnostics must agree with compilation.
- [ ] Ensure editor operations cannot mutate generated core sources and that cross-module family resolution works for traits, associated items, aliases, capabilities, and manifest-selected roots.

## P1: Language maturity matrix

Every supported item below still needs explicit parse/HIR/verification/native execution/failure-diagnostic/tooling evidence where that evidence is not already complete. Both native backends, development and optimized profiles, ownership behavior, and supported target adapters are part of acceptance.

- [ ] Functions and typed parameters, including higher-order/function values and all ABI-relevant parameter/return shapes.
- [ ] Immutable/mutable bindings, moves/copies, shadowing, projections, and mutation through nested lvalues.
- [ ] Structs, enums with payloads, tuples, field access, destructuring, qualified patterns, exhaustiveness, and nested aggregate ownership.
- [ ] Fixed arrays, indexing, slices, vectors, collections, computed aggregate bases, and checked layout/bounds behavior.
- [ ] Generic functions, structs, and enums across concrete combinations, inference, diagnostics, monomorphization, and cross-module use.
- [ ] Trait implementations, full generic trait-header instantiation, associated types, associated constants in executable code, inherited/default methods, generic methods, async methods, unsafe methods, override contracts, and cross-module resolution.
- [ ] Dynamic trait objects: decide and document the production contract, then implement object safety, layout/vtables, dispatch, casts, ownership, ABI behavior, diagnostics, and tooling—or explicitly reject them consistently if they are intentionally outside the language.
- [ ] Type aliases and newtypes: canonicalization, identity/coherence, recursion, generics, pattern behavior, ABI/layout, diagnostics, and tooling.
- [ ] Closures and lexical capture: capture mode, mutation, moves, lifetime-carrying callable types plus async/ABI escape carriers, environment layout, drops, and both-backend parity.
- [ ] Async/await, task groups, spawn/join, bounded concurrency, task-local context, cancellation, cleanup, and native-versus-deterministic semantics.
- [ ] `defer`, explicit allocation/free, borrowed references, raw pointers, unsafe functions/blocks, and pre/postconditions across every exit and failure path.
- [ ] Capability declarations and grants, remaining RPC and C import/export contracts, and `repr(C)` work beyond the exact scalar/raw-pointer struct plus fieldless-enum ABI subset.
- [ ] Option/Result public helpers and exact production contracts.
- [ ] Vec, Map, Set, Deque, and Ring constructors, mutation, iteration, bounds, capacity, allocation, concurrency, serialization, and failure contracts.
- [ ] SIMD phase-one operations and arbitrary ABI crossings: either implement each supported crossing deliberately or reject it consistently with precise diagnostics. Cover SSE2 on x86_64 and NEON on ARM64 through clean Linux/macOS adapters.
- [ ] GPU kernels: backend-neutral contract plus executable backend qualification, lifetime/capability/resource behavior, diagnostics, and tooling. Declared-but-non-executable adapters must fail explicitly.
- [ ] Target support: qualify each claimed OS/architecture/toolchain combination separately. Do not infer broad embedded support from desktop ARM support.
- [ ] Broad macros remain outside core v1 unless deliberately added; unsupported syntax must fail cleanly without parser/tooling hangs.

## P1: Build, library, target, and toolchain qualification

- [ ] Preserve LLVM and Cranelift library-build parity across static/shared/object artifacts, exports, relocations, link dependencies, incremental builds, and C ABI consumers.
- [ ] Keep compiler/toolchain probing in explicit adapters: Apple Clang, Linux Clang/LLVM versions, opaque-pointer compatibility, linkers, system libraries, pthreads, and architecture flags.
- [ ] Expand native portability qualification beyond focused regressions into representative workspace, CLI, library consumer, runtime stress, sanitizer, optimized, and packaging checks on Linux/macOS x86_64/ARM64 through the local release harness.
- [ ] Qualify sanitizers and analyzers where supported: ASan, UBSan, TSan, leak detection, LLVM verification, malformed-IR rejection, and race/deadlock stress.
- [ ] Ensure unsupported target/toolchain combinations fail early with actionable diagnostics rather than silently selecting an incompatible fallback.

## P1: Testing and release readiness

- [ ] Keep strict Fozzy deterministic mode first for scenario tests and maintain real trace record/verify/replay/CI coverage for every shipped batch.
- [ ] Use fuzzing, schedule exploration, replay, shrinking, artifact inspection, and host-backed process/filesystem/HTTP checks wherever they map to the active behavior.
- [ ] Add cross-backend differential suites that compare observable output, traps, diagnostics, side effects, allocation/ownership events, and cleanup order.
- [ ] Add long-running soak and randomized stress suites for allocator reuse, collections, tasks, cancellation, SSE/RPC, LSP incremental edits, and compiler repeated builds.
- [ ] Maintain a production-readiness matrix with evidence links per feature and target; no feature is marked production-ready from documentation or a single happy-path test.
- [ ] Rebuild and qualify the distributable CLI/runtime artifacts and installation/upgrade path. The checkout build alone is not an installed-release validation.

## Goal exit criteria

- [ ] Every item above is implemented, deliberately rejected with a stable documented contract, or removed from the claimed language surface.
- [ ] One shared semantic contract drives both native backends, with differential tests proving observable parity.
- [ ] Memory/accounting/ownership claims are precise, executable, and supported by negative tests, stress tests, sanitizers, and target CI.
- [ ] Strict deterministic and real host-backed Fozzy trace lifecycles pass for the final integrated suite.
- [ ] Linux/macOS on ARM64/x86_64 pass the final production matrix in development and optimized configurations.
- [ ] Documentation, compiler diagnostics, LSP, CLI, runtime APIs, examples, and packaged artifacts describe the same supported language.
- [ ] `COMPILER-HARDENING.md` contains the final evidence and no remaining production-readiness disclaimer is needed.
