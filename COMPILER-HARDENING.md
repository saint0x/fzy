# Compiler hardening progress

The objective is the compiler/runtime work requested on November 30, 2026. Formal Rocq/Iris proofs were explicitly removed from scope. Project conventions remain useful optional guidance and templates.

## Implemented in this change

- Lower `return match`, nested returned matches/conditionals, and grouped returns through shared native control flow. Evaluate return values before deferred cleanup in both switch and guarded match paths.
- Stage aggregate operands once in shared control flow for bindings, assignments, and returns. Backend layout bookkeeping must not repeat operand side effects.
- Preserve source return types in native signatures and resolve fields of returned/nested aggregates using shared semantic type resolution. This fixes `process.current().argc` returning an aggregate handle and the resulting nonterminating argv loop.
- Stop LLVM condition lowering from eagerly evaluating logical operands before lowering the same expression again. Preserve short circuit behavior.
- Make `dx-check` validate the manifest-selected program and compiler diagnostics. Remove mandatory module names/order, `src/main.fzy`, entry-point ordering, and test placement. Strict mode still rejects compiler warnings.
- Charge native test interpreter loop iterations against its watchdog, including empty loops and conditionless `for` loops. Evaluate range bounds through the test interpreter. Avoid overflow at the inclusive i32 range endpoint.
- Use one allocation-intrinsic classifier for ownership, provenance, and freeze analysis. Ordinary functions ending in `.alloc`, including FzBounds accounting helpers, are not automatically heap allocations. Typed owned-return transfer checks remain in place.
- Reuse physical list slots in bounded queues/channels instead of appending on every send. Preserve wraparound serialization order. Update existing bounded-map keys without consuming capacity. Compare arena allocations against remaining capacity before addition.
- Fix the framework dependency test to resolve the lockfile's relative path rather than assume a specific checkout location.
- Correct stale documentation: LLVM library builds are implemented and have native ABI parity tests.

- Implement synchronized explicit-allocation ownership, checked aligned/zeroed allocation, allocation freeze enforcement, live/peak payload byte counters, and live allocation counts. Invalid frees abort without dereferencing a guessed allocation header. Native tests exercise both backends, overflow/failure paths, zero-sized ownership, and concurrent allocator calls.
- Use one typed native runtime ABI for Cranelift and LLVM, derived from the HIR intrinsic signatures with explicit transport expansion at GPU boundaries. This fixes floating-point result ABI mismatches, including binary16 decoding, and void runtime declarations. Alias imports must agree on their C symbol ABI.
- Bind public core modules and capabilities through one registry and load transitive embedded helpers. Primitive facades cannot shadow the runtime intrinsic. Expose embedded core declarations and typed runtime APIs through LSP completion, hover, definition, signature help, references, and parameter hints; reject edits to generated core sources. Support manifest-selected library roots.
- Share portable SIMD layout/alignment between both backends. Identify Linux/macOS x86_64 SSE2 and ARM64 NEON adapters explicitly; reject unqualified target combinations. Native allocation guarantees at least 16-byte alignment for SIMD vectors.

## Regression entry points

`python3 scripts/verify_compiler_correctness.py` runs the focused checks against this checkout. `tests/compiler_correctness_regressions.pass.fozzy.json` supports the deterministic Fozzy trace lifecycle and host-backed execution of those checks.

The deterministic scenario scripts the child-process result. It validates the scenario/trace contract; the host-backed run executes the actual Cargo tests, including native binaries from both backends. Neither trace claims language-wide memory safety or physical allocation enforcement.

## Remaining objective

### Physical memory accounting and manual allocation

Native strict FzBounds now installs and reserves a real, page-accounted process managed-heap limit. Runtime strings, aggregate/list/map/byte stores, explicit owners, headers, alignment, allocator metadata, and reusable free storage share that limit. Mapping growth freeze is real; internal exhaustion fails closed, while explicit allocation preserves null-on-failure. Reports separate requested-byte counters and simulation state from actual heap metrics. This covers managed heap mappings, not total RSS or foreign/GPU/stack/static/kernel resources.

Regions and arenas now have independent managed-heap backing, linear owners, checked generation-bound slices, deterministic exhaustion, arena reset/reuse, and close-time reclamation. Remaining work includes automatic aggregate/temporary reclamation, bounded telemetry retention, capability-provider and thread-stack memory contracts, and the complete runtime arithmetic/ownership audit.

### Memory safety and canonical lowering

Finish a complete executable soundness audit across ownership transfer, aliases, projections, defer/drop, suspension, thread crossings, manual pointers, and ABI boundaries. Both backends still contain AST-expression lowering and aggregate bookkeeping; sharing a canonical plan is not yet a full single semantic IR. Complete that cutover and specifically audit SIMD temporary/layout/lifetime handling. Pattern-source substitution must also preserve source evaluation and side effects.

### Parallel execution

Native workers use pthreads; a host barrier now verifies that two compiled FZY workers execute on distinct worker threads through both backends. Task creation publishes its pthread atomically with the task slot. Finished detach releases pthread resources before reuse; joins/cancellation claim terminal ownership. Group joins collect all members even when a worker returns a negative result, and group termination rejects new spawns. A native stress regression races group cancellation with a producer and checks every slot is reclaimed. The HIR test interpreter still executes spawned functions synchronously. Full runtime-store synchronization, data-race prevention, cancellation/async suspension, and native-versus-deterministic-test contracts remain under audit.

### Capabilities, SSE, and tooling

Unify the public standard-library/runtime capability model without losing pure language operations or leaking implementation details. Native HTTP streaming and `core.http.sse_next` already exist; qualify SSE framing, EOF/error/timeout/cancellation behavior on both backends. Audit LSP completion/hover/definition/diagnostics against the actual core modules, capability declarations, and language surfaces.

### Language maturity matrix

Audit each requested maturity-matrix feature through compilation, execution, failure diagnostics, backend parity, and ownership behavior. Trait default bodies and generic/async/unsafe methods now have native and tooling coverage; defaults are checked against abstract Self and overrides preserve their contract. Dynamic dispatch, aliases/newtypes, collection constructors, SIMD ABI crossings, generic trait-header instantiation, and remaining target support still need individual evidence and deliberate implementation where appropriate.

No complete-language safety or production-readiness claim is made by this change. The overall objective remains active.

## Validation of this batch

- Initial control-flow/storage batch: `cargo test --workspace` passed 1,194 tests.
- Integrated core imports, runtime ABI, allocation, SIMD, and LSP batch: `cargo test --workspace` passed 1,205 tests, 0 failed, 0 ignored. Linux ARM64 native execution passed all eight SIMD regressions and all four manual-memory regressions with Clang 14. Broader portability qualification continues.
- Native portability CI runs the focused shared-semantics/ABI checks on Linux ARM64/x86_64 and macOS ARM64/x86_64 using Rust 1.92.0.
- `cargo fmt --all -- --check` and `git diff --check`: passed.
- Rebuilt CLI reproducer: `return match` that previously returned 0 now returns the expected 41.
- Fozzy five-run deterministic doctor and strict deterministic scenario test: passed.
- Actual host-backed regression run: passed; trace `/tmp/fzy-compiler-correctness-host-final.fozzy` passed strict integrity verification, replay, and CI checks. Report run ID: `40a271c1-53e6-41f6-962f-a205f289ebff`.
- Integrated batch: five-run deterministic doctor and strict test passed; `/tmp/fzy-main-deterministic.fozzy` and actual host-backed `/tmp/fzy-main-host.fozzy` passed strict trace verification, replay, and CI checks. Host report run ID: `8edd8b56-d585-43d7-9f19-55d3f6e8092f`.
- Fozzy distributed `explore` does not accept this steps scenario; it is not reported as distributed schedule coverage.

The rebuilt compiler is in `target/aarch64-apple-darwin/debug/fz`. The installed compiler in `~/.local/bin` has not been replaced.

## Linux LLVM compiler adapter

Native LLVM compilation probes actual opaque-pointer IR support and enables legacy opaque-pointer mode for Clang 14. This avoids treating GCC as an LLVM compiler and preserves every compiler attempt's diagnostic. The same adapter configures executable, library-object, and incremental-object emission. Linux ARM64 SIMD (8 tests), manual memory (4 tests), and the canonical runtime ABI check passed. The macOS host regression run passed and its trace `/tmp/fzy-linux-adapter-host.fozzy` passed strict verification, replay, and CI (run `5e341c82-3a7b-40ac-bdef-675bb14e1e08`).

## Portability qualification

Linux ARM64 (Debian Bookworm, Rust 1.92.0, Clang 14) passed all eight native SIMD regressions, all four manual-memory checks, the canonical ABI check, and the full focused compiler regression runner. GitHub Actions run `46519174444` passed the focused runner on Linux x86_64 and Linux ARM64. Run `46520697989` at commit `889d590` subsequently passed all four native matrix cells: Linux ARM64/x86_64 and macOS ARM64/x86_64.

## Native task lifecycle validation

The workspace passed 1,207 tests with 0 failures. The final focused regression additionally exercises 512 finished-thread detaches, negative worker results, an injected pthread join failure followed by successful retry, and 128 concurrent producer/group-cancellation rounds with no live task slots left over. It passed on macOS ARM64 and Linux ARM64; the two-backend host barrier passed on both operating systems. Linux also passed all 29 task-filter checks. The strict deterministic five-run doctor and scenario test passed; deterministic and actual host-backed traces passed strict integrity verification, replay, and CI. Host trace: `/tmp/fzy-task-host.fozzy`; run `dd599673-207d-4d65-b3e5-0bb96db7e8d3`.

## Trait method and parser/tooling hardening

- Preserve method generics, async/unsafe modifiers, and optional default bodies in the AST. Materialize inherited defaults into the same HIR/native function path as explicit implementations. Validate defaults against abstract Self even when unused; reject access to concrete fields, invalid return types, unsafe-context violations, duplicate members, and unknown bounds.
- Match overrides after generic parameter renaming and type-alias resolution, with exact parameter/return types, generic arity/bounds, and async/unsafe modifiers. Resolve Self and associated types inside body annotations and qualified calls before native lowering.
- Parse qualified generic calls and qualified struct literals. Treat exhausted token storage as EOF during error recovery; a prefix-exhaustion regression prevents incomplete editor buffers from hanging the parser.
- Index requirements, explicit implementations, and inherited methods in LSP/CLI hover and definition. Preserve generics in signature help; expose inherited method completion. Rename a trait method through its requirement, implementations, Self references, and qualified calls while preserving receiver prefixes. Reject conflicting names and invalid identifiers; CLI rename shares the same edit path.
- Compile LLVM IR and runtime C/Objective-C into separate objects before linking. Legacy opaque-pointer flags apply only to IR; this prevents an optimized Clang 14 C-frontend crash on Linux. Link executable thread/math dependencies explicitly.
- Keep async membership as unsafe audit metadata rather than reject every unsafe site inside an async function. Concrete unsafe-context, ownership, borrow/lifetime, and contract checks remain enforced. The complete trait fixture builds with the rebuilt CLI in optimized LLVM Release mode and exits with the expected 52.

The trait fixture covers inherited and overridden methods, generic parameters, async and unsafe defaults, associated-type signatures/body annotations, returned structs, cross-module qualification, and both native backends. Full generic trait-header instantiation, dynamic dispatch, associated-constant execution, cross-module LSP family resolution, and the broader memory-safety/maturity audit remain open requirements; this batch does not declare the overall language objective complete.

Trait batch validation: `cargo test --workspace` passed 1,214 tests with 0 failures and 0 ignored. Parser prefix exhaustion, 12 HIR trait checks, 26 LSP checks, all 45 verifier tests, and actual rebuilt CLI optimized LLVM execution passed. Linux ARM64/Clang 14 passed the complete seven-build trait fixture (optimized LLVM plus inherited, overridden, and cross-module runs on both backends), the HIR trait checks, and final parser/LSP/CLI checks. Formatting and diff checks passed. The strict deterministic five-run doctor and scenario test passed. Deterministic and actual host-backed traces passed strict verification, replay, and CI. Final host trace: `/tmp/fzy-trait-separated-host.fozzy`; run `6127c2dc-4003-45ff-99bd-9b3fda5dd0a6`.

## Physical managed-heap batch

Native allocation now uses synchronized page-backed regions, segregated free lists, block splitting/coalescing, checked allocation arithmetic, mapped-capacity limits, and touched reservation pages. Runtime allocation calls use this path; explicit owned allocation uses its nullable entry point. Native strict FzBounds initialization reserves its physical budget, and freeze forbids new mappings while allowing reuse inside reserved storage. Model/demo reports explicitly use simulation and label their requested counters. Physical APIs refuse to fabricate native measurements in interpreted tests.

Validation so far: 1,216 workspace tests passed, including the existing string-intern workload, native GPU paths, concurrent owned allocation, and new allocator/FzBounds tests. The allocator stress test checks 30,000 randomized operations, live-data preservation across realloc, eight concurrent actors, coalescing, exhaustion, and fixed mapped capacity. Native FzBounds tests cover actual store growth, nullable owned failure, internal over-budget termination, and too-small-limit rejection on both backends. Linux ARM64 passed both physical tests and all four manual-memory checks. The framework's check/build/CLI/host execution script passed. Strict deterministic Fozzy doctor/test/trace lifecycle passed. The actual host-backed trace `/tmp/fzy-physical-host.fozzy` passed strict verification, replay, and CI (run `1d7c3190-b89c-46de-a730-fdaf9c4cc527`).

The bounds-service example now installs and freezes its native 64 MiB managed-heap budget before CLI dispatch, with its vendored framework refreshed. Its full check/vendor/build/doctor/gate/framework script passed. That integration exposed an LLVM code-generation bug in nested conditional values: phi inputs named branch-entry blocks instead of the blocks that actually reached the merge. Dedicated branch exits fix the IR. A two-backend regression exercises all branches of three nested levels, dynamic string comparisons, and exactly-once side effects. The regression passed on macOS ARM64 and Linux ARM64/Clang 14.

Final integrated validation: 1,217 workspace tests passed across 36 suites, with zero failures. The refreshed bounds-service vendor snapshot passed `vendor --check`. The final focused compiler runner passed under real host process/filesystem/HTTP backends; trace `/tmp/fzy-physical-final-host.fozzy` passed strict verification, replay, and CI (run `b418951d-6de0-4aad-b093-04f0c0a7bf16`). The full objective remains active, including aggregate ownership, bounded telemetry, wider memory safety, and the outstanding language/tooling surface.

## Physical region and arena backing

`RegionHandle` and `ArenaHandle` are compiler-known non-copyable linear owners. The core runtime reserves dedicated pool backing from the existing page-accounted managed heap, uses checked 16-byte-aligned bump allocation, rejects capacity overflow without mutating used extent, and keeps pool lookup/access synchronized. FzBounds returns offsets as checked `MemorySlice` records rather than exposing raw pointers. Access validates owner kind, bounds, and generation. Arena reset zeroes used bytes, invalidates old slices by advancing generation, and reuses backing; close zeroes and returns backing plus metadata to the managed allocator. Region close provides the same reclamation without reset.

The deterministic evaluator implements the same logical contract and now correctly evaluates runtime-built records and variadic `str.concat`, both exposed by the new framework test. Native stress covers independent capacity, alignment, checked byte access, wrong-kind rejection, exhaustion, generation invalidation, zeroed reuse, reclamation, and eight concurrent pool actors. The FZY fixture executes on LLVM and Cranelift in both development and optimized profiles. Missing cleanup and double close have compiler regressions.

Physical-pool batch validation passed all 1,281 enumerated workspace tests with zero failures. The focused HIR suite passed 259 ownership/evaluator tests; the native physical suite passed allocator stress, synchronized pool stress, freeze failure, both backends, and both development and optimized success builds. The updated FzBounds arena fixture passed both backends, all three strict deterministic framework tests passed, the bounds-service vendor snapshot passed `vendor --check`, and the strengthened framework verifier passed check/build/CLI/native-host execution plus the physical backend suite. Fozzy's five-run deep doctor was deterministic, strict deterministic scenario testing passed, and `/tmp/fzy-physical-pools.fozzy` passed strict verification, replay, and CI. A separate scenario without a scripted `proc_when` response proved actual host execution: `/tmp/fzy-physical-pools-actual-host.fozzy` ran the verifier for 37.6 seconds through the host process backend, then passed strict verification, replay, and CI (run `02f4e2b5-1777-4197-932e-b5480791dadd`). The physical regression remains in the Linux/macOS ARM64/x86_64 portability runner; those remote cells must pass for the pushed commit before cross-target qualification is credited.

## Runtime table synchronization

`map.keys` now acquires map/list locks in that order and keeps its result-table pointer inside the list lock for its entire lifetime. Previously it retained a pointer while waiting for the map, allowing another actor's list allocation to relocate the table. Invalid map requests also no longer allocate unreachable result lists. JSON handle lookup now checks table capacity and storage under the JSON lock rather than racing table growth before acquiring it.

The controlled native regression blocks key collection on its map, makes a second actor grow the list table, then checks the returned key. It fails against the previous implementation with the missing-key assertion and passes with the fix on macOS ARM64 and Linux ARM64. Concurrent JSON table growth/lookup and invalid handles are included. The same current C runtime/fixture passed ThreadSanitizer on the macOS ARM64 host with no reports.

Collection batch validation: all 1,218 workspace tests passed across 36 suites with zero failures. Strict deterministic five-run doctor and scenario test passed. The real host-backed compiler regression trace `/tmp/fzy-collection-host.fozzy` passed strict verification, replay, and CI (run `bdd88e17-db08-4ffd-8098-14255fb95941`). Formatting and diff checks passed. Broader automatic reclamation, ownership and language-surface requirements remain active.

## Fixed-array access hardening

Fixed-array reads and writes in both native backends now compare the original index as an unsigned 64-bit value with the array length before computing an element address. Negative, past-end and empty-array accesses trap; wide indices cannot truncate into a valid i32 index. This replaces the old zero-on-invalid-read fallback and unchecked indexed stores. Cranelift also checks pointer-backed fixed-array parameters. LLVM no longer treats a counter-reset pattern elsewhere in a function as proof that every read through that counter is in range. The obsolete heuristic and its metadata have been removed.

LLVM array binding/reassignment stores the initializer values already evaluated for layout, avoiding duplicate side effects. Explicit fixed-array element annotations supply the type for empty binding literals while zero length remains subject to type compatibility checks. Regression coverage includes single evaluation of initializers and indices, integer/float arrays, array parameters, negative/past-end/empty/wide-index reads and writes, and a misleading counter-reset pattern. Valid and invalid execution is tested in development and optimized profiles; invalid cases must terminate with a native trap signal rather than an ordinary nonzero return. Runtime selection keeps all cases in a few binaries rather than recompiling each invalid access. The pre-batch rebuilt CLI returned success for a past-end read through both backends; the new native regression requires invalid accesses to trap.

This batch does not establish full array/slice/vector lifetime or alias soundness. Computed aggregate bases, collection bounds policies, raw-pointer provenance, automatic reclamation, and the wider canonical-IR/ownership work remain part of the active objective.

The legacy combined direct-memory safety fixture now uses a valid bounds probe so its alias/lifetime probes remain reachable. Its previous zero-on-invalid-read expectation is superseded by isolated trap checks. Predecessor commit `7af8c7b` passed all four native portability cells in GitHub Actions run `46563336602`.

Array batch validation: 1,220 workspace tests passed across 36 suites with zero failures. The final runtime-selected test passed on macOS ARM64 (23.35 seconds) and Linux ARM64/Clang 14 (87.16 seconds), testing both backends and development/optimized profiles. Empty-array type-context/length diagnostics passed. Strict deterministic five-run doctor and scenario test passed. Real host-backed trace `/tmp/fzy-array-host.fozzy` passed strict verification, replay and CI (run `1aed4409-e8d3-49d4-b229-fa7dae26527d`). Formatting and diff checks passed. These results do not complete the wider memory-safety and language-maturity objective.

## Computed arrays and temporary storage

Both native backends evaluate supported computed array bases before their index, materialize values in caller-owned storage, then use the same full-width bounds policy as named arrays. Shared native expression-type metadata now identifies literal scalar/array values as well as function-return and conditional array types. Cranelift materializes literal/conditional array values, selects one conditional branch, handles grouped bases, and preserves storage through later index evaluation. Unsupported materialization/index bases fail explicitly instead of returning the base as the indexed result or treating an arbitrary scalar as an array pointer. LLVM temporary literal emission reuses already-evaluated items, avoiding duplicate side effects.

Cranelift array ABI layout derives byte stride/alignment from the actual element type, preserving 128-bit/SIMD width. Literal vector arrays retain their vector element type. The regression checks source order, deferred cleanup before return, exactly-once initializer/index evaluation, grouped named arrays, saved conditionals, returned float arrays, local and returned SIMD arrays, and negative/past-end/wide-index traps through development and optimized builds. Computed struct-array fields, nested aggregate layout/ownership, general slices/collections, and automatic reclamation still require the broader soundness work; this does not establish the entire memory-safety objective.

Predecessor commit `93ef0a4` passed all four native portability cells in GitHub Actions run `46566748618`.

Computed-array batch validation: all 1,221 workspace tests passed across 36 suites with zero failures. The native regression passed on macOS ARM64 (11.81 seconds) and Linux ARM64/Clang 14 (83.88 seconds), including both native backends, development/optimized execution, SIMD vector storage, and actual bounds-trap signals. Strict deterministic five-run doctor and scenario test passed. The actual host-backed compiler regression trace `/tmp/fzy-computed-host.fozzy` passed strict verification, replay, and CI (run `51b0e4f6-f7c8-40f8-bd49-22c889404ecf`). Formatting and diff checks passed. The overall ownership, canonical lowering, runtime and language-maturity objective remains active.

## Fixed-array value snapshots

Scalar/SIMD fixed-array value bindings now receive independent storage in both native backends. Array assignment snapshots the right-hand side before writing the existing destination, including self-assignment. This also makes the shared CFG's saved return temporary a real array value snapshot before deferred cleanup executes. Cranelift records array-valued FZY parameters in signature metadata and captures those argument values before later arguments evaluate; explicit C-import pointer/borrow paths retain their existing contracts.

Explicit lifetime-qualified array references remain borrows of the source storage rather than independent value copies. Native binding metadata preserves that declared pointer/reference/slice type. Indexed writes to fixed arrays now require a mutable root binding, including writes represented inside deferred expressions; immutable parameters must first be copied into a mutable local.

The regression checks copy independence under subsequent indexed mutation, assignment/self-assignment, by-value local parameter use, deferred return snapshots and conditional returns, float/vector arrays, and identity of two explicit borrows. The HIR regression checks immutable locals, immutable parameters, deferred writes and accepted mutable writes. Contextual numeric element typing, large-layout arithmetic, aggregate projections/compound lvalues, and non-copy aggregate ownership remain part of the wider active audit.

Array-value batch validation: all 1,223 workspace tests passed across 36 suites with zero failures. The final native regression passed on macOS ARM64 and Linux ARM64/Clang 14, covering both native backends and development/optimized profiles. Strict deterministic five-run doctor and scenario testing passed. The actual host-backed trace `/tmp/fzy-array-ownership-final-host.fozzy` passed strict verification, replay, and CI (run `d204f1fb-e5a8-4ac4-ac7b-0c9232bfe743`). Predecessor commit `85746a8` passed all four native portability cells in GitHub Actions run `46769713877`. Formatting and diff checks passed. `BUGWORKLEFT.md` is the work-left ledger for the still-active production goal.

## Nested borrow calls and deferred cleanup order

Live-borrow analysis now walks calls throughout evaluated expressions instead of recognizing only standalone call statements. Consuming helpers nested in bindings and reference-parameter calls nested in expressions therefore preserve the same ownership and alias-exclusivity rules as top-level calls. Closure bodies and deferred actions are excluded from eager traversal and checked at their actual execution boundary.

Registered defers now extend borrow liveness through scope exit. Because cleanup is LIFO, a later registered owner-consuming defer is rejected when it would execute before an earlier deferred access through a named reference or a direct borrowed call. The inverse registration order remains accepted and tested. Outer registered defers are included when checking nested control-flow scopes, so entering a branch, loop, or unsafe block cannot hide a future deferred reference use. The verifier emits stable diagnostics with LIFO-specific remediation.

Borrow/defer batch validation: all 1,230 workspace tests passed with zero failures. The focused compiler-correctness runner passed, including end-to-end verifier diagnostics and the safe/unsafe-block deferred-order HIR checks. Strict deterministic five-run Fozzy doctor and strict scenario testing passed. The actual host-backed trace `/tmp/fzy-borrow-defer-final-host.fozzy` passed strict verification, replay, and CI (run `26c7968e-76b2-49c3-ab9b-df8559002469`) with zero leaked bytes or allocations. Formatting and diff checks passed. This closes the nested-expression/deferred-order holes covered here; the broader ownership, canonical-lowering, suspension, thread-crossing, ABI, and automatic-reclamation work remains active in `BUGWORKLEFT.md`.

## Mutable borrow source enforcement

Implicit mutable references can no longer be created from immutable owner storage. The type checker resolves each borrow expression to its root binding and requires `let mut` or mutable-static storage for annotated reference bindings, ordinary/function-value calls, assignments, returns and returned match arms, fields, indexes, and indexed reference storage. Existing `&mut` values remain reborrowable through immutable reference bindings; the referent's exclusive access comes from the reference type rather than permission to reassign the binding.

Diagnostics identify the immutable root, explain the shared-reference alternative, and provide a concrete `let mut` fix. Negative end-to-end regressions cover locals, call arguments, fields, and indexes; positive coverage includes mutable roots and mutable-reference reborrows. Existing alias-exclusivity, thread-boundary, and last-use regressions now declare mutable owners explicitly so each test continues to isolate its intended invariant.

Mutable-source batch validation: all 1,234 workspace tests passed with zero failures, and the focused compiler-correctness runner passed. Strict five-run deterministic doctor and strict scenario testing passed. The final host-backed trace `/tmp/fzy-mutable-borrow-sources-shadow-final-host.fozzy` passed strict integrity verification, replay, and CI (run `2b218576-0b1d-4df6-9be9-e40e9ead25dd`) with zero leaked bytes or allocations. Formatting and diff checks passed. The wider escaping-borrow, raw-pointer, suspension/thread, ABI, canonical-lowering, and automatic-reclamation requirements remain active in `BUGWORKLEFT.md`.

## Reference reassignment and control-flow joins

Reference assignment now uses the same expression-aware implicit-borrow compatibility contract as declarations, calls, and returns. Reassigning a mutable reference from owned storage therefore works only when the target binding and new owner storage are mutable; reassigning a shared reference no longer masquerades as consuming the owner. The old owner is released at a definite reassignment, while the new owner remains protected through the alias's last use.

Live-borrow state now carries the complete set of possible owners. Conditional and loop joins conservatively union reachable owners, nested unsafe blocks propagate their resulting state, and reference-returning calls plus conditional/match expressions preserve multi-owner provenance. Later direct access, consumption, or competing borrow creation is checked against every possible owner instead of retaining only the pre-branch binding.

Four focused HIR regressions cover definite owner replacement, shared-reference reassignment, immutable mutable-borrow sources, and conditional multi-owner joins. The end-to-end fixture verifies successful and rejected CLI diagnostics through both synchronous and spawned host process paths. All 1,238 workspace tests passed. Strict deterministic five-run doctor and scenario testing passed. The real host-backed trace `/tmp/fzy-reference-reassignment-host.fozzy` passed strict integrity verification, replay, and CI (run `c3c22bbe-e909-4bc2-8932-cf10ffb38a7f`) with zero leaked bytes or allocations. Strict Clippy still reports repository-wide pre-existing findings outside this batch; its one changed-code finding was removed. The broader escaping-borrow, suspension/thread, ABI, canonical-lowering, raw-pointer, and automatic-reclamation requirements remain active in `BUGWORKLEFT.md`.

## Returned closure borrow escapes

Ordinary closure returns now receive the same lifetime scrutiny as thread-spawn captures. The HIR tracks closure values through bindings, reassignment, reachability-aware conditional joins, conservative loop joins, grouped/conditional/match expressions, and direct function-parameter relays. Returning a closure that directly or transitively captures a borrowed reference is rejected because the current `fn(...) -> ...` type has no capture lifetime. Mutable captures receive a distinct diagnostic. Locally invoked borrowed closures remain valid, as do returned closures whose environments contain only owned values. A branch that returns before its borrowed closure state can reach the outer return no longer pollutes the fallthrough state.

Closure capture discovery now recognizes calls through captured local closure bindings, which makes nested closure environments visible instead of treating the callee name as a global function. Relay analysis follows only function parameters that a callee actually returns; a callback argument that the callee ignores does not produce a false escape diagnostic. Verifier output carries stable remediation directing callers toward owned captures, in-scope invocation, or a future lifetime-carrying callable type.

Focused HIR and driver regressions cover named and direct closure returns, branch assignment joins, transitive closure capture, function relays, local-only use, owned capture, unreachable branch state, and the ignored-argument false-positive guard. The end-to-end deterministic fixture exercises the same accepted and rejected programs through both synchronous and spawned process paths. All 1,248 workspace tests passed. Strict deterministic five-run doctor and strict scenario testing passed. The real host-backed trace `/tmp/fzy-closure-borrow-escape-final-host.fozzy` passed strict integrity verification, replay, and CI (run `018cde25-caad-4519-996b-12808886545b`) with zero leaked bytes or allocations. Strict Clippy remains blocked only by the repository's pre-existing HIR findings outside this batch. Aggregate/ABI/RPC/SSE/GPU/raw-pointer carriers and lifetime-carrying callable types remain explicitly open in `BUGWORKLEFT.md`.

## Aggregate borrow escape carriers

Borrow discovery now walks structural value types instead of recognizing only top-level references. Closure and thread-boundary checks resolve borrowed storage through fixed arrays, tuples, slices, Option/Result, Vec/Map/Set/Deque/Ring/Future containers, generic struct and enum fields after type substitution, and nested user aggregates. Diagnostics retain the aggregate binding and the first borrowed field path, including mutable-borrow distinctions. Raw pointers remain governed by their separate unsafe/provenance contract rather than being mislabeled as references.

Returned closures can no longer hide borrowed captures inside a captured aggregate, a returned aggregate containing a closure, a projected struct field, or a constant-indexed closure array. Projection flow is field-sensitive: returning an owned closure field remains accepted even when a sibling field contains a borrowed closure. Dynamic indexing conservatively joins all reachable closure candidates. Slice views are treated as borrowed carriers even when their element type is owned.

The same structural contract now applies to thread-capable signatures and spawned closure environments. Async/thread-capable functions reject aggregate parameters and returns that contain borrowed storage, and spawn/task closure analysis rejects captures of those aggregates while preserving owned aggregate captures. Stable verifier guidance distinguishes direct references, aggregate captures, aggregate parameters, and aggregate returns.

Focused HIR coverage includes plain/generic structs, tuples, slices, mutable fields, whole-aggregate returns, field projections, constant array indexing, thread-capable signatures, spawn capture, and owned-value false-positive guards. Driver snapshots cover returned and spawned aggregate diagnostics plus thread-capable parameter/return remediation. The expanded end-to-end fixture exercises accepted and rejected cases through the real CLI and both synchronous and spawned scenario paths. All 1,265 workspace tests passed. Strict deterministic five-run doctor and strict scenario testing passed. The real host-backed trace `/tmp/fzy-aggregate-closure-escape-host.fozzy` passed strict integrity verification, replay, and CI (run `7e6389da-68b5-4c3b-8086-1bc2fe4d658a`) with zero leaked bytes or allocations. Clippy reported only pre-existing findings outside the changed aggregate analysis. Predecessor commit `5e7f028` passed all four native portability cells in GitHub Actions run `47024045361`. ABI/RPC/SSE/GPU/raw-pointer aggregate boundaries, generic capture bounds, lifetime-carrying callable types, and broader closure environment/drop parity remain open in `BUGWORKLEFT.md`.

## Structural RPC and C ABI payload validation

RPC and C ABI validation now opens named structs and enums instead of trusting the outer type name. RPC requests and responses recursively reject references, slices, pointers, futures, callables, trait objects, and SIMD values hidden in user aggregates or standard containers. Generic field types are checked after substitution, and diagnostics identify the first unsafe field or variant path. Owned value aggregates remain accepted.

C imports and exports now require every field of a `#[repr(C)]` aggregate to be FFI-stable. The same structural rule drives verifier diagnostics and FFI audit reporting, while C header generation independently rejects structurally unstable AST surfaces before emitting artifacts. A raw pointer hidden inside a supported struct now makes an import unsafe instead of bypassing the top-level pointer check; field-level ownership-transfer metadata remains open. Existing top-level diagnostic text remains stable; only nested failures add the field path and offending type.

The `repr(C)` marker is now recognized by one exact shared predicate rather than substring matching. Attributes such as `repr(packed)` and unsupported combined forms can no longer be mistaken for the C ABI contract merely because their text contains the letter `c`. The shipped by-value ABI subset is explicit: structs contain supported fixed-width scalar or raw-pointer fields, and enums are fieldless. Tuple and named enum payloads, void/callback fields, nested by-value aggregates, unsupported scalar widths, and layout arithmetic overflow fail closed before header or native artifact emission. Verifier and audit diagnostics retain the rejected field path and the concrete contract reason.

Focused verifier and driver regressions cover nested RPC parameters and responses, C imports and exports, stable field-path diagnostics, and owned-payload false-positive guards. The deterministic CLI scenario runs the same accepted and rejected programs through synchronous and spawned process paths. The remaining SSE/GPU/raw-pointer carriers, ABI lifetime mismatches, optimizer-sensitive ABI cases, and broader ownership/reclamation work remain active in `BUGWORKLEFT.md`.

Boundary-validation batch verification: all 1,279 workspace tests passed with zero failures. Strict deterministic five-run doctor and strict scenario testing passed. The real host-backed trace `/tmp/fzy-repr-c-boundary-final.fozzy` passed strict integrity verification, replay, and CI (run `eaabb0e2-5375-4707-850f-80b12f7097a7`) with zero leaked bytes or allocations. Formatting and diff checks passed.
