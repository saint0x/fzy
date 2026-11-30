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

FzBounds storage reuse fixes an actual unbounded backing-list growth path. It does not complete physical allocator enforcement. Its state/budget/arena records still model bytes without reserving native allocator backing. Explicit native allocation now has real freeze enforcement and synchronized payload counters. These counters exclude allocation headers, alignment padding, allocator metadata, runtime handle stores, and foreign allocations; they are not a process-wide physical memory bound. Container payload strings, aggregate handles, intern tables, telemetry, and allocation failure paths still require a unified physical contract and accounting. Audit checked arithmetic across runtime/regions/telemetry as part of that change. Complete FzBounds backing reservation and enforce its physical contract across these allocation classes.

### Memory safety and canonical lowering

Finish a complete executable soundness audit across ownership transfer, aliases, projections, defer/drop, suspension, thread crossings, manual pointers, and ABI boundaries. Both backends still contain AST-expression lowering and aggregate bookkeeping; sharing a canonical plan is not yet a full single semantic IR. Complete that cutover and specifically audit SIMD temporary/layout/lifetime handling. Pattern-source substitution must also preserve source evaluation and side effects.

### Parallel execution

Native workers use pthreads; a host barrier now verifies that two compiled FZY workers execute on distinct worker threads through both backends. Task creation publishes its pthread atomically with the task slot. Finished detach releases pthread resources before reuse; joins/cancellation claim terminal ownership. Group joins collect all members even when a worker returns a negative result, and group termination rejects new spawns. A native stress regression races group cancellation with a producer and checks every slot is reclaimed. The HIR test interpreter still executes spawned functions synchronously. Full runtime-store synchronization, data-race prevention, cancellation/async suspension, and native-versus-deterministic-test contracts remain under audit.

### Capabilities, SSE, and tooling

Unify the public standard-library/runtime capability model without losing pure language operations or leaking implementation details. Native HTTP streaming and `core.http.sse_next` already exist; qualify SSE framing, EOF/error/timeout/cancellation behavior on both backends. Audit LSP completion/hover/definition/diagnostics against the actual core modules, capability declarations, and language surfaces.

### Language maturity matrix

Audit each requested maturity-matrix feature through compilation, execution, failure diagnostics, backend parity, and ownership behavior. Trait default method bodies are currently rejected by the parser. Generic/async/unsafe trait methods, dynamic dispatch, aliases/newtypes, collection constructors, SIMD ABI contracts, and target support need individual evidence and deliberate implementation where appropriate.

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

Linux ARM64 (Debian Bookworm, Rust 1.92.0, Clang 14) passed all eight native SIMD regressions, all four manual-memory checks, the canonical ABI check, and the full focused compiler regression runner. GitHub Actions run `46519174444` passed the focused runner on Linux x86_64 and Linux ARM64. Other matrix cells are still running/queued; this is not yet a four-platform green claim.

## Native task lifecycle validation

The workspace passed 1,207 tests with 0 failures. The final focused regression additionally exercises 512 finished-thread detaches, negative worker results, an injected pthread join failure followed by successful retry, and 128 concurrent producer/group-cancellation rounds with no live task slots left over. It passed on macOS ARM64 and Linux ARM64; the two-backend host barrier passed on both operating systems. Linux also passed all 29 task-filter checks. The strict deterministic five-run doctor and scenario test passed; deterministic and actual host-backed traces passed strict integrity verification, replay, and CI. Host trace: `/tmp/fzy-task-host.fozzy`; run `dd599673-207d-4d65-b3e5-0bb96db7e8d3`.
