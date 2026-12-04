# fzbounds

`fzbounds` is the core-team bounded runtime framework package for FozzyLang.

Consume it like a normal package dependency:

- declare `fzbounds = {}` under `[deps]`
- import it in source with `use fzbounds;`
- consume the stable package boundary emitters such as `fzbounds.inspect_json()` and `fzbounds.doctor_json()` when importing the framework into another package

Compiler DX note:

- direct checks such as `fz check examples/bounds_service/src/services/mod.fzy --json` and `fz check frameworklib/fzbounds/src/tests/mod.fzy --json` resolve through the owning package root, so framework imports, sibling modules, and test modules validate with the same package semantics as full-project checks

## Design

- Explicit service budgets for memory, regions, queues, maps, lists, channels, strings, sockets, and tasks.
- Deterministic runtime modes for `strict`, `audit`, `warn`, and `off`.
- Freeze-aware accounting so boot-time growth and runtime growth are modeled separately.
- Physically backed regions and arenas with linear ownership, checked slices, deterministic exhaustion, reclamation, and inspectable overflow state.
- Bounded list, map, queue, channel, and buffer helpers with inspectable overflow state.
- Typed-first service and integration flows that carry structured reports until the named JSON emitters.
- First-class telemetry and integration profiles for `fzweb`, jobs, auth/session, and realtime-style workloads.

## Architecture

- `src/integration/mod.fzy` owns typed integration catalog/profile builders. JSON emission lives in named emitter helpers such as `catalog_json`, `fzweb_profile_json`, and `jobs_profile_json`.
- `src/services/mod.fzy` composes typed service reports (`DoctorReport`, `RuntimeDemoReport`, `InspectReport`) from runtime state and typed integration bundles, then exposes named emitters for CLI and package boundaries.
- `src/cli/mod.fzy` dispatches commands through typed service builders first and only renders JSON at the terminal boundary.
- Internal flow stays on structs; JSON is a boundary format, not the working representation.

## Layout (Grouped by Concern)

- `src/model/mod.fzy`: shared state structs and lower-level runtime records.
- `src/budget/mod.fzy`: budget constructors and profile helpers.
- `src/runtime/mod.fzy`: runtime mode, freeze, allocation accounting, overflow recording, and assertions.
- `src/regions/mod.fzy`: physically backed region ownership, checked access, lifecycle, and validation helpers.
- `src/arena/mod.fzy`: physically backed fixed-capacity arenas with generation-invalidating reset and storage reuse.
- `src/containers/mod.fzy`: bounded list/map/queue/channel/buffer abstractions.
- `src/integration/mod.fzy`: typed integration catalogs, integration profiles, and their boundary emitters.
- `src/services/mod.fzy`: typed report assembly plus named JSON emitters for package and CLI boundaries.
- `src/cli/mod.fzy`: binary UX for `doctor`, `inspect`, `strict-demo`, `audit-demo`, and `fzweb`, rendered from typed flows.
- `src/main.fzy`: packaged deterministic smoke surface.

## Core API

- `library_name`, `touch`, `doctor_json`, `inspect_json`
- `budget.default_budget`, `budget.production_budget`, `budget.fzweb_budget`
- `runtime.make`, `runtime.freeze`, `runtime.allocate`, `runtime.record_region`, `runtime.assert_no_heap_growth`
- `regions.open`, `regions.allocate`, `regions.read_u8`, `regions.write_u8`, `regions.close`, `regions.validate`
- `arena.make`, `arena.alloc`, `arena.read_u8`, `arena.write_u8`, `arena.reset`, `arena.close`
- `containers.list_make`, `containers.map_make`, `containers.queue_make`, `containers.channel_make`, `containers.buffer_make`
- `integration.catalog`, `integration.profiles`, `integration.catalog_json`
- `services.doctor`, `services.inspect`, `services.strict_demo`, `services.audit_demo`
- `services.doctor_json`, `services.inspect_json`, `services.strict_demo_json`, `services.audit_demo_json`, `services.fzweb_json`, `services.metrics_text`

## Production Checks

- `python3 scripts/verify_fzbounds_framework.py`
- `cargo run -q -p fz -- doctor --deep --scenario tests/fzbounds.framework.pass.fozzy.json --runs 5 --seed 20260601 --json`
- `cargo run -q -p fz -- test tests/fzbounds.framework.pass.fozzy.json --det --strict-verify --json`
- `cargo run -q -p fz -- run tests/fzbounds.framework.pass.fozzy.json --det --record artifacts/fzbounds.framework.trace.fozzy --json`
- `cargo run -q -p fz -- trace verify artifacts/fzbounds.framework.trace.fozzy --strict --json`
- `cargo run -q -p fz -- replay artifacts/fzbounds.framework.trace.fozzy --json`
- `cargo run -q -p fz -- ci artifacts/fzbounds.framework.trace.fozzy --json`
- `cargo run -q -p fz -- run frameworklib/fzbounds --host-backends --json`
- `fozzy run tests/fzbounds.physical_pools.host.fozzy.json --proc-backend host --fs-backend host --http-backend host --record artifacts/fzbounds.physical-pools.host.fozzy --json`

## CLI

- `fzbounds help`
- `fzbounds doctor`
- `fzbounds doctor-json`
- `fzbounds inspect`
- `fzbounds inspect-json`
- `fzbounds strict-demo`
- `fzbounds strict-demo-json`
- `fzbounds audit-demo`
- `fzbounds audit-demo-json`
- `fzbounds fzweb`

## Physical memory enforcement

`runtime.make(budget, "strict")` configures the native process's managed heap with `budget.max_memory_bytes` as its actual mapped-page ceiling. It reserves and touches that storage before returning. Allocation headers, alignment, allocator metadata/free storage, runtime strings, aggregate/list/map/byte stores, and explicit `alloc` allocations share the ceiling. Existing runtime storage must fit; a too-small or unreservable limit terminates with an explicit diagnostic. Configure the process bound early. Independent quota pools are not implied by creating multiple state values.

`runtime.freeze(state)` prevents new heap mappings for an enforced state. Runtime operations may reuse storage already reserved inside the pool. `mem.freeze()` additionally rejects new explicit owned allocations; `mem.unfreeze()` ends both freezes. Numeric `mem.heap_*_bytes()` queries do not allocate. `mem.heap_stats_json()` creates a managed string and reports a snapshot taken before rendering it.

The physical contract covers native runtime-managed heap mappings. It excludes static data, thread stacks, foreign-provider working memory, GPU memory, and kernel resources; it is not a total RSS bound. This distinction is reported separately from the legacy `memory_used`/`memory_peak` requested-byte counters. JSON reports include `memory_accounting`, `physical_enforced`, and the real `physical_heap` metrics.

`runtime.simulate(...)` explicitly creates a model for examples and profile reports. Doctor/inspect/demo builders use this path and report `physical_enforced: false`; they do not silently change a caller's process limit. Interpreted `fz test` also uses model state (`mem.heap_is_native() == 0`) and cannot establish native physical allocation claims. Physical tests execute both native backends under the host-backed Fozzy regression runner.

`regions.open` and `arena.make` reserve dedicated storage of the declared capacity from the managed heap. Their `RegionHandle` and `ArenaHandle` results are non-copyable, non-sendable linear owners that must be consumed exactly once by `close` (normally through same-scope `defer`). Invalid capacity, explicit-memory freeze, or managed-heap exhaustion returns handle `0`; closing `0` is valid. Region and arena allocation is a checked, 16-byte-aligned bump operation. Exhaustion returns an invalid `MemorySlice` and increments the pool's overflow counter without changing its used extent.

`MemorySlice` is an offset/length/generation capability, not a raw pointer. Checked byte access requires both the live owner and matching slice metadata. Arena reset zeroes the used prefix, advances the generation so all prior slices fail closed, and reuses the same backing from offset zero. Close zeroes the used prefix and reclaims both backing and metadata. Regions do not reset; they reclaim on close. The deterministic test runtime models the same capacity, generation, zeroing, failure, and reuse rules, while only native execution makes a physical allocation claim.
