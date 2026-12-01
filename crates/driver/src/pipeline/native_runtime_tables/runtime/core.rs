use super::*;

pub(crate) const IMPORTS: &[NativeRuntimeImport] = &[
    NativeRuntimeImport {
        callee: "mem.heap_require_budget",
        symbol: "fz_native_mem_heap_require_budget",
        arity: 1,
    },
    NativeRuntimeImport {
        callee: "mem.heap_stats_json",
        symbol: "fz_native_mem_heap_stats_json",
        arity: 0,
    },
    NativeRuntimeImport {
        callee: "mem.heap_is_native",
        symbol: "fz_native_mem_heap_is_native",
        arity: 0,
    },
    NativeRuntimeImport {
        callee: "mem.heap_set_limit",
        symbol: "fz_native_mem_heap_set_limit",
        arity: 1,
    },
    NativeRuntimeImport {
        callee: "mem.heap_reserve",
        symbol: "fz_native_mem_heap_reserve",
        arity: 1,
    },
    NativeRuntimeImport {
        callee: "mem.heap_require_limit",
        symbol: "fz_native_mem_heap_require_limit",
        arity: 1,
    },
    NativeRuntimeImport {
        callee: "mem.heap_freeze_growth",
        symbol: "fz_native_mem_heap_freeze_growth",
        arity: 0,
    },
    NativeRuntimeImport {
        callee: "mem.heap_unfreeze_growth",
        symbol: "fz_native_mem_heap_unfreeze_growth",
        arity: 0,
    },
    NativeRuntimeImport {
        callee: "mem.heap_limit_bytes",
        symbol: "fz_native_mem_heap_limit_bytes",
        arity: 0,
    },
    NativeRuntimeImport {
        callee: "mem.heap_reserved_bytes",
        symbol: "fz_native_mem_heap_reserved_bytes",
        arity: 0,
    },
    NativeRuntimeImport {
        callee: "mem.heap_live_bytes",
        symbol: "fz_native_mem_heap_live_bytes",
        arity: 0,
    },
    NativeRuntimeImport {
        callee: "mem.heap_peak_live_bytes",
        symbol: "fz_native_mem_heap_peak_live_bytes",
        arity: 0,
    },
    NativeRuntimeImport {
        callee: "mem.heap_peak_reserved_bytes",
        symbol: "fz_native_mem_heap_peak_reserved_bytes",
        arity: 0,
    },
    NativeRuntimeImport {
        callee: "mem.is_null",
        symbol: "fz_native_mem_is_null",
        arity: 1,
    },
    NativeRuntimeImport {
        callee: "mem.alloc_zeroed",
        symbol: "fz_native_mem_alloc_zeroed",
        arity: 1,
    },
    NativeRuntimeImport {
        callee: "mem.alloc_aligned",
        symbol: "fz_native_mem_alloc_aligned",
        arity: 2,
    },
    NativeRuntimeImport {
        callee: "mem.live_bytes",
        symbol: "fz_native_mem_live_bytes",
        arity: 0,
    },
    NativeRuntimeImport {
        callee: "mem.peak_bytes",
        symbol: "fz_native_mem_peak_bytes",
        arity: 0,
    },
    NativeRuntimeImport {
        callee: "mem.live_allocations",
        symbol: "fz_native_mem_live_allocations",
        arity: 0,
    },
    NativeRuntimeImport {
        callee: "mem.is_frozen",
        symbol: "fz_native_mem_is_frozen",
        arity: 0,
    },
    NativeRuntimeImport {
        callee: "alloc",
        symbol: "fz_native_alloc",
        arity: 1,
    },
    NativeRuntimeImport {
        callee: "free",
        symbol: "fz_native_free",
        arity: 1,
    },
    NativeRuntimeImport {
        callee: "mem.freeze",
        symbol: "fz_native_mem_freeze",
        arity: 0,
    },
    NativeRuntimeImport {
        callee: "mem.unfreeze",
        symbol: "fz_native_mem_unfreeze",
        arity: 0,
    },
    NativeRuntimeImport {
        callee: "env.get",
        symbol: "fz_native_env_get",
        arity: 1,
    },
    NativeRuntimeImport {
        callee: "term.read_line",
        symbol: "fz_native_term_read_line",
        arity: 0,
    },
    NativeRuntimeImport {
        callee: "term.stdin_eof",
        symbol: "fz_native_term_stdin_eof",
        arity: 0,
    },
    NativeRuntimeImport {
        callee: "term.write",
        symbol: "fz_native_term_write",
        arity: 1,
    },
    NativeRuntimeImport {
        callee: "term.write_err",
        symbol: "fz_native_term_write_err",
        arity: 1,
    },
    NativeRuntimeImport {
        callee: "term.stdin_is_tty",
        symbol: "fz_native_term_stdin_is_tty",
        arity: 0,
    },
    NativeRuntimeImport {
        callee: "term.stdout_is_tty",
        symbol: "fz_native_term_stdout_is_tty",
        arity: 0,
    },
    NativeRuntimeImport {
        callee: "time.now",
        symbol: "fz_native_time_now",
        arity: 0,
    },
    NativeRuntimeImport {
        callee: "time.monotonic_ms",
        symbol: "fz_native_time_now",
        arity: 0,
    },
    NativeRuntimeImport {
        callee: "time.sleep_ms",
        symbol: "fz_native_time_sleep_ms",
        arity: 1,
    },
    NativeRuntimeImport {
        callee: "time.interval",
        symbol: "fz_native_time_interval",
        arity: 1,
    },
    NativeRuntimeImport {
        callee: "time.tick",
        symbol: "fz_native_time_tick",
        arity: 1,
    },
    NativeRuntimeImport {
        callee: "time.elapsed_ms",
        symbol: "fz_native_time_elapsed_ms",
        arity: 1,
    },
    NativeRuntimeImport {
        callee: "time.deadline_after",
        symbol: "fz_native_time_deadline_after",
        arity: 1,
    },
    NativeRuntimeImport {
        callee: "close",
        symbol: "fz_native_close",
        arity: 1,
    },
];
