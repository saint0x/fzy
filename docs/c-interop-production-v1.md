# C Interop Production Guide (v1)

## Scope
This guide covers production C interoperability for Fozzy in both directions:
- C host calling Fozzy exports.
- Fozzy code importing C linker symbols.

## Contract
- `pubext c fn` is the C-export surface.
- `pubext async c fn` exports use async-handle ABI (`*_async_start/poll/await/drop`).
- `ext unsafe c fn` is the unsafe C-import surface.
- `ext c fn` is reserved for safe import contracts.
- There is no public `core.*` FFI facade; FFI is a language/tooling boundary, not a canonical stdlib namespace.
- `fozzy.toml` is the policy source of truth for C panic boundary:
  - `[ffi] panic_boundary = "abort"` or `"error"` is required for projects with C interop symbols.
- `#[ffi_panic(...)]` is per-symbol override only.
- Mixed panic modes across exports are rejected.
- Missing panic contract rejects header/ABI generation.

## Exporting Fozzy to C
1. Declare C exports in `.fzy`:

```fzy
pubext c fn add(left: i32, right: i32) -> i32 {
    return left + right
}
```

Async export:

```fzy
pubext async c fn flush(code: i32) -> i32 {
    checkpoint()
    return code
}
```

```toml
[ffi]
panic_boundary = "abort"
```

2. Build production libraries and headers:

```bash
fz build path/to/module.fzy --lib --release --json
fz inspect artifacts path/to/module.fzy --release --json
fz inspect embedding path/to/module.fzy --json
```

3. Outputs include:
- `staticLib`: `.a`
- `sharedLib`: `.so` or `.dylib`
- `header`: installable C header
- `abiManifest`: ABI manifest JSON

Default `fz build ... --json` now also reports an `interop` block for projects that define C exports, so embedders can discover the supported `.a`/`.so`/`.dylib`, header, and ABI manifest without scraping `.fz/build` internals.
It also writes a sibling artifact manifest (`*.artifacts.json`) next to the generated header so Rust/C build scripts can consume a single stable machine-readable file.

For async exports, generated headers expose:
- `typedef uint64_t fz_async_handle_t;`
- `int32_t <name>_async_start(..., fz_async_handle_t* handle_out);`
- `int32_t <name>_async_poll(fz_async_handle_t handle, int32_t* done_out);`
- `int32_t <name>_async_await(fz_async_handle_t handle, int32_t* result_out);`
- `int32_t <name>_async_drop(fz_async_handle_t handle);`

Async export requirements:
- must be defined (no declaration-only `;` exports),
- must return `i32` for `async-handle-v1`.

## Importing C into Fozzy
Declare unsafe linker imports with `ext unsafe` declarations:

```fzy
ext unsafe c fn c_mul(left: i32, right: i32) -> i32;

#[ffi_panic(abort)]
pubext c fn call_mul(left: i32, right: i32) -> i32 {
    unsafe {
        return c_mul(left, right)
    }
}
```

`ext unsafe c fn` imports are lowered as real linker imports (no generated stub definitions).

## Link Configuration
`fz build` supports explicit linker inputs:

```bash
fz build path/to/module.fzy --lib -L /opt/lib -l ssl -l crypto -framework CoreFoundation
```

Manifest link config is also supported:

```toml
[link]
libs = ["ssl", "crypto"]
search = ["/opt/lib"]
frameworks = ["CoreFoundation"]
```

## C Host Lifecycle + Callback ABI
Generated headers expose lifecycle and callback ABI:
- `int32_t fz_host_init(void);`
- `int32_t fz_host_shutdown(void);`
- `int32_t fz_host_cleanup(void);`
- `int32_t fz_host_last_error_code(void);`
- `int32_t fz_host_last_error_class(void);`
- `const char* fz_host_last_error_message(void);`
- `int32_t fz_host_register_callback_i32(int32_t slot, fz_callback_i32_v0 cb);`
- `int32_t fz_host_invoke_callback_i32(int32_t slot, int32_t arg);`

Callback signature is validated by C type contract (`fz_callback_i32_v0`).

Fozzy source does not import a public `core.c` helper shelf for callback metadata. Callback slot contracts live in generated embedding/header artifacts, host-side support code, and compiler/runtime-only shelves under `core/internal/`.

Embedding contract:
- Call `fz_host_init()` before invoking exported Fozzy functions from an in-process host.
- Call `fz_host_shutdown()` when the host is done issuing calls.
- Call `fz_host_cleanup()` during teardown to clear registered callbacks and transient host state.
- When an exported call returns an error status or fails to produce an expected side effect, read `fz_host_last_error_code()`, `fz_host_last_error_class()`, and `fz_host_last_error_message()` immediately after the call.

## `repr(C)` Layout Validation
`repr(C)` layout entries are emitted in ABI manifests for validated structs/enums.
- The stable marker is exactly `#[repr(C)]`; unrelated or combined repr components are not treated as the C ABI contract.
- Structs: size/align computed with checked C-style field alignment for supported fixed-width scalar and raw-pointer fields.
- A raw pointer hidden in a supported struct still makes a C import unsafe; wrapping it in `repr(C)` does not bypass the unsafe boundary.
- Enums: C-style fieldless enums only.
- Tuple and named enum payloads, void/callback fields, nested by-value aggregates, unsupported scalar widths, and overflowing layouts are rejected before header or native artifact emission.

## Production Matrix Gate
Run the canonical ship gate (includes compiler/workspace/FFI + host-backed C interop matrix):

```bash
./scripts/ship_release_gate.sh
```

Standalone matrix probe:

```bash
./scripts/c_ffi_matrix.sh
```
