use super::*;

#[test]
fn cross_backend_direct_memory_string_slice_executes_consistently() {
    let project_name = format!(
        "fozzylang-direct-memory-string-slice-layout-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos()
    );
    let root = std::env::temp_dir().join(project_name);
    std::fs::create_dir_all(root.join("src")).expect("project dir should be created");
    std::fs::write(
        root.join("fozzy.toml"),
        "[package]\nname=\"demo\"\nversion=\"0.1.0\"\n\n[[target.bin]]\nname=\"demo\"\npath=\"src/main.fzy\"\n",
    )
    .expect("manifest should be written");
    std::fs::write(
        root.join("src/main.fzy"),
        "fn main() -> i32 {\n    if str.starts_with(str.slice(\"abcdef\", 1, 4), \"bcd\") == 1 {\n        return str.len(str.slice(\"abcdef\", 1, 4)) + 16\n    }\n    return 0\n}\n",
    )
    .expect("source should be written");

    let cranelift = compile_file_with_backend(&root, BuildProfile::Dev, Some("cranelift"))
        .expect("cranelift build should succeed");
    assert_eq!(cranelift.status, "ok");
    let llvm = compile_file_with_backend(&root, BuildProfile::Dev, Some("llvm"))
        .expect("llvm build should succeed");
    assert_eq!(llvm.status, "ok");
    let cranelift_exit = run_native_exit(
        cranelift
            .output
            .as_deref()
            .expect("cranelift artifact output should exist"),
    );
    let llvm_exit = run_native_exit(
        llvm.output
            .as_deref()
            .expect("llvm artifact output should exist"),
    );
    assert_eq!(cranelift_exit, llvm_exit);
    assert_eq!(cranelift_exit, 19);

    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn cross_backend_direct_memory_rolling_window_index_executes_consistently() {
    let project_name = format!(
        "fozzylang-direct-memory-rolling-window-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos()
    );
    let root = std::env::temp_dir().join(project_name);
    std::fs::create_dir_all(root.join("src")).expect("project dir should be created");
    std::fs::write(
        root.join("fozzy.toml"),
        "[package]\nname=\"demo\"\nversion=\"0.1.0\"\n\n[[target.bin]]\nname=\"demo\"\npath=\"src/main.fzy\"\n",
    )
    .expect("manifest should be written");
    std::fs::write(
        root.join("src/main.fzy"),
        "fn main() -> i32 {\n    let bytes = [10, 20, 30, 40, 50]\n    let i = 1\n    let a = bytes[i]\n    let b = bytes[i + 1]\n    let c = bytes[i + 2]\n    let d = bytes[i - 1]\n    return a + b + c + d\n}\n",
    )
    .expect("source should be written");

    let cranelift = compile_file_with_backend(&root, BuildProfile::Dev, Some("cranelift"))
        .expect("cranelift build should succeed");
    assert_eq!(cranelift.status, "ok");
    let llvm = compile_file_with_backend(&root, BuildProfile::Dev, Some("llvm"))
        .expect("llvm build should succeed");
    assert_eq!(llvm.status, "ok");
    let cranelift_exit = run_native_exit(
        cranelift
            .output
            .as_deref()
            .expect("cranelift artifact output should exist"),
    );
    let llvm_exit = run_native_exit(
        llvm.output
            .as_deref()
            .expect("llvm artifact output should exist"),
    );
    assert_eq!(cranelift_exit, llvm_exit);
    assert_eq!(cranelift_exit, 100);

    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn cross_backend_unsafe_local_function_calls_execute_consistently() {
    let file_name = format!(
        "fozzylang-unsafe-local-backend-parity-{}.fzy",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos()
    );
    let path = std::env::temp_dir().join(file_name);
    std::fs::write(
        &path,
        "fn lang_id(v: i32) -> i32 {\n    return v\n}\nunsafe fn lang_unsafe_id(v: i32) -> i32 {\n    return v\n}\nfn main() -> i32 {\n    let routed = lang_id(7)\n    discard lang_unsafe_id\n    unsafe {\n        discard lang_id(routed)\n    }\n    return routed\n}\n",
    )
    .expect("source should be written");

    let cranelift = compile_file_with_backend(&path, BuildProfile::Dev, Some("cranelift"))
        .expect("cranelift should compile unsafe local-call fixture");
    let llvm = compile_file_with_backend(&path, BuildProfile::Dev, Some("llvm"))
        .expect("llvm should compile unsafe local-call fixture");

    let cranelift_exit = run_native_exit(
        cranelift
            .output
            .as_ref()
            .expect("cranelift output should exist"),
    );
    let llvm_exit = run_native_exit(llvm.output.as_ref().expect("llvm output should exist"));
    assert_eq!(cranelift_exit, 7);
    assert_eq!(llvm_exit, 7);

    let _ = std::fs::remove_file(path);
}

#[test]
fn cross_backend_async_term_and_file_artifacts_remain_identical() {
    let project_name = format!(
        "fozzylang-async-term-file-parity-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos()
    );
    let root = std::env::temp_dir().join(project_name);
    let out_path = root.join("parity-output.json");
    let quoted_out = out_path.to_string_lossy().replace('\"', "\\\"");
    std::fs::create_dir_all(root.join("src")).expect("project dir should be created");
    std::fs::write(
        root.join("fozzy.toml"),
        "[package]\nname=\"backend_parity\"\nversion=\"0.1.0\"\n\n[[target.bin]]\nname=\"backend_parity\"\npath=\"src/main.fzy\"\n",
    )
    .expect("manifest should be written");
    std::fs::write(
        root.join("src/main.fzy"),
        format!(
            "use core.fs;\nuse core.term;\nuse core.thread;\n\nfn worker() -> i32 {{\n    return 5\n}}\n\nfn main() -> i32 {{\n    let handle = spawn(worker)\n    let group = task.group_begin()\n    discard task.group_spawn(group, worker)\n    let direct = join(handle)\n    let grouped = task.group_join_all(group)\n    let payload = map.new()\n    discard map.set(payload, \"direct\", json.str(str.from_i32(direct)))\n    discard map.set(payload, \"grouped\", json.str(str.from_i32(grouped)))\n    discard map.set(payload, \"mode\", json.str(\"parity\"))\n    fs.write_file(\"{quoted_out}\", json.object(payload))\n    discard term.write(\"stdout-parity\\n\")\n    discard term.write_err(\"stderr-parity\\n\")\n    return direct + grouped\n}}\n"
        ),
    )
    .expect("source should be written");

    let cranelift = compile_file_with_backend(&root, BuildProfile::Dev, Some("cranelift"))
        .expect("cranelift build should succeed");
    let llvm = compile_file_with_backend(&root, BuildProfile::Dev, Some("llvm"))
        .expect("llvm build should succeed");

    let _ = std::fs::remove_file(&out_path);
    let cranelift_output = run_native_output(
        cranelift
            .output
            .as_deref()
            .expect("cranelift output should exist"),
    );
    let cranelift_exit = cranelift_output
        .status
        .code()
        .expect("cranelift output should include exit code");
    let cranelift_stdout =
        String::from_utf8(cranelift_output.stdout).expect("cranelift stdout should be utf-8");
    let cranelift_stderr =
        String::from_utf8(cranelift_output.stderr).expect("cranelift stderr should be utf-8");
    let cranelift_artifact =
        std::fs::read_to_string(&out_path).expect("cranelift artifact should exist");

    let _ = std::fs::remove_file(&out_path);
    let llvm_output = run_native_output(llvm.output.as_deref().expect("llvm output should exist"));
    let llvm_exit = llvm_output
        .status
        .code()
        .expect("llvm output should include exit code");
    let llvm_stdout = String::from_utf8(llvm_output.stdout).expect("llvm stdout should be utf-8");
    let llvm_stderr = String::from_utf8(llvm_output.stderr).expect("llvm stderr should be utf-8");
    let llvm_artifact = std::fs::read_to_string(&out_path).expect("llvm artifact should exist");

    assert_eq!(cranelift_exit, llvm_exit);
    assert_eq!(cranelift_exit, 10);
    assert_eq!(cranelift_stdout, llvm_stdout);
    assert_eq!(cranelift_stdout, "stdout-parity\n");
    assert_eq!(cranelift_stderr, llvm_stderr);
    assert_eq!(cranelift_stderr, "stderr-parity\n");
    assert_eq!(cranelift_artifact, llvm_artifact);
    assert!(cranelift_artifact.contains("\"direct\":\"5\""));
    assert!(cranelift_artifact.contains("\"grouped\":\"5\""));

    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn cross_backend_proc_payload_artifacts_remain_identical() {
    let project_name = format!(
        "fozzylang-proc-payload-parity-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos()
    );
    let root = std::env::temp_dir().join(project_name);
    let out_path = root.join("proc-output.json");
    let quoted_out = out_path.to_string_lossy().replace('\"', "\\\"");
    std::fs::create_dir_all(root.join("src")).expect("project dir should be created");
    std::fs::write(
        root.join("fozzy.toml"),
        "[package]\nname=\"backend_proc_parity\"\nversion=\"0.1.0\"\n\n[[target.bin]]\nname=\"backend_proc_parity\"\npath=\"src/main.fzy\"\n",
    )
    .expect("manifest should be written");
    std::fs::write(
        root.join("src/main.fzy"),
        format!(
            "use core.fs;\nuse core.proc;\n\nfn main() -> i32 {{\n    let env_map = proc.env_new()\n    let argv = proc.argv_new()\n    discard proc.argv_push(argv, \"-lc\")\n    discard proc.argv_push(argv, \"printf left; printf right >&2\")\n    let handle = proc.spawn_cmd(\"/bin/sh\", argv, env_map, \"\")\n    let wait_status = proc.wait(handle, 1000)\n    let stdout = proc.stdout(handle)\n    let stderr = proc.stderr(handle)\n    discard proc.close(handle)\n    let payload = map.new()\n    discard map.set(payload, \"wait\", json.str(str.from_i32(wait_status)))\n    discard map.set(payload, \"stdout\", json.str(stdout))\n    discard map.set(payload, \"stderr\", json.str(stderr))\n    fs.write_file(\"{quoted_out}\", json.object(payload))\n    return wait_status\n}}\n"
        ),
    )
    .expect("source should be written");

    let cranelift = compile_file_with_backend(&root, BuildProfile::Dev, Some("cranelift"))
        .expect("cranelift build should succeed");
    let llvm = compile_file_with_backend(&root, BuildProfile::Dev, Some("llvm"))
        .expect("llvm build should succeed");

    let _ = std::fs::remove_file(&out_path);
    let cranelift_output = run_native_output(
        cranelift
            .output
            .as_deref()
            .expect("cranelift output should exist"),
    );
    let cranelift_exit = cranelift_output
        .status
        .code()
        .expect("cranelift output should include exit code");
    let cranelift_stdout =
        String::from_utf8(cranelift_output.stdout).expect("cranelift stdout should be utf-8");
    let cranelift_stderr =
        String::from_utf8(cranelift_output.stderr).expect("cranelift stderr should be utf-8");
    let cranelift_artifact =
        std::fs::read_to_string(&out_path).expect("cranelift artifact should exist");

    let _ = std::fs::remove_file(&out_path);
    let llvm_output = run_native_output(llvm.output.as_deref().expect("llvm output should exist"));
    let llvm_exit = llvm_output
        .status
        .code()
        .expect("llvm output should include exit code");
    let llvm_stdout = String::from_utf8(llvm_output.stdout).expect("llvm stdout should be utf-8");
    let llvm_stderr = String::from_utf8(llvm_output.stderr).expect("llvm stderr should be utf-8");
    let llvm_artifact = std::fs::read_to_string(&out_path).expect("llvm artifact should exist");

    assert_eq!(cranelift_exit, llvm_exit);
    assert_eq!(cranelift_exit, 0);
    assert_eq!(cranelift_stdout, llvm_stdout);
    assert!(cranelift_stdout.is_empty());
    assert_eq!(cranelift_stderr, llvm_stderr);
    assert!(cranelift_stderr.is_empty());
    assert_eq!(cranelift_artifact, llvm_artifact);
    assert!(cranelift_artifact.contains("\"wait\":\"0\""));
    assert!(cranelift_artifact.contains("\"stdout\":\"left\""));
    assert!(cranelift_artifact.contains("\"stderr\":\"right\""));

    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn cross_backend_library_exports_remain_identical() {
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock should be after epoch")
        .as_nanos();
    let llvm_root = std::env::temp_dir().join(format!("fozzylang-lib-parity-llvm-{suffix}"));
    let clif_root = std::env::temp_dir().join(format!("fozzylang-lib-parity-clif-{suffix}"));

    for root in [&llvm_root, &clif_root] {
        std::fs::create_dir_all(root.join("src")).expect("project dir should be created");
        std::fs::write(
            root.join("fozzy.toml"),
            "[package]\nname=\"backend_lib_parity\"\nversion=\"0.1.0\"\n\n[target.lib]\nname=\"backend_lib_parity\"\npath=\"src/lib.fzy\"\n",
        )
        .expect("manifest should be written");
        std::fs::write(
            root.join("src/lib.fzy"),
            "#[ffi_panic(abort)]\npubext c fn add(left: i32, right: i32) -> i32 {\n    return left + right\n}\n\n#[ffi_panic(abort)]\npubext c fn mul(left: i32, right: i32) -> i32 {\n    return left * right\n}\n",
        )
        .expect("source should be written");
    }

    let llvm = compile_library_with_backend(&llvm_root, BuildProfile::Release, Some("llvm"))
        .expect("llvm library build should succeed");
    let cranelift = compile_library_with_backend(&clif_root, BuildProfile::Dev, Some("cranelift"))
        .expect("cranelift library build should succeed");

    let llvm_static_symbols = nm_symbols(
        llvm.static_lib
            .as_deref()
            .expect("llvm static lib should exist"),
    );
    let clif_static_symbols = nm_symbols(
        cranelift
            .static_lib
            .as_deref()
            .expect("cranelift static lib should exist"),
    );
    let llvm_shared_symbols = nm_symbols(
        llvm.shared_lib
            .as_deref()
            .expect("llvm shared lib should exist"),
    );
    let clif_shared_symbols = nm_symbols(
        cranelift
            .shared_lib
            .as_deref()
            .expect("cranelift shared lib should exist"),
    );

    for expected in ["add", "mul"] {
        assert!(
            llvm_static_symbols
                .iter()
                .any(|line| line.contains(expected)),
            "llvm static exports should include {expected}"
        );
        assert!(
            clif_static_symbols
                .iter()
                .any(|line| line.contains(expected)),
            "cranelift static exports should include {expected}"
        );
        assert!(
            llvm_shared_symbols
                .iter()
                .any(|line| line.contains(expected)),
            "llvm shared exports should include {expected}"
        );
        assert!(
            clif_shared_symbols
                .iter()
                .any(|line| line.contains(expected)),
            "cranelift shared exports should include {expected}"
        );
    }

    let llvm_public = llvm_shared_symbols
        .iter()
        .filter(|line| {
            line.contains(" add")
                || line.ends_with(" add")
                || line.contains(" mul")
                || line.ends_with(" mul")
        })
        .cloned()
        .collect::<Vec<_>>();
    let clif_public = clif_shared_symbols
        .iter()
        .filter(|line| {
            line.contains(" add")
                || line.ends_with(" add")
                || line.contains(" mul")
                || line.ends_with(" mul")
        })
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(llvm_public.len(), clif_public.len());

    let _ = std::fs::remove_dir_all(llvm_root);
    let _ = std::fs::remove_dir_all(clif_root);
}

#[test]
fn cross_backend_repr_c_struct_exports_roundtrip_through_real_c_abi() {
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock should be after epoch")
        .as_nanos();
    let llvm_root = std::env::temp_dir().join(format!("fozzylang-abi-struct-llvm-{suffix}"));
    let clif_root = std::env::temp_dir().join(format!("fozzylang-abi-struct-clif-{suffix}"));

    for root in [&llvm_root, &clif_root] {
        std::fs::create_dir_all(root.join("src")).expect("project dir should be created");
        std::fs::write(
            root.join("fozzy.toml"),
            "[package]\nname=\"abi_struct_roundtrip\"\nversion=\"0.1.0\"\n\n[target.lib]\nname=\"abi_struct_roundtrip\"\npath=\"src/lib.fzy\"\n",
        )
        .expect("manifest should be written");
        std::fs::write(
            root.join("src/lib.fzy"),
            "#[repr(C)]\nstruct Packet {\n    left: i32,\n    right: i32,\n}\n\n#[ffi_panic(abort)]\npubext c fn echo(packet: Packet) -> Packet {\n    return packet\n}\n\n#[repr(C)]\nstruct Totals {\n    input_count: i32,\n    js_doubled: i32,\n    callback_total: i32,\n}\n\n#[ffi_panic(abort)]\npubext c fn bridge_click(count: i32) -> Totals {\n    return Totals {\n        input_count: count,\n        js_doubled: count * 2,\n        callback_total: count + 11,\n    }\n}\n",
        )
        .expect("source should be written");
    }

    let llvm = compile_library_with_backend(&llvm_root, BuildProfile::Release, Some("llvm"))
        .expect("llvm library build should succeed");
    let cranelift = compile_library_with_backend(&clif_root, BuildProfile::Dev, Some("cranelift"))
        .expect("cranelift library build should succeed");
    let host_source = r#"
#include <stdint.h>

typedef struct Packet {
  int32_t left;
  int32_t right;
} Packet;

typedef struct Totals {
  int32_t input_count;
  int32_t js_doubled;
  int32_t callback_total;
} Totals;

Packet echo(Packet packet);
Totals bridge_click(int32_t count);

int main(void) {
  Packet packet = {7, 9};
  Packet echoed = echo(packet);
  if (echoed.left != 7 || echoed.right != 9) return 11;
  Totals totals = bridge_click(5);
  if (totals.input_count != 5) return 13;
  if (totals.js_doubled != 10) return 17;
  if (totals.callback_total != 16) return 19;
  return 0;
}
"#;

    compile_and_run_c_host(
        host_source,
        llvm.static_lib
            .as_deref()
            .expect("llvm static lib should exist"),
        &llvm_root,
    );
    compile_and_run_c_host(
        host_source,
        cranelift
            .static_lib
            .as_deref()
            .expect("cranelift static lib should exist"),
        &clif_root,
    );

    let _ = std::fs::remove_dir_all(llvm_root);
    let _ = std::fs::remove_dir_all(clif_root);
}

#[test]
fn cross_backend_handle_matrix_runtime_executes_consistently() {
    let project_name = format!(
        "fozzylang-handle-matrix-parity-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos()
    );
    let root = std::env::temp_dir().join(project_name);
    let out_path = root.join("handle-matrix-output.json");
    let quoted_out = out_path.to_string_lossy().replace('\"', "\\\"");
    std::fs::create_dir_all(root.join("src")).expect("project dir should be created");
    std::fs::write(
        root.join("fozzy.toml"),
        "[package]\nname=\"backend_handle_matrix\"\nversion=\"0.1.0\"\n\n[[target.bin]]\nname=\"backend_handle_matrix\"\npath=\"src/main.fzy\"\n",
    )
    .expect("manifest should be written");
    std::fs::write(
        root.join("src/main.fzy"),
        format!(
            "use core.fs;\nuse core.term;\n\nfn main() -> i32 {{\n    let array_payload = json.parse(\"[1,2,3]\")\n    let items = json.to_list(array_payload)\n    let object_payload = json.parse(\"{{\\\"left\\\":\\\"1\\\",\\\"right\\\":\\\"2\\\"}}\")\n    let table = json.to_map(object_payload)\n    let total = list.len(items) + map.len(table)\n    let summary = map.new()\n    discard map.set(summary, \"total\", json.str(str.from_i32(total)))\n    let encoded = json.object(summary)\n    fs.write_file(\"{quoted_out}\", encoded)\n    discard term.write(\"handle-matrix-parity\\n\")\n    return total\n}}\n"
        ),
    )
    .expect("source should be written");

    let cranelift = compile_file_with_backend(&root, BuildProfile::Dev, Some("cranelift"))
        .expect("cranelift build should succeed");
    let llvm = compile_file_with_backend(&root, BuildProfile::Dev, Some("llvm"))
        .expect("llvm build should succeed");

    let _ = std::fs::remove_file(&out_path);
    let cranelift_output = run_native_output(
        cranelift
            .output
            .as_deref()
            .expect("cranelift output should exist"),
    );
    let cranelift_exit = cranelift_output
        .status
        .code()
        .expect("cranelift output should include exit code");
    let cranelift_stdout =
        String::from_utf8(cranelift_output.stdout).expect("cranelift stdout should be utf-8");
    let cranelift_stderr =
        String::from_utf8(cranelift_output.stderr).expect("cranelift stderr should be utf-8");
    let cranelift_artifact =
        std::fs::read_to_string(&out_path).expect("cranelift artifact should exist");

    let _ = std::fs::remove_file(&out_path);
    let llvm_output = run_native_output(llvm.output.as_deref().expect("llvm output should exist"));
    let llvm_exit = llvm_output
        .status
        .code()
        .expect("llvm output should include exit code");
    let llvm_stdout = String::from_utf8(llvm_output.stdout).expect("llvm stdout should be utf-8");
    let llvm_stderr = String::from_utf8(llvm_output.stderr).expect("llvm stderr should be utf-8");
    let llvm_artifact = std::fs::read_to_string(&out_path).expect("llvm artifact should exist");

    assert_eq!(cranelift_exit, llvm_exit);
    assert!(cranelift_exit >= 0);
    assert_eq!(cranelift_stdout, llvm_stdout);
    assert_eq!(cranelift_stdout, "handle-matrix-parity\n");
    assert_eq!(cranelift_stderr, llvm_stderr);
    assert!(cranelift_stderr.is_empty());
    assert_eq!(cranelift_artifact, llvm_artifact);
    assert!(cranelift_artifact.contains("\"total\":"));

    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn cross_backend_defer_executes_on_safe_scope_return_in_lifo_order() {
    let file_name = format!(
        "fozzylang-defer-safe-scope-lifo-{}.fzy",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos()
    );
    let path = std::env::temp_dir().join(file_name);
    std::fs::write(
        &path,
        "static mut TRACE: i32 = 0;\nfn mark(v: i32) -> i32 {\n    TRACE = (TRACE * 10) + v;\n    return 0\n}\nfn scoped() -> i32 {\n    defer mark(1)\n    if true {\n        defer mark(2)\n        return 5\n    }\n    return 0\n}\nfn main() -> i32 {\n    return scoped() + TRACE\n}\n",
    )
    .expect("source should be written");

    let cranelift = compile_file_with_backend(&path, BuildProfile::Dev, Some("cranelift"))
        .expect("cranelift should compile safe-scope defer fixture");
    let llvm = compile_file_with_backend(&path, BuildProfile::Dev, Some("llvm"))
        .expect("llvm should compile safe-scope defer fixture");

    let cranelift_exit = run_native_exit(
        cranelift
            .output
            .as_ref()
            .expect("cranelift output should exist"),
    );
    let llvm_exit = run_native_exit(llvm.output.as_ref().expect("llvm output should exist"));
    assert_eq!(cranelift_exit, 26);
    assert_eq!(llvm_exit, 26);

    let _ = std::fs::remove_file(path);
}

#[test]
fn cross_backend_defer_executes_inside_unsafe_block_before_return() {
    let file_name = format!(
        "fozzylang-defer-unsafe-block-return-{}.fzy",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos()
    );
    let path = std::env::temp_dir().join(file_name);
    std::fs::write(
        &path,
        "static mut TRACE: i32 = 0;\nfn mark(v: i32) -> i32 {\n    TRACE = (TRACE * 10) + v;\n    return 0\n}\nfn main() -> i32 {\n    unsafe {\n        defer mark(1)\n        defer mark(2)\n    }\n    return 5 + TRACE\n}\n",
    )
    .expect("source should be written");

    let cranelift = compile_file_with_backend(&path, BuildProfile::Dev, Some("cranelift"))
        .expect("cranelift should compile unsafe-block defer fixture");
    let llvm = compile_file_with_backend(&path, BuildProfile::Dev, Some("llvm"))
        .expect("llvm should compile unsafe-block defer fixture");

    let cranelift_exit = run_native_exit(
        cranelift
            .output
            .as_ref()
            .expect("cranelift output should exist"),
    );
    let llvm_exit = run_native_exit(llvm.output.as_ref().expect("llvm output should exist"));
    assert_eq!(cranelift_exit, 26);
    assert_eq!(llvm_exit, 26);

    let _ = std::fs::remove_file(path);
}

#[test]
fn verify_non_exhaustive_match_anchors_to_match_site() {
    let file_name = format!(
        "fozzylang-non-exhaustive-match-anchor-{}.fzy",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos()
    );
    let path = std::env::temp_dir().join(file_name);
    std::fs::write(
        &path,
        "enum State { Ready, Waiting, Done }\n\nfn main(flag: bool) -> i32 {\n    let current = if flag { State::Ready } else { State::Waiting };\n    match current {\n        State::Ready => return 1,\n        _ if flag => return 2,\n    }\n}\n",
    )
    .expect("source should be written");

    let output = verify_file(&path).expect("verify should succeed with diagnostics");
    let diagnostic = output
        .diagnostic_details
        .iter()
        .find(|diag| {
            diag.message
                .contains("non-exhaustive match for enum `State`")
        })
        .expect("non-exhaustive diagnostic should be present");
    let span = diagnostic
        .span
        .as_ref()
        .expect("non-exhaustive diagnostic should be anchored");
    assert_eq!(span.start_line, 5);
    assert_eq!(diagnostic.snippet.as_deref(), Some("    match current {"));

    let _ = std::fs::remove_file(path);
}

#[test]
fn verify_process_namespace_migration_matches_verifier_guidance() {
    let file_name = format!(
        "fozzylang-process-namespace-guidance-{}.fzy",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos()
    );
    let path = std::env::temp_dir().join(file_name);
    std::fs::write(
        &path,
        "fn main() {\n    discard process.run(\"echo hi\");\n    return;\n}\n",
    )
    .expect("source should be written");

    let output = verify_file(&path).expect("verify should succeed with diagnostics");
    let diagnostic = output
        .diagnostic_details
        .iter()
        .find(|diag| {
            diag.message
                .contains("native backend cannot execute unresolved call `process.run`")
        })
        .expect("native unresolved-call diagnostic should be present");
    let help = diagnostic.help.as_deref().unwrap_or_default();
    assert!(help.contains("migrate to `proc.run`"));
    assert!(!help.contains("proc.stdout"));

    let _ = std::fs::remove_file(path);
}

#[test]
fn verify_thread_boundary_borrowed_return_reports_thread_specific_help() {
    let file_name = format!(
        "fozzylang-thread-boundary-borrowed-return-{}.fzy",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos()
    );
    let path = std::env::temp_dir().join(file_name);
    std::fs::write(
        &path,
        "async fn worker(v: &'a i32) -> &'a i32 {\n    return v\n}\nfn main() -> i32 {\n    return 0\n}\n",
    )
    .expect("source should be written");

    let output = verify_file(&path).expect("verify should succeed with diagnostics");
    let diagnostic = output
        .diagnostic_details
        .iter()
        .find(|diag| {
            diag.message
                .contains("returns borrowed reference across thread-capable boundary")
        })
        .expect("thread-boundary borrowed-return diagnostic should be present");
    let help = diagnostic.help.as_deref().unwrap_or_default();
    assert!(help.contains("return owned values or a Send/Sync-safe handle"));
    assert!(!help.contains("capability token parameters"));
    let _ = diagnostic
        .code
        .as_deref()
        .expect("thread-boundary borrowed-return diagnostic should carry stable code");

    let _ = std::fs::remove_file(path);
}

#[test]
fn verify_thread_boundary_mutable_param_reports_send_sync_wrapper_guidance() {
    let file_name = format!(
        "fozzylang-thread-boundary-mutable-param-{}.fzy",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos()
    );
    let path = std::env::temp_dir().join(file_name);
    std::fs::write(
        &path,
        "async fn worker(v: &'a mut i32) -> i32 {\n    discard v\n    return 0\n}\nfn main() -> i32 {\n    return 0\n}\n",
    )
    .expect("source should be written");

    let output = verify_file(&path).expect("verify should succeed with diagnostics");
    let diagnostic = output
        .diagnostic_details
        .iter()
        .find(|diag| {
            diag.message
                .contains("requires Send/Sync-safe wrapper before thread crossing")
        })
        .expect("thread-boundary mutable-param diagnostic should be present");
    let help = diagnostic.help.as_deref().unwrap_or_default();
    assert!(help.contains("wrap borrowed references/pointers"));
    assert!(!help.contains("capability token parameters"));
    let _ = diagnostic
        .code
        .as_deref()
        .expect("thread-boundary mutable-param diagnostic should carry stable code");

    let _ = std::fs::remove_file(path);
}

#[test]
fn verify_thread_boundary_shared_param_reports_send_sync_wrapper_guidance() {
    let file_name = format!(
        "fozzylang-thread-boundary-shared-param-{}.fzy",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after epoch")
            .as_nanos()
    );
    let path = std::env::temp_dir().join(file_name);
    std::fs::write(
        &path,
        "use core.thread;\nasync fn worker(v: &'a i32) -> i32 {\n    discard v\n    return 0\n}\nfn main() -> i32 {\n    return 0\n}\n",
    )
    .expect("source should be written");

    let output = verify_file(&path).expect("verify should succeed with diagnostics");
    let diagnostic = output
        .diagnostic_details
        .iter()
        .find(|diag| {
            diag.message
                .contains("parameter `v` requires Send/Sync-safe wrapper before thread crossing")
        })
        .expect("thread-boundary shared-param diagnostic should be present");
    let help = diagnostic.help.as_deref().unwrap_or_default();
    assert!(help.contains("wrap borrowed references/pointers"));
    assert!(!help.contains("capability token parameters"));

    let _ = std::fs::remove_file(path);
}

#[test]
fn cross_backend_return_match_evaluates_values_before_deferred_cleanup() {
    let root = std::env::temp_dir().join(format!(
        "fozzylang-return-match-cleanup-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("main.fzy");
    std::fs::write(
        &path,
        r#"
static mut TRACE: i32 = 0;
fn mark(v: i32) -> i32 { TRACE = TRACE * 10 + v; return 0 }
fn read() -> i32 { return TRACE }
fn choose(x: i32) -> i32 {
    defer mark(1)
    defer mark(2)
    return (match x {
        1 => if x > 0 { match x { 1 => read() + 41, _ => 99, } } else { 98 },
        _ if x > 2 => read() + 17,
        _ => read() + 9,
    })
}
fn statement(x: i32) -> i32 {
    defer mark(3)
    match x {
        1 => return read() + 5,
        _ if x > 2 => return read() + 6,
        _ => return read() + 7,
    }
}
fn main() -> i32 {
    let a = choose(1)
    if a != 41 || TRACE != 21 { return 1 }
    TRACE = 0
    let b = choose(3)
    if b != 17 || TRACE != 21 { return 2 }
    TRACE = 0
    let c = choose(0)
    if c != 9 || TRACE != 21 { return 3 }
    TRACE = 0
    let d = statement(1)
    if d != 5 || TRACE != 3 { return 4 }
    TRACE = 0
    let e = statement(3)
    if e != 6 || TRACE != 3 { return 5 }
    TRACE = 0
    let f = statement(0)
    if f != 7 || TRACE != 3 { return 6 }
    return 42
}
"#,
    )
    .unwrap();
    for backend in ["cranelift", "llvm"] {
        let compiled = compile_file_with_backend(&path, BuildProfile::Dev, Some(backend))
            .expect("return-match fixture should compile");
        assert_eq!(compiled.status, "ok", "{backend}: {compiled:?}");
        let output = run_native_output(compiled.output.as_deref().unwrap());
        assert_eq!(output.status.code(), Some(42), "{backend}: {output:?}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cross_backend_fzbounds_reuses_ring_storage_and_checks_capacity() {
    let root = std::env::temp_dir().join(format!(
        "fozzylang-bounds-storage-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join("fozzy.toml"),
        "[package]\nname=\"bounds_storage\"\nversion=\"0.1.0\"\n[[target.bin]]\nname=\"bounds_storage\"\npath=\"src/main.fzy\"\n[deps]\nfzbounds={}\n").unwrap();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/fzbounds_storage/main.fzy");
    std::fs::copy(fixture, root.join("src/main.fzy")).unwrap();
    for backend in ["cranelift", "llvm"] {
        let compiled = compile_file_with_backend(&root, BuildProfile::Dev, Some(backend)).unwrap();
        assert_eq!(compiled.status, "ok", "{backend}: {compiled:?}");
        let output = run_native_output(compiled.output.as_deref().unwrap());
        assert_eq!(output.status.code(), Some(42), "{backend}: {output:?}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cross_backend_projects_fields_of_returned_and_nested_structs() {
    let root = std::env::temp_dir().join(format!(
        "fozzylang-call-projection-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("main.fzy");
    std::fs::write(
        &path,
        r#"
struct Pair { left: i32, right: i32 }
struct Outer { pair: Pair }
static mut CALLS: i32 = 0;
fn make() -> Pair { CALLS += 1; return Pair { left: 7, right: 35 } }
fn outer() -> Outer { return Outer { pair: make() } }
fn main() -> i32 {
    if make().right != 35 || CALLS != 1 { return 1 }
    if (make()).left != 7 || CALLS != 2 { return 2 }
    let count = CALLS
    if outer().pair.right != 35 { return 3 }
    if CALLS != count + 1 { return 4 }
    let after = CALLS
    if true || make().right == 0 { }
    if false && make().right == 0 { return 5 }
    if CALLS != after { return 6 }
    let mut pair = Pair { left: 0, right: 0 }
    pair = Pair { left: make().left, right: 35 }
    if pair.left != 7 || CALLS != after + 1 { return 7 }
    return 42
}
"#,
    )
    .unwrap();
    for backend in ["cranelift", "llvm"] {
        let compiled = compile_file_with_backend(&path, BuildProfile::Dev, Some(backend)).unwrap();
        assert_eq!(compiled.status, "ok", "{backend}: {compiled:?}");
        let output = run_native_output(compiled.output.as_deref().unwrap());
        assert_eq!(output.status.code(), Some(42), "{backend}: {output:?}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cross_backend_manual_memory_apis_track_owners_and_enforce_freeze() {
    let root = std::env::temp_dir().join(format!(
        "fozzylang-manual-memory-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("lib.fzy");
    std::fs::write(
        &path,
        r#"
use core.mem;
fn work() -> i32 {
    let p = alloc(17)
    defer free(p)
    let z = mem.alloc_zeroed(19)
    defer free(z)
    let a = mem.alloc_aligned(23, 64)
    defer free(a)
    if mem.is_null(p) == 1 || mem.is_null(z) == 1 || mem.is_null(a) == 1 { return 7 }
    let rejected = mem.alloc_aligned(16, 3)
    defer free(rejected)
    if mem.is_null(rejected) != 1 { return 8 }
    if mem.live_bytes() != 59 { return 1 }
    if mem.live_allocations() != 3 { return 2 }
    if mem.peak_bytes() < 59 { return 3 }
    return 0
}
#[ffi_panic(abort)]
pubext c fn probe() -> i32 {
    let code = work()
    if code != 0 { return code }
    if mem.live_bytes() != 0 || mem.live_allocations() != 0 { return 4 }
    mem.freeze()
    if mem.is_frozen() != 1 { return 5 }
    mem.unfreeze()
    if mem.is_frozen() != 0 { return 6 }
    return 42
}
"#,
    )
    .unwrap();
    let host = r#"
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <pthread.h>
int32_t probe(void);
uintptr_t fz_native_alloc(uintptr_t);
uintptr_t fz_native_mem_alloc_zeroed(uintptr_t);
uintptr_t fz_native_mem_alloc_aligned(uintptr_t, uintptr_t);
void fz_native_free(uintptr_t);
void fz_native_mem_freeze(void);
void fz_native_mem_unfreeze(void);
uintptr_t fz_native_mem_live_bytes(void);
uintptr_t fz_native_mem_live_allocations(void);
static void* worker(void* unused) {
    (void)unused;
    for (int i = 0; i < 1000; i++) {
        uintptr_t p = fz_native_mem_alloc_zeroed(97);
        if (!p) return (void*)1;
        memset((void*)p, i & 255, 97);
        fz_native_free(p);
    }
    return NULL;
}
int main(void) {
    if (probe() != 42) return 10;
    uintptr_t z = fz_native_mem_alloc_zeroed(257);
    if (!z || z % 16) return 11;
    for (int i = 0; i < 257; i++) if (((unsigned char*)z)[i]) return 12;
    uintptr_t a = fz_native_mem_alloc_aligned(1024, 256);
    if (!a || a % 256) return 13;
    memset((void*)a, 0x5a, 1024);
    if (fz_native_mem_live_bytes() != 1281 || fz_native_mem_live_allocations() != 2) return 14;
    for (uintptr_t alignment = 0; alignment < sizeof(void*); alignment++)
        if (fz_native_mem_alloc_aligned(8, alignment)) return 15;
    if (fz_native_mem_alloc_aligned(8, 24)) return 16;
    if (fz_native_alloc(UINTPTR_MAX) || fz_native_mem_alloc_aligned(UINTPTR_MAX, 64)) return 17;
    fz_native_mem_freeze();
    if (fz_native_alloc(1) || fz_native_mem_alloc_zeroed(1) || fz_native_mem_alloc_aligned(1, 64)) return 18;
    fz_native_free(z);
    if (fz_native_mem_live_bytes() != 1024) return 19;
    fz_native_mem_unfreeze();
    fz_native_free(a);
    uintptr_t empty = fz_native_alloc(0);
    if (!empty || fz_native_mem_live_bytes() != 0 || fz_native_mem_live_allocations() != 1) return 20;
    fz_native_free(empty);
    pthread_t threads[8];
    for (int i = 0; i < 8; i++) if (pthread_create(&threads[i], NULL, worker, NULL)) return 21;
    for (int i = 0; i < 8; i++) {
        void* result = NULL;
        if (pthread_join(threads[i], &result) || result) return 22;
    }
    if (fz_native_mem_live_bytes() || fz_native_mem_live_allocations()) return 23;
    return 0;
}
"#;
    for backend in ["cranelift", "llvm"] {
        let compiled =
            compile_library_with_backend(&path, BuildProfile::Dev, Some(backend)).unwrap();
        assert_eq!(compiled.status, "ok", "{backend}: {compiled:?}");
        compile_and_run_c_host(host, compiled.static_lib.as_deref().unwrap(), &root);
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn manual_memory_apis_preserve_leak_and_freeze_diagnostics() {
    let root = std::env::temp_dir().join(format!(
        "fozzylang-manual-memory-reject-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("main.fzy");
    for allocation in ["mem.alloc_zeroed(16)", "mem.alloc_aligned(16, 64)"] {
        std::fs::write(
            &path,
            format!("use core.mem;\nfn main() -> i32 {{ let p = {allocation}; return 0 }}"),
        )
        .unwrap();
        let checked = verify_file(&path).unwrap();
        assert!(
            checked
                .diagnostic_details
                .iter()
                .any(|item| item.message.contains("leaks allocation")),
            "{checked:?}"
        );
        std::fs::write(&path, format!("use core.mem;\nfn main() -> i32 {{ mem.freeze(); let p = {allocation}; free(p); return 0 }}")).unwrap();
        let compiled =
            compile_file_with_backend(&path, BuildProfile::Verify, Some("cranelift")).unwrap();
        assert_eq!(
            compiled.status, "error",
            "frozen allocation must be rejected: {compiled:?}"
        );
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cross_backend_native_workers_overlap_at_a_host_barrier() {
    let root = std::env::temp_dir().join(format!(
        "fozzylang-parallel-overlap-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("lib.fzy");
    std::fs::write(
        &path,
        r#"
use core.thread;
ext c fn rendezvous() -> i32;
fn worker() -> i32 { return rendezvous() }
#[ffi_panic(abort)]
pubext c fn probe() -> i32 {
    let first = spawn(worker)
    let second = spawn(worker)
    let a = join(first)
    let b = join(second)
    return a + b
}
"#,
    )
    .unwrap();
    let host = r#"
#include <stdint.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>
int32_t probe(void);
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t ready = PTHREAD_COND_INITIALIZER;
static int arrived = 0;
static pthread_t workers[2];
int32_t rendezvous(void) {
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += 10;
    pthread_mutex_lock(&lock);
    int index = arrived++;
    if (index >= 2) { pthread_mutex_unlock(&lock); return -100; }
    workers[index] = pthread_self();
    pthread_cond_broadcast(&ready);
    while (arrived < 2) {
        if (pthread_cond_timedwait(&ready, &lock, &deadline)) {
            pthread_mutex_unlock(&lock);
            return -100;
        }
    }
    int valid = !pthread_equal(workers[0], workers[1]);
    pthread_mutex_unlock(&lock);
    return valid ? 21 : -100;
}
int main(void) {
    alarm(30);
    return probe() == 42 && !pthread_equal(workers[0], pthread_self()) && !pthread_equal(workers[1], pthread_self()) ? 0 : 1;
}
"#;
    for backend in ["cranelift", "llvm"] {
        let compiled =
            compile_library_with_backend(&path, BuildProfile::Dev, Some(backend)).unwrap();
        assert_eq!(compiled.status, "ok", "{backend}: {compiled:?}");
        compile_and_run_c_host(host, compiled.static_lib.as_deref().unwrap(), &root);
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn native_task_runtime_reclaims_workers_and_serializes_group_cancellation() {
    let root = std::env::temp_dir().join(format!(
        "fozzylang-task-detach-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let shim =
        render_native_runtime_shim(&[], &["worker".into(), "negative_worker".into()], &[], &[]);
    let source = format!(
        r#"
#include <pthread.h>
static int detach_calls = 0;
static int tracked_detach(pthread_t thread) {{
    detach_calls++;
    return pthread_detach(thread);
}}
#include <errno.h>
static int inject_join_error = 0;
static int tracked_join(pthread_t thread, void** result) {{
    if (inject_join_error) {{ inject_join_error = 0; return EINVAL; }}
    return pthread_join(thread, result);
}}
#define pthread_detach tracked_detach
#define pthread_join tracked_join
{shim}
int32_t worker(void) {{ return 42; }}
int32_t negative_worker(void) {{ return -3; }}
#include <stdatomic.h>
static atomic_int producer_ready;
static void* produce(void* value) {{
    int group = (int)(intptr_t)value;
    atomic_store(&producer_ready, 1);
    for (int i = 0; i < 32; i++) if (fz_native_task_group_spawn(group, 1) < 1) break;
    return NULL;
}}
int main(void) {{
    alarm(30);
    for (int i = 0; i < 512; i++) {{
        int handle = fz_native_spawn(1);
        if (handle < 1) return 1;
        while (fz_native_task_result(handle) == -2) usleep(100);
        if (fz_native_task_result(handle) != 42) return 2;
        if (fz_native_detach(handle) != 0) return 3;
        if (fz_native_task_result(handle) != -1) return 4;
    }}
    return detach_calls == 512 && fz_spawn_active_count == 0 ? 0 : 5;
}}
"#
    );
    let c_path = root.join("host.c");
    let binary = root.join("host");
    std::fs::write(&c_path, source).unwrap();
    let output = std::process::Command::new("cc")
        .arg(&c_path)
        .args(["-pthread", "-lm", "-ldl", "-o"])
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(run_native_exit(&binary), 0);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cross_backend_trait_defaults_generics_async_and_unsafe_methods() {
    let root = std::env::temp_dir().join(format!(
        "fozzylang-trait-methods-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("main.fzy");
    std::fs::write(
        &path,
        include_str!("../../../../../tests/fixtures/trait_methods/main.fzy"),
    )
    .unwrap();
    let release = compile_file_with_backend(&path, BuildProfile::Release, Some("llvm")).unwrap();
    assert_eq!(release.status, "ok", "{release:?}");
    assert_eq!(run_native_exit(release.output.as_deref().unwrap()), 52);
    let original = std::fs::read_to_string(&path).unwrap();
    for overrides in [false, true] {
        let source = if overrides {
            original.replace("impl Compute for Counter {", "impl Compute for Counter {\nfn identity<U>(value: U) -> U { return value }\nasync fn step(value: i32) -> i32 { return value + 1 }")
        } else {
            original.clone()
        };
        std::fs::write(&path, source).unwrap();
        for backend in ["cranelift", "llvm"] {
            let compiled =
                compile_file_with_backend(&path, BuildProfile::Dev, Some(backend)).unwrap();
            assert_eq!(compiled.status, "ok", "{backend}: {compiled:?}");
            assert_eq!(
                run_native_exit(compiled.output.as_deref().unwrap()),
                52,
                "{backend}"
            );
        }
    }
    let (definitions, entry) = original.split_once("async fn main()").unwrap();
    std::fs::write(root.join("compute.fzy"), definitions).unwrap();
    std::fs::write(
        &path,
        format!(
            "mod compute;\nasync fn main(){}",
            entry.replace("Counter", "compute.Counter")
        ),
    )
    .unwrap();
    for backend in ["cranelift", "llvm"] {
        let compiled = compile_file_with_backend(&path, BuildProfile::Dev, Some(backend)).unwrap();
        assert_eq!(compiled.status, "ok", "{backend}: {compiled:?}");
        assert_eq!(
            run_native_exit(compiled.output.as_deref().unwrap()),
            52,
            "{backend}"
        );
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cross_backend_nested_conditional_values_preserve_branch_results() {
    let root = std::env::temp_dir().join(format!(
        "fzy-nested-conditional-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("main.fzy");
    std::fs::write(
        &path,
        r#"
static mut TRACE: i32 = 0;
fn mark(value: i32) -> i32 { TRACE = TRACE * 10 + value; return value }
fn select(outer: i32, inner: i32) -> i32 {
    return if outer == 1 { if inner == 1 { mark(1) } else { mark(2) } }
        else { if inner == 1 { mark(3) } else { if inner == 2 { mark(4) } else { mark(5) } } }
}
fn main() -> i32 {
    if select(1, 1) != 1 { return 11 }
    if select(1, 0) != 2 { return 12 }
    if select(0, 1) != 3 { return 13 }
    if select(0, 2) != 4 { return 14 }
    if select(0, 0) != 5 { return 15 }
    if TRACE != 12345 { return 16 }
    let mode = str.concat("str", "ict")
    let value = if mode == "" { if mode == "strict" { 1 } else { 0 } }
        else { if mode == "strict" { 1 } else { 0 } }
    if value != 1 { return 17 }
    return 42
}
"#,
    )
    .unwrap();
    for backend in ["cranelift", "llvm"] {
        let compiled = compile_file_with_backend(&path, BuildProfile::Dev, Some(backend)).unwrap();
        assert_eq!(compiled.status, "ok", "{backend}: {compiled:?}");
        let output = run_native_output(compiled.output.as_deref().unwrap());
        assert_eq!(output.status.code(), Some(42), "{backend}: {output:?}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cross_backend_fixed_array_access_checks_full_width_indices() {
    let root = std::env::temp_dir().join(format!(
        "fzy-array-bounds-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("main.fzy");
    let valid = r#"
static mut TRACE: i32 = 0;
static mut CALLS: i32 = 0;
fn mark(value: i32) -> i32 { TRACE = TRACE * 10 + value; return value }
fn index() -> usize { CALLS = CALLS + 1; return 1 }
fn read(values: [i32; 2], idx: usize) -> i32 { return values[idx] }
fn main() -> i32 {
    let mut values = [mark(1), mark(2)]
    if TRACE != 12 { return 11 }
    values = [mark(3), mark(4)]
    if TRACE != 1234 { return 12 }
    if values[index()] != 4 || CALLS != 1 { return 13 }
    values[index()] = 9
    if values[1] != 9 || CALLS != 2 { return 14 }
    if read(values, 1) != 9 { return 15 }
    let mut floats = [1.25, 2.5]
    floats[1] = 3.75
    if floats[1] != 3.75 { return 16 }
    return 42
}
"#;
    let cases = [
        "let values = [11, 22]; let idx = -1; return values[idx]",
        "let values = [11, 22]; let idx = 2; return values[idx]",
        "let values = [11, 22]; let idx: usize = 4294967296; return values[idx]",
        "let mut values = [11, 22]; let idx = -1; values[idx] = 7; return 0",
        "let mut values = [11, 22]; let idx = 2; values[idx] = 7; return 0",
        "let mut values = [11, 22]; let idx: usize = 4294967296; values[idx] = 7; return 0",
        "let values: [i32; 0] = []; return values[0]",
        "let values = [11, 22]; return read(values, 2)",
        "let values = [11, 22]; return read(values, 4294967296)",
        "let values = [11, 22]; let mut idx = 2; if opaque() == 1 { idx += 1; if idx == 2 { idx = 0 } } return values[idx]",
    ];
    for backend in ["cranelift", "llvm"] {
        for profile in [BuildProfile::Dev, BuildProfile::Release] {
            std::fs::write(&path, valid).unwrap();
            let compiled = compile_file_with_backend(&path, profile, Some(backend)).unwrap();
            assert_eq!(compiled.status, "ok", "{backend}: {compiled:?}");
            let output = run_native_output(compiled.output.as_deref().unwrap());
            assert_eq!(output.status.code(), Some(42), "{backend}: {output:?}");
        }
        let mut source = String::from("use core.env; fn read(values: [i32; 2], idx: usize) -> i32 { return values[idx] } fn opaque() -> i32 { return 0 } fn main() -> i32 { let selected = env.get(\"FZY_ARRAY_BOUNDS_CASE\")\n");
        for (case, body) in cases.iter().enumerate() {
            // Distinct names also exercise the real per-binding type metadata.
            let body = body
                .replace("values", &format!("values_{case}"))
                .replace("idx", &format!("idx_{case}"));
            source.push_str(&format!("if selected == \"{case}\" {{ {body} }}\n"));
        }
        source.push_str("return 99 }");
        std::fs::write(&path, source).unwrap();
        for profile in [BuildProfile::Dev, BuildProfile::Release] {
            let compiled = compile_file_with_backend(&path, profile, Some(backend)).unwrap();
            assert_eq!(compiled.status, "ok", "{backend}: {compiled:?}");
            for (case, body) in cases.iter().enumerate() {
                let output = Command::new(compiled.output.as_deref().unwrap())
                    .env("FZY_ARRAY_BOUNDS_CASE", case.to_string())
                    .output()
                    .unwrap();
                use std::os::unix::process::ExitStatusExt;
                assert!(
                    matches!(output.status.signal(), Some(4) | Some(5)),
                    "{backend}, {body}: invalid index did not trap: {output:?}"
                );
            }
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cross_backend_computed_arrays_preserve_storage_order_and_bounds() {
    use std::os::unix::process::ExitStatusExt;
    let root = std::env::temp_dir().join(format!(
        "fzy-computed-arrays-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("main.fzy");
    let source = r#"
use core.env;
use core.simd;
static mut TRACE: i32 = 0;
fn mark(value: i32) -> i32 { TRACE = TRACE * 10 + value; return value }
fn numbers() -> [i32; 2] { discard mark(1); defer mark(2); return [11, 22] }
fn wrong() -> [i32; 2] { discard mark(9); return [99, 99] }
fn index() -> usize { discard mark(3); return 1 }
fn choose() -> i32 { discard mark(4); return 1 }
fn floats() -> [f64; 2] { return [1.25, 2.5] }
fn vectors() -> [i32x4; 2] { return [simd.i32x4_splat(4), simd.i32x4_splat(7)] }
fn main() -> i32 {
    let selected = env.get("FZY_COMPUTED_ARRAY_CASE")
    if selected == "returned" { return numbers()[2] }
    if selected == "literal" { return [11, 22][-1] }
    if selected == "conditional" { let huge: usize = 4294967296; return (if choose() == 1 { numbers() } else { wrong() })[huge] }
    let first = numbers()[index()]
    if first != 22 || TRACE != 123 { return 11 }
    TRACE = 0
    let second = [mark(4), mark(5)][index()]
    if second != 5 || TRACE != 453 { return 12 }
    TRACE = 0
    let third = (if choose() == 1 { numbers() } else { wrong() })[index()]
    if third != 22 || TRACE != 4123 { return 13 }
    TRACE = 0
    let fourth = (if choose() == 0 { wrong() } else { numbers() })[index()]
    if fourth != 22 || TRACE != 4123 { return 14 }
    TRACE = 0
    let saved = if choose() == 1 { numbers() } else { wrong() }
    if saved[index()] != 22 || TRACE != 4123 { return 15 }
    let local = [31, 32]
    if (local)[1] != 32 { return 16 }
    if floats()[1] != 2.5 { return 17 }
    if simd.i32x4_lane2(vectors()[1]) != 7 { return 18 }
    let vector_array = [simd.i32x4_splat(8), simd.i32x4_splat(9)]
    if simd.i32x4_lane3(vector_array[1]) != 9 { return 19 }
    return 42
}
"#;
    std::fs::write(&path, source).unwrap();
    for backend in ["cranelift", "llvm"] {
        for profile in [BuildProfile::Dev, BuildProfile::Release] {
            let compiled = compile_file_with_backend(&path, profile, Some(backend)).unwrap();
            assert_eq!(compiled.status, "ok", "{backend}: {compiled:?}");
            let binary = compiled.output.as_deref().unwrap();
            let output = Command::new(binary)
                .env_remove("FZY_COMPUTED_ARRAY_CASE")
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(42), "{backend}: {output:?}");
            for case in ["returned", "literal", "conditional"] {
                let output = Command::new(binary)
                    .env("FZY_COMPUTED_ARRAY_CASE", case)
                    .output()
                    .unwrap();
                assert!(
                    matches!(output.status.signal(), Some(4) | Some(5)),
                    "{backend}, {case}: {output:?}"
                );
            }
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cross_backend_array_copies_and_return_snapshots_are_independent() {
    let root = std::env::temp_dir().join(format!(
        "fzy-array-ownership-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("main.fzy");
    std::fs::write(
        &path,
        r#"
use core.simd;
fn consume(input: [i32; 2]) -> i32 {
    let mut private = input
    private[0] = 88
    return private[0]
}
fn returned(input: [i32; 2]) -> [i32; 2] {
    let mut local = input
    // This is the parser's indexed-write operation, deferred until after
    // the canonical return-value temporary has captured its value.
    defer __index_assign(local, 0, 99)
    return local
}
fn branch_return(flag: i32) -> [i32; 2] {
    let mut local = [31, 32]
    defer __index_assign(local, 1, 77)
    return if flag == 1 { local } else { [41, 42] }
}
fn main() -> i32 {
    let mut original = [1, 2]
    let frozen = original
    original[0] = 7
    if frozen[0] != 1 { return 11 }
    let mut changed = original
    changed[1] = 9
    if original[1] != 2 { return 12 }
    changed = original
    original[0] = 8
    if changed[0] != 7 { return 13 }
    changed = changed
    if changed[0] != 7 || changed[1] != 2 { return 14 }
    if consume(original) != 88 || original[0] != 8 { return 15 }
    let result = returned(original)
    if result[0] != 8 || result[1] != 2 { return 16 }
    if branch_return(1)[1] != 32 { return 17 }
    if branch_return(0)[0] != 41 { return 18 }
    let mut floats = [1.25, 2.5]
    let float_copy = floats
    floats[1] = 3.75
    if float_copy[1] != 2.5 { return 19 }
    let mut vectors = [simd.i32x4_splat(1), simd.i32x4_splat(2)]
    let vector_copy = vectors
    vectors[1] = simd.i32x4_splat(9)
    if simd.i32x4_lane2(vector_copy[1]) != 2 { return 20 }
    let first_pointer: &'a [i32; 2] = original
    let second_pointer: &'a [i32; 2] = original
    if first_pointer != second_pointer { return 21 }
    return 42
}
"#,
    )
    .unwrap();
    for backend in ["cranelift", "llvm"] {
        for profile in [BuildProfile::Dev, BuildProfile::Release] {
            let compiled = compile_file_with_backend(&path, profile, Some(backend)).unwrap();
            assert_eq!(compiled.status, "ok", "{backend}: {compiled:?}");
            let output = run_native_output(compiled.output.as_deref().unwrap());
            assert_eq!(output.status.code(), Some(42), "{backend}: {output:?}");
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}
