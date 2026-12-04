import json
import pathlib
import subprocess
import tempfile
import textwrap


REPO = pathlib.Path.cwd()
FZ = REPO / "target/debug/fz"


def verify(name: str, source: str, expected_exit: int) -> dict:
    root = pathlib.Path(tempfile.mkdtemp(prefix=f"fozzylang-{name}-"))
    (root / "src").mkdir(parents=True)
    (root / "fozzy.toml").write_text(
        textwrap.dedent(
            f"""\
            [package]
            name="{name}"
            version="0.1.0"

            [[target.bin]]
            name="{name}"
            path="src/main.fzy"
            """
        )
    )
    (root / "src/main.fzy").write_text(textwrap.dedent(source))
    proc = subprocess.run(
        [str(FZ), "verify", str(root), "--json"],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
    )
    payload = json.loads(proc.stdout.strip())
    assert proc.returncode == expected_exit, (name, proc.returncode, payload, proc.stderr)
    return payload


def headers(name: str, source: str) -> subprocess.CompletedProcess[str]:
    root = pathlib.Path(tempfile.mkdtemp(prefix=f"fozzylang-{name}-"))
    source_path = root / "lib.fzy"
    source_path.write_text(textwrap.dedent(source))
    return subprocess.run(
        [str(FZ), "headers", str(source_path), "--json"],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
    )


invalid = verify(
    "nested_boundary_borrows",
    """
    struct RpcRequest { message: &'a str }
    #[repr(C)]
    struct Packet { view: &'a u8 }
    #[repr(C)]
    enum Event { Data { value: i32 }, Idle }
    #[repr(packed)]
    struct PackedOnly { value: i32 }
    #[repr(C, packed)]
    struct PackedC { value: i32 }
    #[repr(C)]
    struct Inner { value: i32 }
    #[repr(C)]
    struct Nested { field: Inner }
    #[repr(C)]
    struct VoidField { field: void }
    #[repr(C)]
    struct RawPacket { data: *u8 }
    rpc Ping(req: RpcRequest) -> RpcRequest;
    ext c fn host_send(packet: Packet) -> i32;
    ext c fn host_event(event: Event) -> i32;
    ext c fn host_packed(value: PackedOnly) -> i32;
    ext c fn host_packed_c(value: PackedC) -> i32;
    ext c fn host_nested(value: Nested) -> i32;
    ext c fn host_void(value: VoidField) -> i32;
    ext c fn host_raw_safe(packet: RawPacket) -> i32;
    ext unsafe c fn host_raw_unsafe(packet: RawPacket) -> i32;
    #[ffi_panic(abort)]
    pubext c fn host_echo(packet: Packet) -> i32 {
        discard packet
        return 0
    }
    fn main() -> i32 { return 0 }
    """,
    1,
)
messages = [item["message"] for item in invalid["items"]]
assert any(
    "RPC method `Ping` parameter `req`" in message
    and "RpcRequest.message" in message
    and "&'a str" in message
    for message in messages
), invalid
assert any(
    "RPC method `Ping` returns unsupported payload type `RpcRequest`" in message
    and "RpcRequest.message" in message
    for message in messages
), invalid
assert any(
    "extern C import `host_send` parameter `packet`" in message
    and "Packet.view" in message
    and "&'a u8" in message
    for message in messages
), invalid
assert any(
    "extern C export `host_echo` parameter `packet`" in message
    and "Packet.view" in message
    for message in messages
), invalid
assert any(
    "extern C import `host_event` parameter `event`" in message
    and "repr(C) enum `Event` has payload variants" in message
    and "fieldless enums" in message
    for message in messages
), invalid
assert any(
    "extern C import `host_packed` parameter `value` uses unstable type `PackedOnly`"
    in message
    for message in messages
), invalid
assert any(
    "extern C import `host_packed_c` parameter `value` uses unstable type `PackedC`"
    in message
    for message in messages
), invalid
for function, type_name in [("host_nested", "Nested"), ("host_void", "VoidField")]:
    assert any(
        f"extern C import `{function}` parameter `value` uses unstable type `{type_name}`"
        in message
        and f"{type_name}.field" in message
        and "repr(C) struct fields support only" in message
        for message in messages
    ), invalid
assert any(
    "extern C import `host_raw_safe` exposes pointer-like contract and must be declared `ext unsafe c fn`"
    in message
    for message in messages
), invalid
assert not any(
    "host_raw_unsafe" in message and "must be declared `ext unsafe c fn`" in message
    for message in messages
), invalid

bad_headers = headers(
    "payload_enum_headers",
    """
    #[repr(C)]
    enum Event { Data { value: i32 }, Idle }
    #[ffi_panic(abort)]
    pubext c fn send(event: Event) -> i32 {
        discard event
        return 0
    }
    """,
)
assert bad_headers.returncode != 0, (bad_headers.stdout, bad_headers.stderr)
assert "repr(C) enum `Event` has payload variants" in (
    bad_headers.stdout + bad_headers.stderr
), (bad_headers.stdout, bad_headers.stderr)

bad_field_headers = headers(
    "void_field_headers",
    """
    #[repr(C)]
    struct Invalid { field: void }
    #[ffi_panic(abort)]
    pubext c fn send(value: Invalid) -> i32 {
        discard value
        return 0
    }
    """,
)
assert bad_field_headers.returncode != 0, (
    bad_field_headers.stdout,
    bad_field_headers.stderr,
)
assert "unsupported layout type `void`" in (
    bad_field_headers.stdout + bad_field_headers.stderr
), (bad_field_headers.stdout, bad_field_headers.stderr)

owned = verify(
    "owned_boundary_payloads",
    """
    struct RpcRequest { message: str }
    #[repr(C)]
    struct Packet { value: i32 }
    #[repr(C)]
    enum Mode { Ready, Busy }
    rpc Ping(req: RpcRequest) -> RpcRequest;
    ext c fn host_send(packet: Packet) -> i32;
    ext c fn host_mode(mode: Mode) -> i32;
    #[ffi_panic(abort)]
    pubext c fn host_echo(packet: Packet) -> i32 {
        return packet.value
    }
    fn main() -> i32 { return 0 }
    """,
    0,
)
assert owned["errors"] == 0, owned
print("compiler-boundary-aggregate-borrows-ok")
