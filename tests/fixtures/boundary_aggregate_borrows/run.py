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


invalid = verify(
    "nested_boundary_borrows",
    """
    struct RpcRequest { message: &'a str }
    #[repr(C)]
    struct Packet { view: &'a u8 }
    rpc Ping(req: RpcRequest) -> RpcRequest;
    ext c fn host_send(packet: Packet) -> i32;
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

owned = verify(
    "owned_boundary_payloads",
    """
    struct RpcRequest { message: str }
    #[repr(C)]
    struct Packet { value: i32 }
    rpc Ping(req: RpcRequest) -> RpcRequest;
    ext c fn host_send(packet: Packet) -> i32;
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
