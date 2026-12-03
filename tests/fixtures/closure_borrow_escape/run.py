import json
import pathlib
import subprocess
import tempfile
import textwrap


REPO = pathlib.Path.cwd()


def verify(name: str, source: str, expected_exit: int) -> dict:
    root = pathlib.Path(tempfile.mkdtemp(prefix=f"fozzylang-{name}-"))
    (root / "src").mkdir(parents=True, exist_ok=True)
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
    result = subprocess.run(
        ["cargo", "run", "-q", "-p", "fz", "--", "verify", str(root), "--json"],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
    )
    payload = json.loads(result.stdout.strip())
    assert result.returncode == expected_exit, (
        name,
        result.returncode,
        payload,
        result.stderr,
    )
    return payload


def messages(payload: dict) -> list[str]:
    return [item["message"] for item in payload["items"]]


prefix = """
fn observe(value: &'a i32) -> i32 {
    discard value
    return 1
}
"""

named = verify(
    "closure_borrow_escape_named",
    prefix
    + """
    fn make(value: &'a i32) -> fn(i32) -> i32 {
        let callback = |offset: i32| observe(value) + offset
        return callback
    }
    fn main() -> i32 { return 0 }
    """,
    1,
)
assert any(
    "returns closure `callback` capturing borrowed reference `value`" in message
    for message in messages(named)
), named

direct = verify(
    "closure_borrow_escape_direct",
    prefix
    + """
    fn make(value: &'a i32) -> fn(i32) -> i32 {
        return |offset: i32| observe(value) + offset
    }
    fn main() -> i32 { return 0 }
    """,
    1,
)
assert any(
    "returns closure capturing borrowed reference `value`" in message
    for message in messages(direct)
), direct

branch = verify(
    "closure_borrow_escape_branch",
    prefix
    + """
    fn make(flag: bool, value: &'a i32) -> fn(i32) -> i32 {
        let mut callback = |offset: i32| offset
        if flag {
            callback = |offset: i32| observe(value) + offset
        }
        return callback
    }
    fn main() -> i32 { return 0 }
    """,
    1,
)
assert any(
    "returns closure `callback` capturing borrowed reference `value`" in message
    for message in messages(branch)
), branch

relay = verify(
    "closure_borrow_escape_relay",
    prefix
    + """
    fn relay(callback: fn(i32) -> i32) -> fn(i32) -> i32 {
        return callback
    }
    fn make(value: &'a i32) -> fn(i32) -> i32 {
        let callback = |offset: i32| observe(value) + offset
        return relay(callback)
    }
    fn main() -> i32 { return 0 }
    """,
    1,
)
assert any(
    "returns closure `callback` capturing borrowed reference `value`" in message
    for message in messages(relay)
), relay

local_only = verify(
    "closure_borrow_local_only",
    prefix
    + """
    fn use_now(value: &'a i32) -> i32 {
        let callback = |offset: i32| observe(value) + offset
        return callback(2)
    }
    fn main() -> i32 { return 0 }
    """,
    0,
)
assert local_only["errors"] == 0, local_only

owned = verify(
    "closure_owned_capture_return",
    """
    fn make(base: i32) -> fn(i32) -> i32 {
        let callback = |offset: i32| base + offset
        return callback
    }
    fn main() -> i32 { return 0 }
    """,
    0,
)
assert owned["errors"] == 0, owned

aggregate_capture = verify(
    "closure_borrow_escape_aggregate_capture",
    prefix
    + """
    struct Borrowed {
        value: &'a i32,
    }
    fn make(value: &'a i32) -> fn(i32) -> i32 {
        let carrier = Borrowed { value: value }
        let callback = |offset: i32| observe(carrier.value) + offset
        return callback
    }
    fn main() -> i32 { return 0 }
    """,
    1,
)
assert any(
    "returns closure `callback` capturing aggregate `carrier` containing borrowed reference at `.value`"
    in message
    for message in messages(aggregate_capture)
), aggregate_capture

aggregate_return = verify(
    "closure_borrow_escape_aggregate_return",
    prefix
    + """
    struct Callbacks {
        callback: fn(i32) -> i32,
    }
    fn make(value: &'a i32) -> Callbacks {
        let callback = |offset: i32| observe(value) + offset
        let callbacks = Callbacks { callback: callback }
        return callbacks
    }
    fn main() -> i32 { return 0 }
    """,
    1,
)
assert any(
    "returns closure `callbacks` capturing borrowed reference `value`" in message
    for message in messages(aggregate_return)
), aggregate_return

projected_return = verify(
    "closure_borrow_escape_projected_return",
    prefix
    + """
    struct Callbacks {
        callback: fn(i32) -> i32,
    }
    fn make(value: &'a i32) -> fn(i32) -> i32 {
        let callback = |offset: i32| observe(value) + offset
        let callbacks = Callbacks { callback: callback }
        return callbacks.callback
    }
    fn main() -> i32 { return 0 }
    """,
    1,
)
assert any(
    "returns closure capturing borrowed reference `value`" in message
    for message in messages(projected_return)
), projected_return

owned_projection = verify(
    "closure_owned_projected_return",
    prefix
    + """
    struct Callbacks {
        borrowed: fn(i32) -> i32,
        owned: fn(i32) -> i32,
    }
    fn make(value: &'a i32, base: i32) -> fn(i32) -> i32 {
        let borrowed = |offset: i32| observe(value) + offset
        let owned = |offset: i32| base + offset
        let callbacks = Callbacks { borrowed: borrowed, owned: owned }
        return callbacks.owned
    }
    fn main() -> i32 { return 0 }
    """,
    0,
)
assert owned_projection["errors"] == 0, owned_projection

slice_capture = verify(
    "closure_borrow_escape_slice_capture",
    """
    fn make(items: []i32) -> fn(i32) -> i32 {
        let callback = |offset: i32| items[0] + offset
        return callback
    }
    fn main() -> i32 { return 0 }
    """,
    1,
)
assert any(
    "capturing aggregate `items` containing borrowed reference at `<slice>`" in message
    for message in messages(slice_capture)
), slice_capture

spawn_aggregate = verify(
    "closure_borrow_escape_spawn_aggregate",
    """
    use core.thread
    struct Borrowed {
        value: &'a i32,
    }
    fn observe(value: &'a i32) -> i32 {
        discard value
        return 1
    }
    fn main() -> i32 {
        let owner: i32 = 1
        let shared: &'a i32 = owner
        let carrier = Borrowed { value: shared }
        let worker = | | observe(carrier.value)
        let handle = spawn(worker)
        return join(handle)
    }
    """,
    1,
)
assert any(
    "spawn captures aggregate `carrier` containing shared borrowed reference at `.value`"
    in message
    for message in messages(spawn_aggregate)
), spawn_aggregate

owned_aggregate = verify(
    "closure_owned_aggregate_capture_return",
    """
    struct Owned {
        value: i32,
    }
    fn make(base: i32) -> fn(i32) -> i32 {
        let carrier = Owned { value: base }
        let callback = |offset: i32| carrier.value + offset
        return callback
    }
    fn main() -> i32 { return 0 }
    """,
    0,
)
assert owned_aggregate["errors"] == 0, owned_aggregate

print("compiler-memory-closure-borrow-escape-ok")
