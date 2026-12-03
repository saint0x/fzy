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

print("compiler-memory-closure-borrow-escape-ok")
