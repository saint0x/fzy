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


direct = verify(
    "reference_reassignment_direct",
    """
    fn main() -> i32 {
        let mut old_owner: i32 = 1
        let mut new_owner: i32 = 2
        let mut alias: &'a mut i32 = old_owner
        alias = new_owner
        discard old_owner
        discard alias
        return 0
    }
    """,
    0,
)
assert direct["errors"] == 0, direct

shared = verify(
    "reference_reassignment_shared",
    """
    fn main() -> i32 {
        let first_owner: i32 = 1
        let second_owner: i32 = 2
        let first: &'a i32 = second_owner
        let mut slot: &'a i32 = first_owner
        slot = second_owner
        discard first
        discard slot
        return 0
    }
    """,
    0,
)
assert shared["errors"] == 0, shared

direct_conflict = verify(
    "reference_reassignment_direct_conflict",
    """
    fn main() -> i32 {
        let mut old_owner: i32 = 1
        let mut new_owner: i32 = 2
        let mut alias: &'a mut i32 = old_owner
        alias = new_owner
        discard new_owner
        discard alias
        return 0
    }
    """,
    1,
)
assert any(
    "accesses owner `new_owner`" in message
    and "mutable borrowed reference `alias` is still live" in message
    for message in messages(direct_conflict)
), direct_conflict

conditional_conflict = verify(
    "reference_reassignment_conditional_conflict",
    """
    fn main() -> i32 {
        let mut old_owner: i32 = 1
        let mut new_owner: i32 = 2
        let mut alias: &'a mut i32 = old_owner
        if true {
            alias = new_owner
        }
        discard old_owner
        discard new_owner
        discard alias
        return 0
    }
    """,
    1,
)
conditional_messages = messages(conditional_conflict)
for owner in ("old_owner", "new_owner"):
    assert any(
        f"accesses owner `{owner}`" in message
        and "mutable borrowed reference `alias` is still live" in message
        for message in conditional_messages
    ), (owner, conditional_conflict)

immutable_source = verify(
    "reference_reassignment_immutable_source",
    """
    fn main() -> i32 {
        let mut mutable_owner: i32 = 1
        let immutable_owner: i32 = 2
        let mut alias: &'a mut i32 = mutable_owner
        alias = immutable_owner
        discard alias
        return 0
    }
    """,
    1,
)
immutable_messages = messages(immutable_source)
assert any(
    "cannot create mutable borrow from immutable binding `immutable_owner`" in message
    for message in immutable_messages
), immutable_source
assert not any(
    "assignment type mismatch for `alias`" in message for message in immutable_messages
), immutable_source

print("compiler-memory-reference-reassignment-ok")
