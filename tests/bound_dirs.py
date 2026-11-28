"""The shared project-dir vectors' world: the setup ops, and where a race's ops run.

``project-dir-vectors.json`` is rine-core's fixture; its ``setup`` ops build a tree under
``HOME`` and its ``race`` ops change it around the walk's one look at the ``.rine``. The registry
writers themselves are :mod:`rine.testing`.
"""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from rine._identity_file import IDENTITY_FILE, MAX_IDENTITY_BYTES
from rine.testing import bind_link, read_registry, write_registry

if TYPE_CHECKING:
    from collections.abc import Iterator

FIXTURE = json.loads(
    (Path(__file__).parents[2] / "rine-core/test/fixtures/project-dir-vectors.json").read_text()
)
VECTORS = FIXTURE["vectors"]
NOTICES = FIXTURE["notices"]
RACES = FIXTURE["races"]


@pytest.fixture
def unlocked_home(home: Path) -> Iterator[Path]:
    """``home``, made readable again after the test so pytest can remove what a vector locked."""
    yield home
    for root, dirs, _files in os.walk(home):
        for name in dirs:
            Path(root, name).chmod(0o700)


def _identity_bytes(directory: Path, op: dict, home: Path) -> bytes | None:
    """What the vector's ``identity`` kind writes as identity.json; ``None`` for no plain file."""
    recorded = str(home / op["home"]) if "home" in op else os.path.realpath(directory)
    record = json.dumps({"home": recorded, "created_at": "2026-11-21T00:00:00Z"})
    return {
        "valid": record.encode(),
        "empty-object": b"{}",
        "bad-utf8": record[:-2].encode() + b'\xff"}',
        "oversize": (record + " " * MAX_IDENTITY_BYTES).encode(),
        "nested": b"[" * op.get("nested", 0),
    }.get(op.get("identity", "valid"))


def _write_identity(directory: Path, op: dict, home: Path) -> None:
    file = directory / IDENTITY_FILE
    kind = op.get("identity", "valid")
    if kind == "directory":
        file.mkdir()
    elif kind == "symlink":
        target = Path(f"{directory}-identity.json")
        target.write_bytes(_identity_bytes(directory, {**op, "identity": "valid"}, home) or b"")
        file.symlink_to(target)
    elif (data := _identity_bytes(directory, op, home)) is not None:
        file.write_bytes(data)


def _set_entry(key: str, entry: dict) -> None:
    """Set the raw registry entry at ``key``."""
    body = read_registry()
    body["dirs"][key] = entry
    write_registry(body)


def _make_dir(path: Path, op: dict, home: Path) -> None:
    path.mkdir(parents=True, mode=0o700)
    (path / "profiles.json").write_text("{}")
    _write_identity(path, op, home)


def _remove(path: Path) -> None:
    """``rm -rf``: a folder and everything in it, or a file or link by itself."""
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink()


def _write_raw_registry(op: dict, home: Path) -> None:
    registry = home / ".config" / "rine" / "bound-dirs.json"
    registry.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    registry.write_text("[" * op["nested"] if "nested" in op else op["bytes"])
    registry.chmod(0o600)


_OPS = {
    "dir": _make_dir,
    "link": lambda path, op, _home: (
        path.parent.mkdir(parents=True, exist_ok=True),
        path.symlink_to(op["to"]),
    ),
    "unlink": lambda path, _op, _home: path.unlink(),
    "move": lambda path, op, home: path.rename(home / op["to"]),
    "remove": lambda path, _op, _home: _remove(path),
    "mkdir": lambda path, _op, _home: path.mkdir(parents=True, exist_ok=True),
    "chmod": lambda path, op, _home: path.chmod(int(op["mode"], 8)),
    "file": lambda path, _op, _home: path.write_bytes(b""),
    "bind": lambda path, _op, _home: bind_link(path),
    "registry-raw": lambda _path, op, home: _write_raw_registry(op, home),
    "registry-entry": lambda path, op, _home: _set_entry(str(path), op["entry"]),
}


def run_ops(ops: list[dict[str, Any]], home: Path) -> None:
    """Run vector ``ops`` against ``home``."""
    for op in ops:
        _OPS[op["op"]](home / op.get("at", ""), op, home)


def set_up(vector: dict, home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Build the vector's tree under ``home`` and start in its ``cwd``."""
    run_ops(vector["setup"], home)
    cwd = home / vector["cwd"]
    cwd.mkdir(parents=True, exist_ok=True)
    monkeypatch.chdir(cwd)


def inject_at(
    monkeypatch: pytest.MonkeyPatch,
    when: str,
    candidate: Path,
    ops: list[dict[str, Any]],
    home: Path,
) -> None:
    """Run the race ``ops`` once, at the first ``lstat`` of ``candidate`` or an identity.json.

    ``before_look`` is as the walk's one look at the ``.rine`` begins; ``after_look`` is the first
    file read after that look. The swap is real filesystem work; the patch only says when.
    """
    real = os.lstat
    armed = True

    def hit(path: object) -> bool:
        if when == "before_look":
            return str(path) == str(candidate)
        return str(path).endswith(f"/{IDENTITY_FILE}")

    def lstat(path, *args, **kwargs):
        nonlocal armed
        if armed and hit(path):
            armed = False
            run_ops(ops, home)
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat)
