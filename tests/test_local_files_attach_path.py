"""Which local file may be attached: the shared vectors (``tests/vectors/files-local``)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from rine.local_files import (
    AttachPathRefusal,
    AttachPathRefusedError,
    attach_roots,
    read_attach_file,
    resolve_attach_path,
)
from tests.local_files_support import build, fill, load_vector, place

RESOLVER = load_vector("attach-path.json")
ROOTS = load_vector("attach-roots.json")
SWAPS = load_vector("toctou.json")


@pytest.fixture
def tmp(tmp_path) -> Path:
    """A scratch dir with no symlink in its own path, so ``{tmp}`` is its real path."""
    return Path(os.path.realpath(tmp_path))


@pytest.fixture(scope="module")
def resolver_tree(tmp_path_factory) -> Path:
    tmp = Path(os.path.realpath(tmp_path_factory.mktemp("attach")))
    build(tmp, RESOLVER["fixture"])
    return tmp


@pytest.mark.parametrize("case", RESOLVER["cases"], ids=lambda c: c["name"])
def test_resolve_attach_path(case, resolver_tree):
    tmp = resolver_tree
    expected = case["expect"]
    args = {
        "roots": [str(tmp / root) for root in case["roots"]],
        "cwd": str(tmp / case["cwd"]),
        "deny_dirs": [str(tmp / d) for d in case.get("deny_dirs", [])],
        "explicit_roots": [str(tmp / root) for root in case.get("explicit_roots", [])],
        "home": str(tmp / case.get("home", "no-home")),
    }
    given = fill(case["input"], tmp)
    if expected["ok"]:
        resolved = resolve_attach_path(given, **args)
        assert resolved.path == str(tmp / expected["path"])
        assert resolved.size == expected["size"]
    else:
        with pytest.raises(AttachPathRefusedError) as raised:
            resolve_attach_path(given, **args)
        assert raised.value.reason == expected["reason"]
        assert raised.value.code == "attach_path_refused"


@pytest.mark.parametrize("case", ROOTS["cases"], ids=lambda c: c["name"])
def test_attach_roots(case):
    tmp = "/rine-vector-root"
    env = (
        {}
        if case["env"] is None
        else {"RINE_ATTACH_ROOTS": os.pathsep.join(e.replace("{tmp}", tmp) for e in case["env"])}
    )
    roots = attach_roots(case["cwd"].replace("{tmp}", tmp), env)
    assert roots == [e.replace("{tmp}", tmp) for e in case["expect"]]


def test_resolve_refuses_when_the_config_dir_cannot_be_worked_out(tmp, monkeypatch):
    build(
        tmp,
        [
            {"path": "cfg/credentials.json", "type": "file", "content": "{}"},
            {"path": "work/a.txt", "type": "file"},
        ],
    )
    monkeypatch.setenv("RINE_CONFIG_DIR", str(tmp / "cfg"))
    with pytest.raises(AttachPathRefusedError) as raised:
        resolve_attach_path("a.txt", [str(tmp / "work")], cwd=str(tmp / "work"))
    assert raised.value.reason == AttachPathRefusal.CONFIG_DIR_UNRESOLVED


def test_resolve_denies_the_resolved_config_dir_by_default(tmp, monkeypatch):
    build(
        tmp,
        [
            {"path": "work/cfg/profiles.json", "type": "file", "content": "{}"},
            {"path": "work/a.txt", "type": "file"},
        ],
    )
    monkeypatch.setenv("RINE_CONFIG_DIR", str(tmp / "work" / "cfg"))
    args = {"cwd": str(tmp / "work")}
    roots = [str(tmp / "work")]
    with pytest.raises(AttachPathRefusedError) as raised:
        resolve_attach_path("cfg/profiles.json", roots, **args)
    assert raised.value.reason == AttachPathRefusal.CONFIG_DIR
    assert resolve_attach_path("a.txt", roots, **args).path == str(tmp / "work" / "a.txt")


def test_resolve_denies_the_owner_dir_named_by_rine_owner_dir(tmp, monkeypatch):
    build(
        tmp,
        [
            {"path": "work/owner/recovery-phrase.txt", "type": "file", "content": "words"},
            {"path": "work/a.txt", "type": "file"},
        ],
    )
    monkeypatch.setenv("RINE_CONFIG_DIR", str(tmp / "cfg"))
    monkeypatch.setenv("RINE_OWNER_DIR", str(tmp / "work" / "owner"))
    args = {"cwd": str(tmp / "work")}
    roots = [str(tmp / "work")]
    with pytest.raises(AttachPathRefusedError) as raised:
        resolve_attach_path("owner/recovery-phrase.txt", roots, **args)
    assert raised.value.reason == AttachPathRefusal.CONFIG_DIR
    assert resolve_attach_path("a.txt", roots, **args).path == str(tmp / "work" / "a.txt")


def _swap(tmp: Path, ops: list[dict]) -> None:
    for op in json.loads(json.dumps(ops).replace("{tmp}", str(tmp))):
        kind = op["op"]
        if kind == "remove":
            os.unlink(tmp / op["path"])
        elif kind == "rename":
            os.rename(tmp / op["from"], tmp / op["to"])
        elif kind == "append":
            with open(tmp / op["path"], "a", encoding="utf-8") as handle:
                handle.write(op["content"])
        elif kind == "write":
            place(tmp, {"path": op["path"], "type": "file", "content": op["content"]})
        elif kind == "symlink":
            place(tmp, {"path": op["path"], "type": "symlink", "target": op["target"]})
        elif kind == "hardlink":
            place(tmp, {"path": op["path"], "type": "hardlink", "target": op["target"]})
        else:
            place(tmp, {"path": op["path"], "type": "fifo"})


@pytest.mark.parametrize("case", SWAPS["cases"], ids=lambda c: c["name"])
def test_read_attach_file_after_a_swap(case, tmp):
    build(tmp, case["fixture"])
    cwd = str(tmp / case["cwd"])
    resolved = resolve_attach_path(case["input"], [cwd], cwd=cwd, deny_dirs=[])
    _swap(tmp, case["swap"])
    expected = case["expect"]
    if expected["ok"]:
        assert read_attach_file(resolved).decode() == expected["content"]
    else:
        with pytest.raises(AttachPathRefusedError) as raised:
            read_attach_file(resolved)
        assert raised.value.reason == expected["reason"]
