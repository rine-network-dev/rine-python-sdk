"""Saving received files: the shared vectors (``tests/vectors/files-local``)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from rine.local_files import (
    MAX_SAVE_ATTEMPTS,
    SaveDirChooser,
    SaveDirPolicy,
    SaveRefusal,
    SaveRefusedError,
    SaveSlot,
    save_attachment_file,
)
from tests.local_files_support import build, fill, load_vector, place

SCENARIOS = load_vector("save-files.json")["scenarios"]
SLOT = SaveSlot("abcdef12", 0)
USER_CHOICE = SaveDirPolicy(chosen_by=SaveDirChooser.USER)


@pytest.fixture
def tmp(tmp_path) -> Path:
    """A scratch dir with no symlink in its own path, so ``{tmp}`` is its real path."""
    return Path(os.path.realpath(tmp_path))


def _run_save(tmp: Path, step: dict) -> object:
    options = step.get("options", {})
    extra = {"local_cap_bytes": options["cap_bytes"]} if "cap_bytes" in options else {}
    return save_attachment_file(
        str(tmp / step.get("dir", "save")),
        SaveSlot(step["slot"]["message_short"], step["slot"]["index"]),
        fill(step["name"], tmp),
        step["content"].encode(),
        deny_dirs=[str(tmp / d) for d in options.get("deny_dirs", [])],
        policy=SaveDirPolicy(
            chosen_by=SaveDirChooser(options.get("chosen_by", "agent")),
            default_dir=str(tmp / options.get("default_dir", "save")),
            roots=[str(tmp / root) for root in options.get("roots", [])],
            explicit_roots=[str(tmp / root) for root in options.get("explicit_roots", [])],
            home=str(tmp / options.get("home", "no-home")),
        ),
        **extra,
    )


def _check(tmp: Path, step: dict) -> None:
    path = tmp / step["path"]
    if step.get("mode") == "absent":
        assert not os.path.lexists(path)
        return
    if "content" in step:
        assert path.read_text(encoding="utf-8") == step["content"]
    if "mode" in step:
        assert format(path.stat().st_mode & 0o777, "04o") == step["mode"]


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s["name"])
def test_save_scenario(scenario, tmp):
    build(tmp, scenario["fixture"])
    for step in scenario["steps"]:
        if step["op"] == "plant":
            place(tmp, step["entry"])
        elif step["op"] == "check":
            _check(tmp, step)
        elif step["expect"]["ok"]:
            saved = _run_save(tmp, step)
            assert saved.path == str(tmp / step.get("dir", "save") / step["expect"]["file"])
            assert saved.created is step["expect"]["created"]
        else:
            with pytest.raises(SaveRefusedError) as raised:
                _run_save(tmp, step)
            assert raised.value.reason == step["expect"]["reason"]
            assert raised.value.code == "attach_save_refused"


def test_save_never_gives_the_file_an_exec_bit_whatever_the_umask(tmp):
    before = os.umask(0)
    try:
        saved = save_attachment_file(
            str(tmp / "d"), SLOT, "tool.sh", b"#!/bin/sh", deny_dirs=[], policy=USER_CHOICE
        )
    finally:
        os.umask(before)
    assert os.stat(saved.path).st_mode & 0o777 == 0o600


def test_save_gives_up_when_every_numbered_variant_is_taken(tmp):
    target = tmp / "d"
    target.mkdir()
    (target / "abcdef12-0-a.txt").write_text("x")
    for n in range(2, MAX_SAVE_ATTEMPTS + 1):
        (target / f"abcdef12-0-a-{n}.txt").write_text("x")
    with pytest.raises(SaveRefusedError) as raised:
        save_attachment_file(str(target), SLOT, "a.txt", b"y", deny_dirs=[], policy=USER_CHOICE)
    assert raised.value.reason == SaveRefusal.NO_FREE_NAME
