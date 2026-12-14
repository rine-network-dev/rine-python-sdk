"""A save never creates folders at the far end of a symlink that the rules would refuse."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from rine.local_files import (
    SaveDirChooser,
    SaveDirPolicy,
    SaveRefusal,
    SaveRefusedError,
    SaveSlot,
    save_attachment_file,
)

SLOT = SaveSlot("abcdef12", 0)
USER_CHOICE = SaveDirPolicy(chosen_by=SaveDirChooser.USER)


@pytest.fixture
def tmp(tmp_path) -> Path:
    """A scratch dir with no symlink in its own path."""
    return Path(os.path.realpath(tmp_path))


def test_save_when_a_symlink_leads_into_a_denied_dir_then_refuses_before_creating_folders(tmp):
    denied = tmp / "config"
    denied.mkdir()
    work = tmp / "work"
    work.mkdir()
    (work / "link").symlink_to(denied)

    with pytest.raises(SaveRefusedError) as refused:
        save_attachment_file(
            str(work / "link" / "made" / "deeper"),
            SLOT,
            "a.txt",
            b"x",
            deny_dirs=[str(denied)],
            policy=USER_CHOICE,
        )

    assert refused.value.reason is SaveRefusal.DIR_DENIED
    assert list(denied.iterdir()) == []


def test_save_when_the_folder_is_made_then_it_is_created_private(tmp):
    target = tmp / "fresh" / "inner"

    saved = save_attachment_file(
        str(target), SLOT, "a.txt", b"x", deny_dirs=[str(tmp / "config")], policy=USER_CHOICE
    )

    assert saved.created
    assert Path(saved.path).read_bytes() == b"x"
    assert format(target.stat().st_mode & 0o777, "04o") == "0700"
