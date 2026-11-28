"""``identity.json``: read, copy detection, and the owner-dir hint (twin of rine-core's tests)."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest

from rine._config_location import config_dir_at
from rine._identity_file import (
    IDENTITY_FILE,
    IdentityFile,
    IdentityFileError,
    copied_from_of,
    read_identity_file,
)
from rine._owner import OWNER_DIR_ENV, resolve_owner_dir
from rine.errors import ConfigError


def check_identity_copy(config_dir: str) -> str | None:
    """Where ``config_dir`` was copied from, by its own ``identity.json``."""
    identity = read_identity_file(config_dir)
    return None if identity is None else copied_from_of(os.path.realpath(config_dir), identity)


@pytest.fixture
def tmp(tmp_path, monkeypatch) -> Path:
    """A symlink-free tmp root whose ``home`` is HOME, with no owner env override."""
    root = Path(os.path.realpath(tmp_path))
    (root / "home").mkdir()
    monkeypatch.setenv("HOME", str(root / "home"))
    monkeypatch.delenv(OWNER_DIR_ENV, raising=False)
    return root


@pytest.fixture
def config_dir(tmp) -> Path:
    """A project ``.rine`` dir under the tmp root."""
    directory = tmp / "project" / ".rine"
    directory.mkdir(parents=True)
    return directory


def _write(directory: Path, body: object) -> None:
    text = body if isinstance(body, str) else json.dumps(body)
    (directory / IDENTITY_FILE).write_text(text)


def _created(home: Path, **extra: str) -> dict[str, str]:
    return {"home": str(home), "created_at": "2026-11-20T00:00:00Z", **extra}


def test_read_when_the_file_is_well_formed_then_every_field_comes_back(tmp, config_dir):
    """Read the file is well formed: every field comes back."""
    owner = tmp / "owner"
    _write(config_dir, _created(config_dir, owner_dir=str(owner), handle="ops@acme.rine.network"))

    assert read_identity_file(str(config_dir)) == IdentityFile(
        home=str(config_dir),
        created_at="2026-11-20T00:00:00Z",
        owner_dir=str(owner),
        handle="ops@acme.rine.network",
    )


def test_read_when_the_dir_has_no_identity_file_then_none(config_dir):
    """Read the dir has no identity file: none."""
    assert read_identity_file(str(config_dir)) is None


@pytest.mark.parametrize(
    "body",
    [
        "not json",
        "[]",
        {"created_at": "x"},
        {"home": "relative", "created_at": "x"},
        {"home": "/h"},
        {"home": "/h", "created_at": "x", "owner_dir": "o"},
        {"home": "/h", "created_at": "x", "handle": 3},
    ],
    ids=[
        "not-json",
        "array",
        "missing-home",
        "relative-home",
        "missing-created-at",
        "relative-owner-dir",
        "non-string-handle",
    ],
)
def test_read_when_the_file_is_malformed_then_it_raises_naming_the_path(config_dir, body):
    """Read the file is malformed: it raises naming the path."""
    _write(config_dir, body)

    with pytest.raises(IdentityFileError, match="Unreadable") as excinfo:
        read_identity_file(str(config_dir))
    assert str(config_dir / IDENTITY_FILE) in str(excinfo.value)
    assert isinstance(excinfo.value, ConfigError)


def test_copy_check_when_the_dir_is_where_it_was_made_then_none(config_dir):
    """Copy check the dir is where it was made: none."""
    _write(config_dir, _created(config_dir))

    assert check_identity_copy(str(config_dir)) is None


def test_copy_check_when_the_dir_was_copied_then_it_names_the_origin(tmp, config_dir):
    """Copy check the dir was copied: it names the origin."""
    _write(config_dir, _created(config_dir))
    copy = tmp / "elsewhere" / ".rine"
    shutil.copytree(config_dir, copy)

    assert check_identity_copy(str(copy)) == str(config_dir)


def test_copy_check_when_the_dir_is_a_symlink_to_its_home_then_none(tmp, config_dir):
    """Copy check the dir is a symlink to its home: none."""
    _write(config_dir, _created(config_dir))
    link_parent = tmp / "linked"
    link_parent.mkdir()
    (link_parent / ".rine").symlink_to(config_dir)

    assert check_identity_copy(str(link_parent / ".rine")) is None


def test_copy_check_when_there_is_no_identity_file_then_none(config_dir):
    """Copy check there is no identity file: none."""
    assert check_identity_copy(str(config_dir)) is None


def test_owner_dir_when_no_env_and_no_hint_then_the_default(tmp, config_dir):
    """Owner dir no env and no hint: the default."""
    assert resolve_owner_dir(config_dir_at(str(config_dir))) == str(
        tmp / "home" / ".config" / "rine-owner"
    )


def test_owner_dir_when_identity_names_one_then_the_hint(tmp, config_dir):
    """Owner dir identity names one: the hint."""
    owner = tmp / "owners" / "acme"
    _write(config_dir, _created(config_dir, owner_dir=str(owner)))

    assert resolve_owner_dir(config_dir_at(str(config_dir))) == str(owner)


def test_owner_dir_when_identity_json_is_a_dotfile_symlink_then_the_hint_is_followed(
    tmp, config_dir
):
    """A global or RINE_CONFIG_DIR dir may hold a symlinked identity.json; it is followed."""
    owner = tmp / "owners" / "acme"
    dotfiles = tmp / "dotfiles"
    dotfiles.mkdir()
    _write(dotfiles, _created(config_dir, owner_dir=str(owner)))
    (config_dir / IDENTITY_FILE).symlink_to(dotfiles / IDENTITY_FILE)

    assert resolve_owner_dir(config_dir_at(str(config_dir))) == str(owner)


def test_owner_dir_when_env_and_hint_both_set_then_env_wins(tmp, config_dir, monkeypatch):
    """Owner dir env and hint both set: env wins."""
    _write(config_dir, _created(config_dir, owner_dir=str(tmp / "owners" / "acme")))
    monkeypatch.setenv(OWNER_DIR_ENV, str(tmp / "from-env"))

    assert resolve_owner_dir(config_dir_at(str(config_dir))) == str(tmp / "from-env")


def test_owner_dir_when_the_hint_lies_inside_the_config_dir_then_it_is_refused(
    config_dir,
):
    """Owner dir the hint lies inside the config dir: it is refused."""
    _write(config_dir, _created(config_dir, owner_dir=str(config_dir / "owner")))

    with pytest.raises(ConfigError, match="Refusing"):
        resolve_owner_dir(config_dir_at(str(config_dir)))
