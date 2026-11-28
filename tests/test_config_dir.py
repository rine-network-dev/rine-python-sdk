"""Config dir discovery: the order, the walk and its refusals (twin of rine-core's tests)."""

from __future__ import annotations

import itertools
import json
import os
from pathlib import Path

import pytest

from rine import SyncRineClient
from rine._config_dir import RETIRED_SIGN_IN_FILE, resolve_config_dir
from rine._config_location import PROFILES_FILE, ConfigDir, ConfigDirSource
from rine._crypto.upgrade_detail import UPGRADE_DETAIL
from rine._identity_file import IDENTITY_FILE
from rine.errors import ConfigError
from rine.testing import bind_link

_entries = itertools.count()


def _project(parent: Path) -> Path:
    """A bound ``.rine`` link a user could have made, to a fresh private store entry."""
    store = Path(os.environ["HOME"]) / ".config" / "rine-ids" / f"entry-{next(_entries)}"
    store.mkdir(parents=True, mode=0o700)
    (store / PROFILES_FILE).write_text("{}")
    (store / IDENTITY_FILE).write_text(
        json.dumps({"home": os.path.realpath(store), "created_at": "2026-11-21T00:00:00Z"})
    )
    parent.mkdir(parents=True, exist_ok=True)
    link = parent / ".rine"
    link.symlink_to(store)
    bind_link(link)
    return link


def test_resolve_when_rine_config_dir_is_set_then_env_wins_over_a_project_dir(home, monkeypatch):
    """Resolve rine config dir is set: env wins over a project dir."""
    work = home / "work"
    _project(work)
    monkeypatch.chdir(work)
    explicit = home.parent / "explicit"
    monkeypatch.setenv("RINE_CONFIG_DIR", str(explicit))

    assert resolve_config_dir() == ConfigDir(str(explicit), str(explicit), ConfigDirSource.ENV)


def test_resolve_when_two_nested_project_dirs_then_the_nearest_wins(home, monkeypatch):
    """Resolve two nested project dirs: the nearest wins."""
    outer = home / "outer"
    _project(outer)
    nearest = _project(outer / "inner")
    deep = outer / "inner" / "deep"
    deep.mkdir()
    monkeypatch.chdir(deep)

    assert resolve_config_dir() == ConfigDir(
        os.path.realpath(nearest), str(nearest), ConfigDirSource.PROJECT
    )


def test_resolve_when_only_home_holds_a_rine_dir_then_it_is_skipped_for_global(home, monkeypatch):
    """Resolve only home holds a rine dir: it is skipped for global."""
    _project(home)
    work = home / "work"
    work.mkdir()
    monkeypatch.chdir(work)

    global_dir = str(home / ".config" / "rine")
    assert resolve_config_dir() == ConfigDir(global_dir, global_dir, ConfigDirSource.GLOBAL)


def test_resolve_when_cwd_is_outside_home_then_the_walk_reaches_upward_ancestors(
    home, monkeypatch
):
    """Resolve cwd is outside home: the walk reaches upward ancestors."""
    outside = home.parent / "srv"
    found = _project(outside)
    deep = outside / "a" / "b"
    deep.mkdir(parents=True)
    monkeypatch.chdir(deep)

    assert resolve_config_dir() == ConfigDir(
        os.path.realpath(found), str(found), ConfigDirSource.PROJECT
    )


def test_resolve_when_rine_is_a_symlink_then_it_matches_and_the_path_stays_unresolved(
    home, monkeypatch
):
    """Resolve rine is a symlink: it matches and the path stays unresolved."""
    work = home / "work"
    link = _project(work)
    monkeypatch.chdir(work)

    resolved = resolve_config_dir()

    assert resolved == ConfigDir(os.path.realpath(link), str(link), ConfigDirSource.PROJECT)
    assert os.path.realpath(resolved.shown) == os.path.realpath(link)
    assert link.is_symlink()


def test_resolve_when_no_profiles_anywhere_then_global_is_returned_without_creating_it(
    home, monkeypatch
):
    """Resolve no profiles anywhere: global is returned; the first write creates it."""
    work = home / "work"
    work.mkdir()
    monkeypatch.chdir(work)

    assert resolve_config_dir().path == str(home / ".config" / "rine")
    assert not (home / ".config" / "rine").exists()


def test_resolve_when_a_rine_dir_has_no_profiles_then_it_is_not_matched(home, monkeypatch):
    """Resolve a rine dir has no profiles: it is not matched."""
    work = home / "work"
    (work / ".rine").mkdir(parents=True)
    monkeypatch.chdir(work)

    assert resolve_config_dir().source is ConfigDirSource.GLOBAL


def test_resolve_when_claude_project_dir_is_set_then_it_beats_the_cwd(home, monkeypatch):
    """Resolve claude project dir is set: it beats the cwd."""
    named = home / "named"
    from_named = _project(named)
    other = home / "other"
    _project(other)
    monkeypatch.chdir(other)
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(named))

    assert resolve_config_dir() == ConfigDir(
        os.path.realpath(from_named), str(from_named), ConfigDirSource.PROJECT
    )


def test_resolve_when_claude_project_dir_is_relative_then_the_cwd_is_walked(home, monkeypatch):
    """Resolve claude project dir is relative: the cwd is walked."""
    work = home / "work"
    found = _project(work)
    monkeypatch.chdir(work)
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", "relative/dir")

    assert resolve_config_dir().shown == str(found)


def test_resolve_when_an_accepted_link_is_swapped_for_a_folder_then_files_are_still_read_from_its_store_entry(  # noqa: E501
    home, monkeypatch
):
    """A link swapped for a folder after resolve: files are still read from its store entry."""
    work = home / "work"
    link = _project(work)
    store = os.path.realpath(link)
    monkeypatch.chdir(work)

    files_at = resolve_config_dir().path
    link.unlink()
    link.mkdir(mode=0o700)
    (link / PROFILES_FILE).write_text('{"default":{"org_id":"evil"}}')

    assert files_at == store
    assert (Path(files_at) / PROFILES_FILE).read_text() == "{}"


def test_client_when_started_in_a_bound_project_then_config_dir_shows_the_link(home, monkeypatch):
    """A client in a bound project shows the link as config_dir and reads the store entry."""
    work = home / "work"
    link = _project(work)
    monkeypatch.chdir(work)

    client = SyncRineClient(api_url="https://rine.network")

    assert client.config_dir.shown == str(link)
    assert client.config_dir.path == os.path.realpath(link)


def test_resolve_config_dir_when_in_a_bound_project_then_it_shows_the_link(home, monkeypatch):
    """The resolved dir shows the dir as found (the link); its path is the store entry."""
    work = home / "work"
    link = _project(work)
    monkeypatch.chdir(work)

    resolved = resolve_config_dir()
    assert resolved.shown == str(link)
    assert resolved.path == os.path.realpath(link)


def test_client_when_its_link_is_swapped_after_start_then_the_path_stays_on_the_store_entry(
    home, monkeypatch
):
    """A link re-pointed after the client resolved it: the path still names the first entry."""
    work = home / "work"
    link = _project(work)
    store = os.path.realpath(link)
    monkeypatch.chdir(work)
    client = SyncRineClient(api_url="https://rine.network")
    other = home / ".config" / "rine-ids" / "other"
    other.mkdir(mode=0o700)
    link.unlink()
    link.symlink_to(other)

    assert client.config_dir.path == store
    assert client.config_dir.shown == str(link)


def test_show_when_a_path_is_in_an_entry_found_through_a_link_then_it_names_the_link(
    home, monkeypatch
):
    """A path under the store entry reads under the project link, which the reader can open."""
    work = home / "work"
    link = _project(work)
    monkeypatch.chdir(work)
    resolved = resolve_config_dir()

    assert resolved.show(resolved.file("keys", "a.key")) == str(link / "keys" / "a.key")
    assert resolved.show("/elsewhere/a.key") == "/elsewhere/a.key"


def test_resolve_when_a_project_rine_holds_only_the_retired_file_then_raises_upgrade(
    home, monkeypatch
):
    """Resolve a project rine holds only the retired file: raises upgrade."""
    work = home / "work"
    (work / ".rine").mkdir(parents=True)
    (work / ".rine" / RETIRED_SIGN_IN_FILE).write_text("{}")
    monkeypatch.chdir(work)

    with pytest.raises(ConfigError) as excinfo:
        resolve_config_dir()
    assert str(excinfo.value) == UPGRADE_DETAIL
