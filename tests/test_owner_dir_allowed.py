"""The owner-dir guard: where the org root may not live."""

from __future__ import annotations

import pytest

from rine._config_location import ConfigDir, ConfigDirSource, config_dir_at
from rine._owner import assert_owner_dir_allowed
from rine.errors import ConfigError


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    return tmp_path / "home"


def test_assert_owner_dir_allowed_rejects_a_git_worktree(tmp_path):
    (tmp_path / ".git").mkdir()
    with pytest.raises(ConfigError, match="git worktree"):
        assert_owner_dir_allowed(str(tmp_path / "owner"), config_dir_at(str(tmp_path / "cfg")))


def test_assert_owner_dir_allowed_rejects_a_symlink_into_a_git_worktree(tmp_path):
    repo = tmp_path / "dotfiles"
    (repo / ".git").mkdir(parents=True)
    link = tmp_path / "link"
    link.symlink_to(repo)
    with pytest.raises(ConfigError, match="git worktree"):
        assert_owner_dir_allowed(str(link / "owner"), config_dir_at(str(tmp_path / "cfg")))


@pytest.mark.parametrize("nested", ["", "owner"])
def test_assert_owner_dir_allowed_rejects_the_runtime_config_dir_and_its_children(
    tmp_path, nested
):
    config_dir = tmp_path / "cfg"
    with pytest.raises(ConfigError, match="runtime config directory"):
        assert_owner_dir_allowed(str(config_dir / nested), config_dir_at(str(config_dir)))


def test_assert_owner_dir_allowed_rejects_an_owner_dir_that_holds_the_config_dir(tmp_path):
    owner_dir = tmp_path / "owner"
    with pytest.raises(ConfigError, match="runtime config directory"):
        assert_owner_dir_allowed(str(owner_dir), config_dir_at(str(owner_dir / "cfg")))


def test_assert_owner_dir_allowed_rejects_the_shown_path_of_a_linked_config_dir(tmp_path):
    store = tmp_path / "store" / "entry"
    link = tmp_path / "project" / ".rine"
    store.mkdir(parents=True)
    link.parent.mkdir()
    config_dir = ConfigDir(path=str(store), shown=str(link), source=ConfigDirSource.PROJECT)
    # The link is not in place yet: the dir `shown` names is judged by its own path too.
    with pytest.raises(ConfigError, match="runtime config directory"):
        assert_owner_dir_allowed(str(link / "owner"), config_dir)


def test_assert_owner_dir_allowed_rejects_the_identity_store_naming_the_env_var(home, tmp_path):
    entry = home / ".config" / "rine-ids" / "other"
    entry.mkdir(parents=True)
    with pytest.raises(ConfigError) as refused:
        assert_owner_dir_allowed(str(entry / "owner"), config_dir_at(str(tmp_path / "cfg")))
    assert "every agent runtime reads there. Set RINE_OWNER_DIR to a directory outside " in str(
        refused.value
    )
    assert "~/.config/rine-ids, such as ~/.config/rine-owner." in str(refused.value)


def test_assert_owner_dir_allowed_accepts_a_project_rine_that_is_not_the_config_dir(
    tmp_path, monkeypatch
):
    (tmp_path / "project" / ".rine").mkdir(parents=True)
    monkeypatch.chdir(tmp_path / "project")
    assert_owner_dir_allowed(
        str(tmp_path / "project" / ".rine" / "owner"), config_dir_at(str(tmp_path / "cfg"))
    )
