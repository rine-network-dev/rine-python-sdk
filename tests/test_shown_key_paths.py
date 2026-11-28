"""Key, wallet and custody errors name the path they were given: the store entry's real file.

The loaders take the dir's ``path`` (what ``ConfigDir`` hands out for file access), so an error
names a file that exists where it says, whether the dir was found through a project link or not.
"""

from __future__ import annotations

import os

import pytest

from rine import resolve_config_dir
from rine._branch_custody import load_branch_files
from rine._crypto.keys import load_agent_keys
from rine._crypto.pq_keys import PQ_KEY_FILENAME, load_pq_key
from rine._crypto.wallet import load_wallet_key
from rine.errors import ConfigError, CryptoError
from tests.bound_dirs import RACES, set_up

_AGENT = "11111111-1111-4111-8111-111111111111"


@pytest.fixture
def project(home, monkeypatch):
    """An accepted project link: its dir as found, and the store entry files live under."""
    set_up(RACES[0], home, monkeypatch)
    resolved = resolve_config_dir()
    assert resolved.shown != resolved.path
    return resolved


def _corrupt(path: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write("not base64 !!")


def test_load_agent_keys_when_a_key_is_missing_then_the_error_names_the_store_entry_file(project):
    """A missing signing key is reported under the store entry."""
    with pytest.raises(CryptoError) as raised:
        load_agent_keys(project.path, _AGENT)

    assert project.path in str(raised.value)
    assert project.shown not in str(raised.value)


def test_load_pq_key_when_the_seed_is_corrupt_then_the_error_names_the_store_entry_file(project):
    """The same mapping holds for the post-quantum seed file's message."""
    _corrupt(os.path.join(project.path, "keys", _AGENT, PQ_KEY_FILENAME))

    with pytest.raises(CryptoError) as raised:
        load_pq_key(project.path, _AGENT)

    assert project.path in str(raised.value)
    assert project.shown not in str(raised.value)


def test_load_wallet_key_when_it_is_missing_then_the_error_names_the_store_entry_file(project):
    """A missing wallet key is reported under the store entry."""
    with pytest.raises(CryptoError) as raised:
        load_wallet_key(project.path, _AGENT)

    assert project.path in str(raised.value)
    assert project.shown not in str(raised.value)


def test_load_branch_files_when_a_secret_is_corrupt_then_the_error_names_the_store_entry_file(
    project,
):
    """A delegate's corrupt branch key is reported under the store entry."""
    folder = os.path.join(project.path, "branch", "ops")
    for name in ("read.key", "sign.key"):
        _corrupt(os.path.join(folder, name))

    with pytest.raises(ConfigError) as raised:
        load_branch_files(project.path, "ops")

    assert project.path in str(raised.value)
    assert project.shown not in str(raised.value)


def test_load_agent_keys_when_the_dir_is_not_a_link_then_the_path_is_unchanged(tmp_path):
    """A dir that was never a project link shows as it is."""
    with pytest.raises(CryptoError) as raised:
        load_agent_keys(str(tmp_path), _AGENT)

    assert str(tmp_path) in str(raised.value)
