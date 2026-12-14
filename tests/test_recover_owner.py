"""Owner-only recovery: the root and the profile are written, nothing else, no request."""

from __future__ import annotations

import os

import pytest
import respx

from rine import async_restore_owner_from_phrase, restore_owner_from_phrase
from rine._crypto.org_words import org_words
from rine._crypto.phrase import PhraseError, phrase_from_entropy
from rine._owner import has_root, load_root
from rine._principal import org_principal
from rine._profiles import get_profile
from rine.errors import ConfigError
from rine.testing import WORLD

PHRASE = phrase_from_entropy(WORLD.root)


def _dirs(tmp_path) -> tuple[str, str]:
    """A fresh runtime config dir and a fresh owner dir under the test's tmp path."""
    return str(tmp_path / "config"), str(tmp_path / "owner")


@respx.mock(assert_all_called=False)
def test_restore_owner_when_the_phrase_reads_then_root_and_profile_are_written_without_a_request(
    tmp_path,
):
    """The org is a function of the phrase: the dir gets root + profile and no request leaves."""
    config_dir, owner_dir = _dirs(tmp_path)

    restored = restore_owner_from_phrase(config_dir, PHRASE, owner_dir=owner_dir)

    assert restored.org_id == WORLD.org_id
    assert restored.org_words == org_words(WORLD.org_id)
    assert load_root(owner_dir) == WORLD.root
    assert get_profile(owner_dir) == {
        "org_id": WORLD.org_id,
        "principal": str(org_principal(WORLD.org_id)),
    }
    assert respx.calls.call_count == 0
    assert not os.path.exists(config_dir)
    assert not os.path.exists(os.path.join(owner_dir, "tokens.json"))


def test_restore_owner_when_the_dir_holds_an_org_then_it_is_refused_and_unchanged(tmp_path):
    """One org per owner dir: a second restore raises and leaves the first root in place."""
    config_dir, owner_dir = _dirs(tmp_path)
    restore_owner_from_phrase(config_dir, PHRASE, owner_dir=owner_dir)

    with pytest.raises(ConfigError):
        restore_owner_from_phrase(config_dir, PHRASE, owner_dir=owner_dir)

    assert load_root(owner_dir) == WORLD.root


def test_restore_owner_when_the_phrase_is_bad_then_phrase_error_and_nothing_is_written(tmp_path):
    """A phrase that does not read writes no root, and the error never echoes it."""
    config_dir, owner_dir = _dirs(tmp_path)
    bad = "abandon " * 23 + "zoo"

    with pytest.raises(PhraseError) as err:
        restore_owner_from_phrase(config_dir, bad, owner_dir=owner_dir)

    assert not has_root(owner_dir)
    assert "abandon abandon" not in str(err.value)


async def test_async_restore_owner_when_the_phrase_reads_then_it_matches_the_sync_result(tmp_path):
    """The async variant writes the same root and returns the same org."""
    config_dir, owner_dir = _dirs(tmp_path)

    restored = await async_restore_owner_from_phrase(config_dir, PHRASE, owner_dir=owner_dir)

    assert restored.org_id == WORLD.org_id
    assert load_root(owner_dir) == WORLD.root
