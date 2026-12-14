"""Names for received files: the shared vectors (``tests/vectors/files-local``)."""

from __future__ import annotations

import pytest

from rine.local_files import (
    MAX_NAME_BYTES,
    MAX_NAME_CHARS,
    BadFileName,
    SaveRefusedError,
    SaveSlot,
    default_save_dir,
    message_short,
    safe_save_name,
    sanitize_name,
)
from rine.local_files.save_names import with_suffix
from tests.local_files_support import expand, fill, load_vector

NAMES = load_vector("names.json")
SAVE_NAMES = load_vector("save-names.json")
DEFAULT_DIRS = load_vector("default-dir.json")


def test_limits_match_the_shared_vectors():
    assert NAMES["constants"] == {"max_chars": MAX_NAME_CHARS, "max_bytes": MAX_NAME_BYTES}
    assert SAVE_NAMES["max_name_bytes"] == MAX_NAME_BYTES


@pytest.mark.parametrize("case", NAMES["accept"], ids=range(len(NAMES["accept"])))
def test_sanitize_name_accepts(case):
    assert sanitize_name(expand(case["raw"])) == expand(case["stored"])


@pytest.mark.parametrize("raw", NAMES["refuse"], ids=repr)
def test_sanitize_name_refuses(raw):
    with pytest.raises(BadFileName):
        sanitize_name(raw)


@pytest.mark.parametrize(
    "raw",
    NAMES["stable_under_reapplication"],
    ids=range(len(NAMES["stable_under_reapplication"])),
)
def test_sanitize_name_is_stable_under_reapplication(raw):
    once = sanitize_name(expand(raw))
    assert sanitize_name(once) == once


def test_sanitize_name_keeps_a_name_that_differs_only_in_a_space_apart():
    assert sanitize_name("a b.csv") != sanitize_name("a-b.csv")


@pytest.mark.parametrize("case", SAVE_NAMES["message_short"], ids=lambda c: c["id"])
def test_message_short(case):
    expected = case["expect"]
    if expected["ok"]:
        assert message_short(case["id"]) == expected["value"]
    else:
        with pytest.raises(SaveRefusedError) as raised:
            message_short(case["id"])
        assert raised.value.reason == expected["reason"]


@pytest.mark.parametrize(
    "case", SAVE_NAMES["safe_save_name"], ids=range(len(SAVE_NAMES["safe_save_name"]))
)
def test_safe_save_name(case):
    slot = SaveSlot(case["slot"]["message_short"], case["slot"]["index"])
    name = expand(case["name"])
    expected = case["expect"]
    if expected["ok"]:
        saved = safe_save_name(slot, name)
        assert saved == expand(expected["name"])
        assert len(saved.encode()) <= MAX_NAME_BYTES
    else:
        with pytest.raises(SaveRefusedError) as raised:
            safe_save_name(slot, name)
        assert raised.value.reason == expected["reason"]


@pytest.mark.parametrize("case", SAVE_NAMES["with_suffix"], ids=lambda c: f"{c['name']}#{c['n']}")
def test_with_suffix(case):
    assert with_suffix(case["name"], case["n"]) == case["expect"]


@pytest.mark.parametrize("case", DEFAULT_DIRS["cases"], ids=lambda c: c["name"])
def test_default_save_dir(case, tmp_path):
    env = {key: fill(value, tmp_path) for key, value in case["env"].items()}
    home = fill(case["home"], tmp_path)
    expected = case["expect"]
    if expected["ok"]:
        assert default_save_dir(case["agent"], env, home) == fill(expected["path"], tmp_path)
    else:
        with pytest.raises(SaveRefusedError) as raised:
            default_save_dir(case["agent"], env, home)
        assert raised.value.reason == expected["reason"]
