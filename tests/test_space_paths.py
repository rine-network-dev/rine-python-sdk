"""Space paths, path tags, the path binding check and version notes, against the shared vectors."""

from __future__ import annotations

import pytest

from rine._spaces import (
    NoteRefusal,
    PathRefusal,
    SpaceMetaMismatchError,
    SpaceNoteError,
    SpacePathError,
    check_note,
    check_path_binding,
    normalize_path,
    path_tag,
)
from tests.space_vectors import load_manifest, load_space

_PATHS = load_space()["paths"]
_PATH_KEY = bytes.fromhex(_PATHS["path_key"])


@pytest.mark.parametrize("case", _PATHS["accept"], ids=lambda case: repr(case["input"]))
def test_normalize_path_when_accepted_returns_the_vector_path(case: dict[str, str]) -> None:
    assert normalize_path(case["input"]) == case["path"]


@pytest.mark.parametrize("case", _PATHS["reject"], ids=lambda case: repr(case["input"]))
def test_normalize_path_when_refused_names_the_vector_problem(case: dict[str, str]) -> None:
    with pytest.raises(SpacePathError) as refused:
        normalize_path(case["input"])
    assert refused.value.refusal is PathRefusal(case["problem"])
    assert refused.value.code == case["problem"]


def test_normalize_path_when_not_a_string_is_refused() -> None:
    with pytest.raises(SpacePathError) as refused:
        normalize_path(7)
    assert refused.value.refusal is PathRefusal.NOT_STRING


@pytest.mark.parametrize("case", _PATHS["tags"], ids=lambda case: case["path"][:30])
def test_path_tag_when_keyed_returns_the_vector_tag(case: dict[str, str]) -> None:
    assert path_tag(_PATH_KEY, case["path"]) == case["tag"]


@pytest.mark.parametrize("case", _PATHS["binding"], ids=lambda case: case["meta_path"][:30])
def test_check_path_binding_when_meta_path_differs_refuses_as_the_vector_says(
    case: dict[str, str],
) -> None:
    if case["expect"] == "accept":
        assert check_path_binding(_PATH_KEY, case["entry_tag"], case["meta_path"])
        return
    with pytest.raises(SpaceMetaMismatchError) as refused:
        check_path_binding(_PATH_KEY, case["entry_tag"], case["meta_path"])
    assert refused.value.code == case["expect"]


@pytest.mark.parametrize(
    "case", load_manifest()["meta_notes"], ids=lambda case: repr(case["note"])[:30]
)
def test_check_note_when_checked_gives_the_vector_verdict(case: dict[str, object]) -> None:
    if case["expect"] == "accept":
        check_note(case["note"])
        return
    with pytest.raises(SpaceNoteError) as refused:
        check_note(case["note"])
    assert refused.value.refusal is NoteRefusal(str(case["expect"]))
