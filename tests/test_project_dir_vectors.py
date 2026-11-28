"""Replays rine-core's shared project-dir adoption vectors (test/project-dir-vectors.test.ts)."""

from __future__ import annotations

import json
import os
from typing import TYPE_CHECKING

import pytest

from rine import (
    ConfigDirSource,
    ProjectDirRefusalCode,
    ProjectDirRefusedError,
    RefusedProjectDir,
    resolve_config_dir,
)
from rine._identity_file import IDENTITY_FILE
from rine._project_dir_identity import describe_project_dir_identity
from rine._project_dir_refusal import PinDetails, refusal_text
from tests.bound_dirs import (
    FIXTURE,
    NOTICES,
    RACES,
    VECTORS,
    inject_at,
    set_up,
    unlocked_home,  # noqa: F401  (a shared fixture)
)

if TYPE_CHECKING:
    from pathlib import Path

_SENTENCES = FIXTURE["refusal_text"]
pytestmark = pytest.mark.usefixtures("unlocked_home")


@pytest.mark.parametrize("vector", VECTORS, ids=[v["name"] for v in VECTORS])
def test_project_dir_vectors_when_replayed_then_python_agrees_with_rine_core(
    vector, home, monkeypatch
):
    """Each shared vector resolves to the same source, dir and refusals as in rine-core.

    ``expect.bound`` pins rine-core's registry writer, which the Python SDK does not have.
    """
    if vector.get("not_as_root") and os.geteuid() == 0:
        pytest.skip("a superuser can read what the vector makes unreadable")
    set_up(vector, home, monkeypatch)
    if vector.get("uid") == "other":
        me = os.stat(home).st_uid
        monkeypatch.setattr(os, "getuid", lambda: me + 1)
    for name, value in vector.get("env", {}).items():
        monkeypatch.setenv(name, value)

    _assert_resolution(vector["expect"], home)


@pytest.mark.parametrize("vector", RACES, ids=[r["name"] for r in RACES])
def test_project_dir_races_when_replayed_then_python_agrees_with_rine_core(
    vector, home, monkeypatch
):
    """A link swapped around the walk's one look never changes what the check decided from.

    The ``race`` ops run once, as the look begins (``before_look``) or right after it
    (``after_look``), as in rine-core's ``project-dir-races.test.ts``.
    """
    set_up(vector, home, monkeypatch)
    inject_at(monkeypatch, vector["when"], home / vector["cwd"] / ".rine", vector["race"], home)

    _assert_resolution(vector["expect"], home)


def test_refusal_text_when_asked_for_every_code_then_the_sentences_equal_the_vectors_table():
    """The one table both stacks read the sentences from is the one the code words them with."""
    assert sorted(_SENTENCES) == sorted(ProjectDirRefusalCode)
    for code in ProjectDirRefusalCode:
        said = (
            refusal_text(code, PinDetails(bound_to="alpha", links_to="beta"))
            if code is ProjectDirRefusalCode.PIN_MISMATCH
            else refusal_text(code)
        )
        assert said == _SENTENCES[code].replace("{bound_to}", "alpha").replace(
            "{links_to}", "beta"
        )


def _assert_resolution(expect: dict, home: Path) -> None:
    """Resolve and assert the answer, or the error the vector names."""
    if "throws" not in expect:
        _assert_outcome(resolve_config_dir(), expect, home)
        return
    named = expect["throws"]
    with pytest.raises(ProjectDirRefusedError) as raised:
        resolve_config_dir()
    refused = raised.value.refused
    code = ProjectDirRefusalCode(named["code"])
    assert (refused.dir, refused.code) == (str(home / named["dir"]), code)
    assert refused.reason == (
        refusal_text(code, PinDetails(named["bound_to"], named["links_to"]))
        if code is ProjectDirRefusalCode.PIN_MISMATCH
        else refusal_text(code)
    )
    if "fix" in named:
        assert str(raised.value).endswith(f". {named['fix']}")
    assert refused.bound_to == named.get("bound_to")
    assert refused.copied_from == (
        str(home / named["copied_from"]) if "copied_from" in named else None
    )


def _assert_outcome(resolved, expect: dict, home: Path) -> None:
    assert resolved.source is ConfigDirSource(expect["source"])
    if "dir" in expect:
        assert resolved.shown == str(home / expect["dir"])
    if "real_dir" in expect:
        assert resolved.path == str(home / expect["real_dir"])
    assert resolved.refused == tuple(
        RefusedProjectDir(
            str(home / r["dir"]),
            ProjectDirRefusalCode(r["code"]),
            _SENTENCES[r["code"]],
            str(home / r["copied_from"]) if "copied_from" in r else None,
            str(home / r["also_bound_at"]) if "also_bound_at" in r else None,
        )
        for r in expect.get("refused", [])
    )


@pytest.mark.parametrize("notice", NOTICES, ids=[n["name"] for n in NOTICES])
def test_refusal_notice_vectors_when_replayed_then_python_names_what_rine_core_names(notice, home):
    """The notice names the identity with the same text in both stacks, so --confirm matches."""
    directory = home / "work" / ".rine"
    directory.mkdir(parents=True, mode=0o700)
    identity = {"home": str(directory), "created_at": "2026-11-21T00:00:00Z"}
    (directory / IDENTITY_FILE).write_text(json.dumps({**identity, "handle": notice["handle"]}))
    profile = {k: notice[k] for k in ("agent_id", "org_id") if k in notice}
    nested = notice.get("profiles_nested")
    profiles = json.dumps({"default": profile}) if nested is None else "[" * nested
    (directory / "profiles.json").write_text(profiles)

    assert describe_project_dir_identity(str(directory)) == notice["expect"]
