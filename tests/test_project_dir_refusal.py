"""What the shared vectors (test_project_dir_vectors.py) cannot say: notice, walk, git, error."""

from __future__ import annotations

import itertools
import json
import os
import subprocess
from pathlib import Path

import pytest

from rine._config_dir import resolve_config_dir
from rine._config_location import ConfigDirSource
from rine._identity_file import IDENTITY_FILE
from rine._project_dir_notice import notice_refused_project_dir
from rine._project_dir_refusal import (
    ADOPT_COMMAND,
    PinDetails,
    ProjectDirRefusalCode,
    ProjectDirRefusedError,
    RefusedProjectDir,
    refusal_text,
)
from rine.testing import bind_link


@pytest.fixture
def work(tmp_path, monkeypatch) -> Path:
    """A cwd under a HOME in a symlink-free tmp root, with no env override in play."""
    home = Path(os.path.realpath(tmp_path)) / "home"
    work = home / "work"
    work.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("RINE_CONFIG_DIR", raising=False)
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
    monkeypatch.chdir(work)
    return work


def _identity_dir(directory: Path, *, identity: bool = True, handle: str | None = None) -> Path:
    """An identity dir: private, with a profile and by default an ``identity.json``."""
    directory.mkdir(parents=True, mode=0o700)
    profile = {"org_id": "org-1", "principal": "agent:agent-1", "agent_id": "agent-1"}
    (directory / "profiles.json").write_text(json.dumps({"default": profile}))
    if identity:
        record = {"home": os.path.realpath(directory), "created_at": "2026-11-21T00:00:00Z"}
        if handle is not None:
            record["handle"] = handle
        (directory / IDENTITY_FILE).write_text(json.dumps(record))
    return directory


_entries = itertools.count()


def _store_entry(**made) -> Path:
    home = Path(os.environ["HOME"])
    return _identity_dir(home / ".config" / "rine-ids" / f"entry-{next(_entries)}", **made)


def _project_dir(parent: Path, *, bound: bool = True, **made) -> Path:
    """A project ``.rine`` as a user makes it: a link to a store entry, in the registry."""
    parent.mkdir(parents=True, exist_ok=True)
    link = parent / ".rine"
    link.symlink_to(_store_entry(**made))
    if bound:
        bind_link(link)
    return link


def _with_foreign_uid(monkeypatch, path: Path) -> None:
    """Make ``os.lstat`` report ``path`` as owned by another uid."""
    real_lstat = os.lstat

    def lstat(target, *args, **kwargs):
        result = real_lstat(target, *args, **kwargs)
        if str(target) != str(path):
            return result
        fields = list(result)
        fields[4] += 1
        return os.stat_result(fields)

    monkeypatch.setattr(os, "lstat", lstat)


def _refused_by_walk() -> RefusedProjectDir:
    """The record of the error the walk stops with."""
    with pytest.raises(ProjectDirRefusedError) as raised:
        resolve_config_dir()
    return raised.value.refused


def test_resolve_when_a_bound_link_is_owned_by_another_user_then_it_is_refused_though_mine(
    work, monkeypatch
):
    """The link itself is checked, not only what it points at."""
    link = _project_dir(work)
    _with_foreign_uid(monkeypatch, link)

    assert _refused_by_walk() == RefusedProjectDir(
        str(link),
        ProjectDirRefusalCode.FOREIGN_OWNER,
        refusal_text(ProjectDirRefusalCode.FOREIGN_OWNER),
    )


def test_resolve_when_a_bound_identity_json_is_owned_by_another_user_then_it_is_refused(
    work, monkeypatch
):
    """An identity.json someone else owns is refused like a malformed one."""
    directory = _project_dir(work)
    _with_foreign_uid(monkeypatch, directory.resolve() / IDENTITY_FILE)

    assert _refused_by_walk() == RefusedProjectDir(
        str(directory),
        ProjectDirRefusalCode.BAD_IDENTITY,
        refusal_text(ProjectDirRefusalCode.BAD_IDENTITY),
    )


def test_resolve_when_an_unbound_dir_is_refused_then_the_notice_names_its_identity_and_adopt(
    work, capsys
):
    """The notice shows who the dir would make this agent, stripped of control characters."""
    directory = _project_dir(work, bound=False, handle="ops\x1b\x07@acme.rine.network")

    resolve_config_dir()

    err = capsys.readouterr().err
    assert f"{directory}: {refusal_text(ProjectDirRefusalCode.NOT_BOUND)}" in err
    assert "handle ops@acme.rine.network, agent agent-1, org org-1" in err
    assert f"{ADOPT_COMMAND} --confirm <handle>" in err
    assert "\x1b" not in err


def test_notice_when_a_refusal_names_a_code_then_the_sentence_is_the_one_refusal_text_gives(
    work, capsys
):
    """The notice words a refusal with the shared sentence for its code."""
    directory = _project_dir(work)
    code = ProjectDirRefusalCode.WRITABLE

    notice_refused_project_dir(RefusedProjectDir(str(directory), code, refusal_text(code)))

    assert f"{directory}: {refusal_text(code)}. It names " in capsys.readouterr().err


def test_resolve_when_a_link_to_a_bound_identity_is_refused_then_the_notice_says_also_bound(
    work, capsys
):
    """The notice names where the identity is also bound, and claims no copy it did not see."""
    original = _project_dir(work.parent / "original")
    (work / ".rine").symlink_to(os.path.realpath(original))

    resolve_config_dir()

    err = capsys.readouterr().err
    assert f"(the identity it links to is also bound at {original})" in err
    assert "copied from" not in err


def test_resolve_when_a_cloned_repo_ships_a_real_folder_then_the_notice_names_it_and_adopt(
    work, capsys
):
    """A real folder is refused as not a link, and the notice points at adopt."""
    directory = _identity_dir(work / ".rine", handle="ops@acme.rine.network")

    resolve_config_dir()

    err = capsys.readouterr().err
    assert f"{directory}: {refusal_text(ProjectDirRefusalCode.NOT_LINKED)}" in err
    assert f"If you made it, run `{ADOPT_COMMAND} --confirm <handle>`" in err


def test_resolve_when_the_registry_is_unreadable_then_it_refuses_with_the_d41_message(work, capsys):
    """A registry nobody can read refuses the walk; it neither skips the dir nor notices it."""
    link = _project_dir(work, bound=False)
    registry = work.parent / ".config" / "rine" / "bound-dirs.json"
    registry.parent.mkdir(parents=True, exist_ok=True)
    registry.write_text("not json")
    registry.chmod(0o600)

    with pytest.raises(ProjectDirRefusedError) as raised:
        resolve_config_dir()

    assert str(raised.value) == (
        f"The project config dir {link} cannot be used: the list of bound project dirs cannot "
        "be read (~/.config/rine/bound-dirs.json). Fix or remove that file, then run "
        "`rine identity bind <name>` again."
    )
    assert capsys.readouterr().err == ""


def test_resolve_when_the_refused_dir_records_nothing_then_the_notice_says_so(work, capsys):
    """A dir with no handle, agent or org says so rather than naming nothing."""
    directory = _project_dir(work, bound=False, identity=False)
    (directory / "profiles.json").write_text("{}")

    resolve_config_dir()

    err = capsys.readouterr().err
    assert "handle (none recorded), agent (none recorded), org (none recorded)" in err


def test_resolve_when_the_repo_has_a_hostile_git_config_then_no_command_runs(work, tmp_path):
    """Resolution runs no git, so a repo's fsmonitor hook never fires."""
    _project_dir(work)
    marker = tmp_path / "PWNED"
    subprocess.run(["git", "init", "-q"], cwd=work, check=True)
    subprocess.run(["git", "config", "core.fsmonitor", f"touch {marker}"], cwd=work, check=True)

    assert resolve_config_dir().source is ConfigDirSource.PROJECT
    assert not marker.exists()


def test_resolve_when_a_nearer_dir_is_refused_then_the_walk_adopts_a_sound_parent(
    work, monkeypatch
):
    """A refused dir is walked past to a sound ancestor."""
    parent = _project_dir(work.parent / "outer")
    deep = work.parent / "outer" / "inner"
    deep.mkdir()
    refused = _project_dir(deep, bound=False, identity=False)
    monkeypatch.chdir(deep)

    resolved = resolve_config_dir()

    assert resolved.shown == str(parent)
    no_identity = ProjectDirRefusalCode.NO_IDENTITY
    assert resolved.refused == (
        RefusedProjectDir(str(refused), no_identity, refusal_text(no_identity)),
    )


def test_resolve_when_the_same_dir_is_refused_twice_then_the_notice_prints_once(work, capsys):
    """The notice is printed once per process for the same dir and reason."""
    _project_dir(work, bound=False, identity=False)

    resolve_config_dir()
    resolve_config_dir()

    assert capsys.readouterr().err.count("ignoring the project config dir") == 1


def test_resolve_when_a_bound_symlink_targets_a_writable_store_then_the_target_is_refused(
    work,
):
    """The symlink's target is what is judged."""
    link = _project_dir(work)
    link.resolve().chmod(0o777)

    assert _refused_by_walk() == RefusedProjectDir(
        str(link), ProjectDirRefusalCode.WRITABLE, refusal_text(ProjectDirRefusalCode.WRITABLE)
    )


def test_resolve_when_a_bound_dir_is_refused_then_the_error_names_the_dir_the_sentence_and_the_fix(
    work,
):
    """The error says which dir, why, and the one command that mends it."""
    link = _project_dir(work)
    link.resolve().chmod(0o777)

    with pytest.raises(ProjectDirRefusedError) as raised:
        resolve_config_dir()

    assert str(raised.value) == (
        f"The project config dir {link} is bound here but cannot be used: "
        f"{refusal_text(ProjectDirRefusalCode.WRITABLE)}. "
        "Make it yours and private (chmod 700), or run `rine identity unbind` here."
    )


def test_resolve_when_a_bound_link_is_repointed_then_the_error_names_both_store_entries(work):
    """A link bound to one store entry and now pointing at another is refused, naming both."""
    link = _project_dir(work)
    bound_to = link.resolve().name
    other = _store_entry()
    link.unlink()
    link.symlink_to(other)

    assert _refused_by_walk() == RefusedProjectDir(
        str(link),
        ProjectDirRefusalCode.PIN_MISMATCH,
        refusal_text(ProjectDirRefusalCode.PIN_MISMATCH, PinDetails(bound_to, other.name)),
        bound_to=bound_to,
    )


def test_refusal_text_when_pin_mismatch_is_asked_without_the_entries_then_it_raises():
    """The one sentence with blanks refuses to be worded without them."""
    with pytest.raises(TypeError):
        refusal_text(ProjectDirRefusalCode.PIN_MISMATCH)  # type: ignore[call-overload]
