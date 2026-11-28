"""What one look at a project ``.rine`` means for the filesystem.

The check resolves the candidate once (one strict ``realpath``) and reads no file through the
link, which a swap could redirect. The races replay real swaps around the look; the twin of this
file is rine-core's ``test/project-dir-faults.test.ts``.
"""

from __future__ import annotations

import os

import pytest

from rine import (
    ConfigDirSource,
    ProjectDirRefusalCode,
    ProjectDirRefusedError,
    resolve_config_dir,
)
from rine._project_dir_check import check_project_dir
from tests.bound_dirs import RACES, set_up, unlocked_home  # noqa: F401  (a shared fixture)

_BOUND = RACES[0]
pytestmark = pytest.mark.usefixtures("unlocked_home")


def test_check_project_dir_when_it_accepts_a_link_then_it_resolves_the_candidate_exactly_once(
    home, monkeypatch
):
    """A second resolution of the path is a second look a swap could land between."""
    set_up(_BOUND, home, monkeypatch)
    candidate = str(home / _BOUND["cwd"] / ".rine")
    real_realpath = os.path.realpath
    resolved: list[str] = []

    def counting(path, **kwargs):
        resolved.append(str(path))
        return real_realpath(path, **kwargs)

    monkeypatch.setattr(os.path, "realpath", counting)

    checked = check_project_dir(candidate)

    assert isinstance(checked, str)
    assert resolved.count(candidate) == 1


def test_resolve_config_dir_when_it_accepts_a_link_then_no_file_is_read_through_the_link(
    home, monkeypatch
):
    """Files are read under the store entry the one look resolved, never under the link."""
    set_up(_BOUND, home, monkeypatch)
    candidate = str(home / _BOUND["cwd"] / ".rine")
    touched: list[str] = []
    for name in ("lstat", "stat"):
        real = getattr(os, name)

        def spy(path, *args, _real=real, **kwargs):
            touched.append(str(path))
            return _real(path, *args, **kwargs)

        monkeypatch.setattr(os, name, spy)
    real_open = os.open

    def opening(path, *args, **kwargs):
        touched.append(str(path))
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", opening)

    assert resolve_config_dir().source is ConfigDirSource.PROJECT

    walk_probes = ("/profiles.json", "/credentials.json")  # the walk's own looks, before the check
    through = [p for p in touched if p.startswith(f"{candidate}/") and not p.endswith(walk_probes)]
    assert through == []


@pytest.mark.skipif(os.geteuid() == 0, reason="a superuser reads what the fault makes unreadable")
def test_resolve_config_dir_when_a_bound_entry_cannot_be_read_then_the_walk_stops_with_unreadable(
    home, monkeypatch
):
    """An EACCES is no candidate that leads nowhere: acting as another identity would be worse."""
    set_up(_BOUND, home, monkeypatch)
    (home / _BOUND["cwd"] / ".rine").resolve().chmod(0o000)

    with pytest.raises(ProjectDirRefusedError) as raised:
        resolve_config_dir()

    assert raised.value.refused.code is ProjectDirRefusalCode.UNREADABLE
