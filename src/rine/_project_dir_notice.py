"""The stderr notice for a project ``.rine/`` the walk skipped."""

from __future__ import annotations

import sys

from rine._project_dir_identity import describe_project_dir_identity
from rine._project_dir_refusal import ADOPT_COMMAND, RefusedProjectDir

_noticed: set[str] = set()


def _provenance(refused: RefusedProjectDir) -> str:
    """The parenthesised facts about where the folder came from, if any are known."""
    copied = "" if refused.copied_from is None else f" (it was copied from {refused.copied_from})"
    elsewhere = (
        ""
        if refused.also_bound_at is None
        else f" (the identity it links to is also bound at {refused.also_bound_at})"
    )
    return copied + elsewhere


def _advice(refused: RefusedProjectDir) -> str:
    """What to do about the refusal: adopt it, if the user made it."""
    return (
        f" If you made it, run `{ADOPT_COMMAND} --confirm <handle>`; "
        "do not adopt a folder you did not create."
    )


def notice_refused_project_dir(refused: RefusedProjectDir) -> None:
    """Say once per process, on stderr, that a project dir was skipped and how to adopt it."""
    line = (
        f"rine: ignoring the project config dir {refused.dir}: {refused.reason}"
        f"{_provenance(refused)}. "
        f"It names {describe_project_dir_identity(refused.dir)}.{_advice(refused)}"
    )
    if line in _noticed:
        return
    _noticed.add(line)
    print(line, file=sys.stderr)
