"""What a refused project ``.rine/`` is called and said to be.

The twin of ``rine-core/src/project-dir-refusal.ts``: a code a caller branches on, the one
sentence each code is worded with, the record the walk keeps of a skipped dir and the error a dir
the user bound (or one nobody can read) is refused with. The notice and that error take their
words from :func:`refusal_text`.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from enum import StrEnum
from typing import Literal, overload

from rine._bound_dirs import BOUND_DIRS_FILE, links_to_project_entry
from rine._identity_file import IDENTITY_FILE
from rine._terminal_text import strip_control
from rine.errors import ConfigError

#: The command that records a refused ``.rine/`` as this user's; it needs ``--confirm <handle>``.
ADOPT_COMMAND = "rine identity adopt"


class ProjectDirRefusalCode(StrEnum):
    """Why a project ``.rine/`` is not adopted; the sentence for each is :func:`refusal_text`."""

    FOREIGN_OWNER = "foreign_owner"
    WRITABLE = "writable"
    NO_IDENTITY = "no_identity"
    BAD_IDENTITY = "bad_identity"
    UNREADABLE = "unreadable"
    NOT_LINKED = "not_linked"
    NOT_IN_STORE = "not_in_store"
    REGISTRY_UNREADABLE = "registry_unreadable"
    NOT_BOUND = "not_bound"
    PIN_MISMATCH = "pin_mismatch"


@dataclass(frozen=True, slots=True)
class PinDetails:
    """The two store entries of a link that no longer points where it was bound."""

    #: The store entry the registry pinned the link to.
    bound_to: str
    #: The store entry it points at now.
    links_to: str


_SENTENCES = {
    ProjectDirRefusalCode.FOREIGN_OWNER: "it is owned by another user",
    ProjectDirRefusalCode.WRITABLE: "it is writable by its group or by others",
    ProjectDirRefusalCode.NO_IDENTITY: "it holds no identity",
    ProjectDirRefusalCode.BAD_IDENTITY: f"its {IDENTITY_FILE} is unreadable",
    ProjectDirRefusalCode.UNREADABLE: "it cannot be read by you",
    ProjectDirRefusalCode.NOT_LINKED: "it is a folder, not a link into the identity store",
    ProjectDirRefusalCode.NOT_IN_STORE: "it links outside the identity store",
    ProjectDirRefusalCode.REGISTRY_UNREADABLE: (
        f"the list of bound project dirs cannot be read (~/.config/rine/{BOUND_DIRS_FILE})"
    ),
    ProjectDirRefusalCode.NOT_BOUND: "it is not one you made, bound or adopted here",
}


@overload
def refusal_text(code: Literal[ProjectDirRefusalCode.PIN_MISMATCH], pins: PinDetails) -> str: ...
@overload
def refusal_text(code: ProjectDirRefusalCode, pins: None = None) -> str: ...
def refusal_text(code: ProjectDirRefusalCode, pins: PinDetails | None = None) -> str:
    """The sentence for ``code``; a re-pointed link also names its old and new store entries.

    Raises:
        TypeError: ``code`` is ``PIN_MISMATCH`` and ``pins`` is missing.
    """
    if code is not ProjectDirRefusalCode.PIN_MISMATCH:
        return _SENTENCES[code]
    if pins is None:
        raise TypeError(f"{code} needs the two store entries it names")
    return (
        f"it now links to {strip_control(pins.links_to)}, not to {strip_control(pins.bound_to)}, "
        "which you bound here"
    )


@dataclass(frozen=True, slots=True)
class RefusedProjectDir:
    """A project ``.rine/`` the walk skipped: its code, the sentence, and where it came from.

    ``copied_from`` is where it was copied from (the location its ``identity.json`` records,
    when that is not where it is); ``also_bound_at``, for an unbound link, is another location
    where its store entry is bound; ``bound_to``, for a bound link now pointing elsewhere, is the
    store entry the registry pinned it to.
    """

    dir: str
    code: ProjectDirRefusalCode
    #: :func:`refusal_text` for the code.
    reason: str
    copied_from: str | None = None
    also_bound_at: str | None = None
    bound_to: str | None = None


def _by_hand(held: str) -> str:
    """What to do by hand with a ``.rine`` that holds an identity itself (unbind leaves it)."""
    return (
        f"the {held} by hand (`rine identity unbind` leaves it alone), "
        "then run `rine identity bind <name>`"
    )


def _held_by(directory: str) -> str | None:
    """How the ``.rine`` at ``directory`` holds an identity itself (unbind leaves it alone).

    ``"folder"`` for a real folder or file, ``"link"`` for a link to a project's own entry,
    ``None`` for any other link or one that cannot be looked at (unbind then works).
    """
    try:
        if not os.path.islink(directory):
            os.lstat(directory)
            return "folder"
        return "link" if links_to_project_entry(directory) else None
    except OSError:
        return None


def _fix_for(refused: RefusedProjectDir) -> str:
    code = refused.code
    if code in (
        ProjectDirRefusalCode.FOREIGN_OWNER,
        ProjectDirRefusalCode.WRITABLE,
        ProjectDirRefusalCode.UNREADABLE,
    ):
        return "Make it yours and private (chmod 700), or run `rine identity unbind` here."
    if code is ProjectDirRefusalCode.REGISTRY_UNREADABLE:
        return "Fix or remove that file, then run `rine identity bind <name>` again."
    held = _held_by(refused.dir)
    match code:
        case ProjectDirRefusalCode.NO_IDENTITY | ProjectDirRefusalCode.BAD_IDENTITY:
            rebind = (
                "run `rine identity unbind` here and bind it again"
                if held is None
                else f"remove {_by_hand(held)}"
            )
            restore = (
                f"{IDENTITY_FILE} and profiles.json"
                if code is ProjectDirRefusalCode.NO_IDENTITY
                else IDENTITY_FILE
            )
            return f"Restore its {restore}, or {rebind}."
        case ProjectDirRefusalCode.PIN_MISMATCH if held is None:
            return (
                "If you re-pointed it, run `rine identity bind <name>` again; "
                "if not, remove the link."
            )
        case _:
            if held is None:
                return "Run `rine identity unbind` here, then bind it again."
            return f"Remove {_by_hand(held)}."


def _subject(refused: RefusedProjectDir) -> str:
    """What the message says about the dir, by why it was refused."""
    match refused.code:
        case ProjectDirRefusalCode.UNREADABLE:
            return f"The project config dir {refused.dir} cannot be read"
        case ProjectDirRefusalCode.REGISTRY_UNREADABLE:
            return f"The project config dir {refused.dir} cannot be used"
        case _:
            return f"The project config dir {refused.dir} is bound here but cannot be used"


class ProjectDirRefusedError(ConfigError):
    """A project ``.rine/`` that cannot be used.

    One the registry binds, one nobody can read, or any one while the registry cannot be read.

    The walk stops here: acting as the global identity instead would swap who this process is.
    ``refused`` is the record.
    """

    def __init__(self, refused: RefusedProjectDir) -> None:
        super().__init__(f"{_subject(refused)}: {refused.reason}. {_fix_for(refused)}")
        self.refused = refused
