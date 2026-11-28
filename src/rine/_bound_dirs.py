"""The read side of ``bound-dirs.json``, the per-user registry of bound project ``.rine`` links.

The twin of ``rine-core/src/bound-dirs.ts``, which also holds the writer (``rine identity new
--here``, ``bind`` and ``adopt`` record a link, ``unbind`` forgets it). A project's identity always
lives in the identity store, which no repository writes; the project holds only a ``.rine`` link
to it. A tree cannot prove its own binding, so the binding lives in the global config dir. An
entry is keyed by where the ``.rine`` is and pins the link there (``dev``/``ino`` as decimal
strings) and the store entry it points at, so a link swapped in or repointed later does not match.
"""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass

from rine._config_location import global_config_dir, identity_store_dir
from rine._owned_file import LEADS_NOWHERE, OwnedFileError, read_owned_json

BOUND_DIRS_FILE = "bound-dirs.json"
#: The prefix of the store entries that hold one project's own identity (made by ``identity new
#: --here`` or adopted from a folder). A plain name is a slug, which cannot hold a ``.``.
PROJECT_ENTRY_PREFIX = "project."
_MAX_BOUND_DIRS_BYTES = 1024 * 1024
_DECIMAL_RE = re.compile(r"[0-9]+")


@dataclass(frozen=True, slots=True)
class BoundDir:
    """One registry entry: a ``.rine`` link and the identity-store entry it points at."""

    dev: str
    ino: str
    store_entry: str


class BoundDirsError(Exception):
    """A registry that is present but not one rine wrote."""


def bound_dirs_path() -> str:
    return os.path.join(global_config_dir(), BOUND_DIRS_FILE)


def bound_dir_key(dot_rine: str) -> str:
    """Where a ``.rine`` entry is: the real path of the dir holding it, plus its own name."""
    return os.path.join(os.path.realpath(os.path.dirname(dot_rine)), os.path.basename(dot_rine))


@dataclass(frozen=True, slots=True)
class LinkSnapshot:
    """One look at a ``.rine``, taken once: a check reads this, never the path again.

    A link swapped after the look cannot change what the check decided from.
    """

    #: The ``.rine`` itself (``lstat``).
    entry: os.stat_result
    #: What it points at (``stat``); the ``.rine`` itself when it is not a link.
    target: os.stat_result
    #: The ``.rine`` with every link resolved: for an accepted link the store entry, where its
    #: files are read.
    real: str
    #: Where the registry keys it (:func:`bound_dir_key`).
    key: str


def snapshot_link(dot_rine: str) -> LinkSnapshot:
    """Look at ``dot_rine``: ``lstat``, ``stat`` of its target and one strict ``realpath`` of it.

    The dir holding it is resolved once more, for the key.

    Raises:
        OSError: ``dot_rine`` leads nowhere (an errno in ``LEADS_NOWHERE``) or cannot be reached.
    """
    entry = os.lstat(dot_rine)
    target = os.stat(dot_rine) if stat.S_ISLNK(entry.st_mode) else entry
    return LinkSnapshot(
        entry, target, os.path.realpath(dot_rine, strict=True), bound_dir_key(dot_rine)
    )


def in_identity_store(real: str) -> bool:
    """Whether ``real``, a resolved ``.rine``, is a direct child of the identity store."""
    return os.path.dirname(real) == os.path.realpath(identity_store_dir())


def links_to_project_entry(link: str) -> bool:
    """Whether the link ``link`` points at a project's own identity in the store.

    ``rine identity unbind`` and ``bind`` leave such a ``.rine`` alone, and the refusal of a
    bound one says so in its advice.
    """
    try:
        real = os.path.realpath(link, strict=True)
    except OSError as error:
        # A dangling, looping or broken-path link holds no identity of the project's own.
        if error.errno in LEADS_NOWHERE:
            return False
        raise
    return in_identity_store(real) and os.path.basename(real).startswith(PROJECT_ENTRY_PREFIX)


def pin_of(snapshot: LinkSnapshot) -> BoundDir:
    """What a registry entry pins for the link ``snapshot`` saw: the link and its store entry."""
    return BoundDir(
        str(snapshot.entry.st_dev), str(snapshot.entry.st_ino), os.path.basename(snapshot.real)
    )


def _matches(pattern: re.Pattern[str], value: object) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _parse_entry(value: object) -> BoundDir | None:
    """The entry ``value`` holds, or ``None`` when rine did not write it (it binds nothing)."""
    body = value if isinstance(value, dict) else {}
    dev, ino, store_entry = (body.get(k) for k in ("dev", "ino", "store_entry"))
    if not (_matches(_DECIMAL_RE, dev) and _matches(_DECIMAL_RE, ino)):
        return None
    if not isinstance(store_entry, str):
        return None
    return BoundDir(str(dev), str(ino), store_entry)


def read_bound_dirs() -> dict[str, BoundDir]:
    """The registry; a missing one is empty, and an entry rine did not write is skipped.

    Raises:
        BoundDirsError: The file is unsafe, unreadable or has no ``dirs`` object.
    """
    try:
        body = read_owned_json(bound_dirs_path(), _MAX_BOUND_DIRS_BYTES)
    except OwnedFileError as error:
        raise BoundDirsError(str(error)) from None
    if body is None:
        return {}
    dirs = body.get("dirs") if isinstance(body, dict) else None
    if not isinstance(dirs, dict):
        raise BoundDirsError("no dirs object")
    parsed = {key: _parse_entry(value) for key, value in dirs.items()}
    return {key: entry for key, entry in parsed.items() if entry is not None}


def _still_holds(at: str, recorded: BoundDir) -> bool:
    """Whether ``at`` still holds the link ``recorded`` pins; a place gone or relinked does not."""
    try:
        return pin_of(snapshot_link(at)) == recorded
    except OSError:
        return False


def bound_elsewhere(dirs: dict[str, BoundDir], snapshot: LinkSnapshot) -> str | None:
    """The first other location, in code-point order, where ``snapshot``'s store entry is bound.

    Only a location that still holds the bound link is named.
    """
    entry = os.path.basename(snapshot.real)
    return next(
        (
            at
            for at in sorted(dirs)
            if at != snapshot.key and dirs[at].store_entry == entry and _still_holds(at, dirs[at])
        ),
        None,
    )
