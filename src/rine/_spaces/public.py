"""What a space call hands back: versions and entries as a reader sees them, opened and checked.

Everything here is decrypted client-side. A version whose metadata cannot be read (its epoch is
below this agent's floor, or the server dropped the metadata of a pruned or purged version) has
``None`` for the fields that came from it. ``verification`` is the status of the author's
signature; only a ``verified`` version is ever current.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime  # noqa: TC003 - the field type is part of the public shape

from rine._spaces.errors import VersionStatus  # noqa: TC001 - part of the public shape
from rine._spaces.rows import VersionState  # noqa: TC001 - part of the public shape
from rine._spaces.wire import SpaceRead
from rine._spaces.wire_entries import ChangesPage, PruneResult, UsageRead

#: ``GET …/space``: the space's state, as ``create`` and the space calls report it.
SpaceInfo = SpaceRead
#: ``GET …/space/usage``: bytes by org, then entry by entry.
SpaceUsage = UsageRead
#: ``GET …/space/changes``: one page of the change feed, which shows tags and sizes only.
SpaceChanges = ChangesPage

__all__ = [
    "PruneResult",
    "RmResult",
    "SpaceChanges",
    "SpaceEntry",
    "SpaceFile",
    "SpaceInfo",
    "SpaceUsage",
    "SpaceVersion",
]


@dataclass(frozen=True, slots=True)
class SpaceVersion:
    """One version of an entry, as the log shows it."""

    n: int
    state: VersionState
    verification: VersionStatus
    version_hash: bytes
    author_agent_id: str | None
    author_org_id: str | None
    created_at: datetime
    expires_at: datetime | None
    path: str | None = None
    name: str | None = None
    media_type: str | None = None
    size: int | None = None
    note: str | None = None
    deleted: bool = False


@dataclass(frozen=True, slots=True)
class SpaceEntry(SpaceVersion):
    """The current version of an entry, with the entry's id.

    ``entry_id`` is ``None`` on the entry a first write returns: the server answers a write with
    the version and not the entry.
    """

    entry_id: str | None = None


@dataclass(frozen=True, slots=True)
class SpaceFile:
    """A file read from a space: its bytes and the entry they belong to.

    ``verified_author`` is the agent id whose signature on this version checked out, or ``None``
    when it did not (an erased or unknown author).
    """

    data: bytes
    entry: SpaceEntry
    verified_author: str | None


@dataclass(frozen=True, slots=True)
class RmResult:
    """What a delete did: the tombstone it wrote, or what a purge freed.

    A plain delete writes a tombstone version ``n`` and frees nothing at once. A purge removes
    every version and reports the bytes it frees by the org that paid for them.
    """

    path: str
    n: int | None
    versions_purged: int
    freed_bytes_by_org: dict[str, int]
