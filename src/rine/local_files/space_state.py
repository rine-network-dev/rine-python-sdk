"""The state a space client keeps between runs: what the store holds, and the in-memory store.

:class:`SpaceStateStore` is what a space client asks of its store. :class:`MemorySpaceState` is the
default and lives as long as the process; ``rine.local_files.space_state_dir.ConfigDirSpaceState``
keeps the same state on disk.

Three things live here per space: the high-water mark of each entry (the highest version a
verified listing has shown, so a rollback is noticed), the notices still waiting for a listing that
reaches them, and the cached key ring. A notice is a claim, never a mark: it names a version
without proof that any row carries it, so it is held apart from the marks and only a read of the
log settles it. The ring is an opaque JSON object to this module, whose shape belongs to the space
client.
"""

from __future__ import annotations

import copy
import threading
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

#: The most notices kept pending for one entry; past it the highest ``n`` is dropped.
MAX_PENDING_NOTICES = 16


@dataclass(frozen=True, slots=True)
class HighWater:
    """The highest version of one entry this client has seen."""

    n: int
    version_hash: str


@dataclass(frozen=True, slots=True)
class NoticeMark:
    """A version a member said exists, and the key id that member's message verified under."""

    n: int
    version_hash: str
    author_kid: str


def lifts(current: HighWater | None, mark: HighWater) -> bool:
    """Whether ``mark`` lifts the entry's mark; a mark never lowers and a tie keeps the first."""
    return current is None or mark.n > current.n


def merge_notice(held: Sequence[NoticeMark], notice: NoticeMark) -> tuple[NoticeMark, ...]:
    """``held`` with ``notice`` added, oldest claim first and capped.

    One notice is kept per ``(n, author_kid)``, the first to arrive. Past the cap the highest
    ``n`` goes: it is the least checkable and the likeliest forged.
    """
    if any(mark.n == notice.n and mark.author_kid == notice.author_kid for mark in held):
        return tuple(held)
    return tuple(sorted((*held, notice), key=lambda mark: mark.n)[:MAX_PENDING_NOTICES])


@runtime_checkable
class SpaceStateStore(Protocol):
    """What a space client keeps between calls: high-water marks, pending notices, the key ring."""

    def high_water(self, space_id: str, path_tag: str) -> HighWater | None:
        """The mark recorded for the entry ``path_tag`` of a space, or ``None`` when none is."""

    def record_high_water(self, space_id: str, path_tag: str, mark: HighWater) -> None:
        """Record ``mark`` for an entry; it never lowers one already recorded."""

    def notices(self, space_id: str, path_tag: str) -> tuple[NoticeMark, ...]:
        """The notices of an entry still waiting for a listing to settle them."""

    def record_notice(self, space_id: str, path_tag: str, notice: NoticeMark) -> None:
        """Hold ``notice`` pending for an entry; it never touches the entry's mark."""

    def drop_notices(self, space_id: str, path_tag: str, settled: Sequence[NoticeMark]) -> None:
        """Remove exactly the notices in ``settled``, so one recorded meanwhile survives."""

    def ring(self, space_id: str) -> dict[str, Any] | None:
        """The cached key ring of a space, or ``None`` when none is stored."""

    def store_ring(self, space_id: str, ring: Mapping[str, Any]) -> None:
        """Replace the cached key ring of a space."""


class MemorySpaceState:
    """Space state for the life of the process; thread-safe, and gone when the process ends."""

    def __init__(self) -> None:
        """Start with no marks, no notices and no rings."""
        self._lock = threading.Lock()
        self._marks: dict[tuple[str, str], HighWater] = {}
        self._notices: dict[tuple[str, str], tuple[NoticeMark, ...]] = {}
        self._rings: dict[str, dict[str, Any]] = {}

    def high_water(self, space_id: str, path_tag: str) -> HighWater | None:
        """The mark recorded for the entry ``path_tag`` of a space, or ``None`` when none is."""
        with self._lock:
            return self._marks.get((space_id, path_tag))

    def record_high_water(self, space_id: str, path_tag: str, mark: HighWater) -> None:
        """Record ``mark`` for an entry; it never lowers one already recorded.

        A lower ``n``, or another hash at the same ``n``, is a rollback for the caller to
        raise: the stored mark stays as it was.
        """
        with self._lock:
            if lifts(self._marks.get((space_id, path_tag)), mark):
                self._marks[(space_id, path_tag)] = mark

    def notices(self, space_id: str, path_tag: str) -> tuple[NoticeMark, ...]:
        """The notices of an entry still waiting for a listing to settle them."""
        with self._lock:
            return self._notices.get((space_id, path_tag), ())

    def record_notice(self, space_id: str, path_tag: str, notice: NoticeMark) -> None:
        """Hold ``notice`` pending for an entry; it never touches the entry's mark."""
        with self._lock:
            key = (space_id, path_tag)
            self._notices[key] = merge_notice(self._notices.get(key, ()), notice)

    def drop_notices(self, space_id: str, path_tag: str, settled: Sequence[NoticeMark]) -> None:
        """Remove exactly the notices in ``settled``, so one recorded meanwhile survives."""
        with self._lock:
            key = (space_id, path_tag)
            left = tuple(mark for mark in self._notices.get(key, ()) if mark not in settled)
            if left:
                self._notices[key] = left
            else:
                self._notices.pop(key, None)

    def ring(self, space_id: str) -> dict[str, Any] | None:
        """The cached key ring of a space, or ``None`` when none is stored."""
        with self._lock:
            ring = self._rings.get(space_id)
            return None if ring is None else copy.deepcopy(ring)

    def store_ring(self, space_id: str, ring: Mapping[str, Any]) -> None:
        """Replace the cached key ring of a space."""
        with self._lock:
            self._rings[space_id] = copy.deepcopy(dict(ring))
