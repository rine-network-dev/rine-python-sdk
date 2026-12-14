"""Space state kept in a config dir, so marks and pending notices outlive the process.

One small JSON file per space under ``<config dir>/spaces/``, written atomically (0600) under a
cross-process lock, because a CLI call and an MCP server can run on the same dir at once. The
file holds ``high_water`` (a mark per entry), ``ring`` and an optional ``notices`` object (a list
of pending notices per entry; absent reads as none). The rine-core client writes the same layout.
A file that is there but cannot be read fails closed: it is never read as empty and overwritten,
because an empty mark set would let a rolled-back entry through.
"""

from __future__ import annotations

import json
import os
import re
from typing import TYPE_CHECKING, Any

from rine._config import _write_atomic
from rine._file_lock import FileLockTiming, file_lock
from rine.errors import ConfigError
from rine.local_files.space_state import HighWater, NoticeMark, lifts, merge_notice

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

#: The critical section is one small read and one atomic write, so a holder older than
#: ``stale_ms`` is dead; a waiter gives up before it would take a live holder's lock.
_STATE_LOCK = FileLockTiming(stale_ms=30000, timeout_ms=10000, poll_ms=50)
_SPACE_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
_SPACES_DIR = "spaces"


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_mark(mark: object, extra: tuple[str, ...] = ()) -> bool:
    """Whether ``mark`` has an ``n``, a ``version_hash`` and the ``extra`` text keys."""
    return (
        isinstance(mark, dict)
        and _is_int(mark.get("n"))
        and isinstance(mark.get("version_hash"), str)
        and all(isinstance(mark.get(key), str) for key in extra)
    )


def _noticed(wire: dict[str, Any]) -> NoticeMark:
    return NoticeMark(wire["n"], wire["version_hash"], wire["author_kid"])


class ConfigDirSpaceState:
    """Space state in a config dir: entry high-water marks, pending notices and the key ring."""

    def __init__(self, config_dir: str) -> None:
        """Keep space state under ``config_dir``; nothing is read or made until it is used."""
        self._dir = os.path.join(config_dir, _SPACES_DIR)

    def high_water(self, space_id: str, path_tag: str) -> HighWater | None:
        """The mark recorded for the entry ``path_tag`` of a space, or ``None`` when none is."""
        mark = self._read(self._path(space_id))["high_water"].get(path_tag)
        return None if mark is None else HighWater(n=mark["n"], version_hash=mark["version_hash"])

    def record_high_water(self, space_id: str, path_tag: str, mark: HighWater) -> None:
        """Record ``mark`` for an entry; it never lowers one already recorded.

        A lower ``n``, or another hash at the same ``n``, is a rollback for the caller to
        raise: the stored mark stays as it was.
        """
        path = self._path(space_id)
        with self._locked(path):
            state = self._read(path)
            held = state["high_water"].get(path_tag)
            current = None if held is None else HighWater(held["n"], held["version_hash"])
            if not lifts(current, mark):
                return
            state["high_water"][path_tag] = {"n": mark.n, "version_hash": mark.version_hash}
            self._write(path, state)

    def notices(self, space_id: str, path_tag: str) -> tuple[NoticeMark, ...]:
        """The notices of an entry still waiting for a listing to settle them."""
        held = self._read(self._path(space_id))["notices"].get(path_tag, [])
        return tuple(_noticed(wire) for wire in held)

    def record_notice(self, space_id: str, path_tag: str, notice: NoticeMark) -> None:
        """Hold ``notice`` pending for an entry; it never touches the entry's mark."""
        path = self._path(space_id)
        with self._locked(path):
            state = self._read(path)
            held = tuple(_noticed(wire) for wire in state["notices"].get(path_tag, []))
            state["notices"][path_tag] = [
                {"n": m.n, "version_hash": m.version_hash, "author_kid": m.author_kid}
                for m in merge_notice(held, notice)
            ]
            self._write(path, state)

    def drop_notices(self, space_id: str, path_tag: str, settled: Sequence[NoticeMark]) -> None:
        """Remove exactly the notices in ``settled``, so one recorded meanwhile survives."""
        path = self._path(space_id)
        with self._locked(path):
            state = self._read(path)
            held = state["notices"].get(path_tag, [])
            left = [wire for wire in held if _noticed(wire) not in settled]
            if len(left) == len(held):
                return
            if left:
                state["notices"][path_tag] = left
            else:
                del state["notices"][path_tag]
            self._write(path, state)

    def ring(self, space_id: str) -> dict[str, Any] | None:
        """The cached key ring of a space, or ``None`` when none is stored."""
        ring: dict[str, Any] | None = self._read(self._path(space_id))["ring"]
        return ring

    def store_ring(self, space_id: str, ring: Mapping[str, Any]) -> None:
        """Replace the cached key ring of a space."""
        path = self._path(space_id)
        with self._locked(path):
            state = self._read(path)
            state["ring"] = dict(ring)
            self._write(path, state)

    def _path(self, space_id: str) -> str:
        """The state file of a space; an id that is not one plain name never reaches a path."""
        if not _SPACE_ID.fullmatch(space_id):
            raise ConfigError(f"{space_id!r} is not a valid space id")
        return os.path.join(self._dir, f"{space_id}.json")

    @staticmethod
    def _locked(path: str) -> Any:
        return file_lock(
            f"{path}.lock", _STATE_LOCK, lambda: ConfigError(f"{path} is busy; try again")
        )

    @staticmethod
    def _read(path: str) -> dict[str, Any]:
        """The stored state; a missing file reads as empty, a present but malformed one raises."""
        try:
            with open(path, encoding="utf-8") as handle:
                parsed = json.load(handle)
        except FileNotFoundError:
            return {"high_water": {}, "notices": {}, "ring": None}
        except ValueError as error:
            raise _unreadable(path) from error
        if not isinstance(parsed, dict):
            raise _unreadable(path)
        marks, ring = parsed.get("high_water"), parsed.get("ring")
        notices = parsed.get("notices", {})
        if not isinstance(marks, dict) or not (ring is None or isinstance(ring, dict)):
            raise _unreadable(path)
        if not isinstance(notices, dict) or not all(
            isinstance(held, list) and all(_is_mark(wire, ("author_kid",)) for wire in held)
            for held in notices.values()
        ):
            raise _unreadable(path)
        if not all(_is_mark(mark) for mark in marks.values()):
            raise _unreadable(path)
        return {"high_water": marks, "notices": notices, "ring": ring}

    @staticmethod
    def _write(path: str, state: dict[str, Any]) -> None:
        body = dict(state)
        if not body["notices"]:
            del body["notices"]
        _write_atomic(path, json.dumps({"v": 1, **body}, separators=(",", ":")))


def _unreadable(path: str) -> ConfigError:
    return ConfigError(f"{path} is not readable space state; move it aside to start fresh")
