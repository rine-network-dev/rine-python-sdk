"""Deleting from a space: a signed tombstone, or a purge of every version."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rine._spaces.enc_meta import Tombstone, check_note
from rine._spaces.listing import read_log
from rine._spaces.notice import NoticeKind
from rine._spaces.paths import normalize_path, path_tag
from rine._spaces.public import RmResult
from rine._spaces.session import with_retry
from rine._spaces.write import build_version, send_version

if TYPE_CHECKING:
    from rine._spaces.session import SpaceSession


def remove_file(session: SpaceSession, path: str, *, purge: bool, note: str | None) -> RmResult:
    """Delete ``path`` with a signed tombstone, or purge every version of it.

    Raises:
        NotFoundError: The space has no entry at ``path``.
        PurgeNotPermittedError: ``purge`` is set and the caller may not purge this entry.
        SpaceAlarmError: The entry's log is not trustworthy.
    """
    norm = normalize_path(path)
    if note is not None:
        check_note(note)
    meta = Tombstone(norm, note)

    def attempt() -> RmResult:
        ring = session.ring()
        tag = path_tag(ring.path_key, norm)
        log = read_log(session, tag)
        kind = NoticeKind.PURGE if purge else NoticeKind.DELETE
        built = build_version(session, ring, tag, log.link, meta, None, kind)
        if purge:
            freed = session.api.purge(tag, built.write)
            return RmResult(norm, built.link.n, freed.versions_purged, freed.freed_bytes_by_org)
        send_version(session, tag, built, log, meta)
        return RmResult(norm, built.link.n, 0, {})

    return with_retry(attempt, if_version=None)
