"""Restoring an earlier version: the same blob again, under a new version in the current epoch.

Nothing is downloaded. The old version's file key is opened with its own epoch's key and sealed
again under the newest epoch, in the new version's slot, so a restore needs no key the caller
could not already read.
"""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

from rine._spaces.errors import SpaceVersionUnavailableError, VersionRefusal
from rine._spaces.listing import read_log
from rine._spaces.notice import NoticeKind
from rine._spaces.paths import normalize_path, path_tag
from rine._spaces.read import readable_version
from rine._spaces.session import with_retry
from rine._spaces.write import Content, build_version, send_version

if TYPE_CHECKING:
    from rine._spaces.public import SpaceEntry
    from rine._spaces.session import SpaceSession


def restore_version(session: SpaceSession, path: str, version: int) -> SpaceEntry:
    """Make version ``version`` of ``path`` the entry's newest version.

    Raises:
        NotFoundError: The space has no entry at ``path``.
        SpaceVersionUnavailableError: The version cannot be restored: it has no content left, did
            not verify, is a delete, or its epoch's key is not held.
        SpaceAlarmError: The entry's log is not trustworthy.
    """
    norm = normalize_path(path)

    def attempt() -> SpaceEntry:
        ring = session.ring()
        tag = path_tag(ring.path_key, norm)
        log = read_log(session, tag)
        found = readable_version(session, ring, log, version)
        row = found.row
        if found.read.blob_id is None or row.sha256_cipher is None or row.key_commit is None:
            raise SpaceVersionUnavailableError(VersionRefusal.NO_CONTENT)
        content = Content(found.read.blob_id, row.sha256_cipher, row.key_commit, found.file_key)
        meta = replace(found.meta, note=None)
        built = build_version(session, ring, tag, log.link, meta, content, NoticeKind.RESTORE)
        return send_version(session, tag, built, log, meta)

    return with_retry(attempt, if_version=None)
