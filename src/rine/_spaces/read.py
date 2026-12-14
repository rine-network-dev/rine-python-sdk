"""Reading a space: the entries, one file, and the log of versions.

Every read goes through :mod:`rine._spaces.listing`, so nothing is shown or opened that has not
been checked against the chain and the high-water mark first.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from rine._crypto.keys import agent_id_from_kid
from rine._files.api import fetch_blob
from rine._files.crypto import decrypt_blob
from rine._spaces.enc_meta import FileMeta, Tombstone
from rine._spaces.entry_view import epoch_subkeys, open_row_meta, space_entry, space_version
from rine._spaces.errors import (
    SpaceMetaMismatchError,
    SpaceVersionUnavailableError,
    VersionRefusal,
    VersionStatus,
)
from rine._spaces.listing import check_current, read_log
from rine._spaces.paths import normalize_path, path_tag
from rine._spaces.public import SpaceFile
from rine._spaces.wrap import unwrap_file_key

if TYPE_CHECKING:
    from collections.abc import Iterator

    from rine._spaces.envelope_body import EnvelopeKeys
    from rine._spaces.listing import CheckedLog
    from rine._spaces.public import SpaceEntry, SpaceVersion
    from rine._spaces.rows import VersionRow
    from rine._spaces.session import SpaceSession
    from rine._spaces.subkeys import EpochSubkeys
    from rine._spaces.wire_entries import EntryRead, VersionRead

_PAGE = 200


@dataclass(frozen=True, slots=True)
class ReadableVersion:
    """A file version that may be opened: verified, holding content, its keys at hand."""

    read: VersionRead
    row: VersionRow
    meta: FileMeta
    subkeys: EpochSubkeys
    space_id: str

    @property
    def file_key(self) -> bytes:
        """The version's blob key, unwrapped from its slot."""
        wrapped = self.row.wrapped_file_key
        if wrapped is None:
            raise SpaceVersionUnavailableError(VersionRefusal.NO_CONTENT)
        return unwrap_file_key(
            self.subkeys.wrap_key,
            wrapped,
            self.space_id,
            self.row.path_tag,
            self.row.n,
            self.row.key_epoch,
        )


def pages(session: SpaceSession) -> Iterator[EntryRead]:
    """Every entry of the space, page by page; a cursor the server repeats ends the walk."""
    seen: set[str] = set()
    cursor: str | None = None
    while True:
        page = session.api.entries(cursor, _PAGE)
        yield from page.items
        cursor = page.next_cursor
        if cursor is None or cursor in seen:
            return
        seen.add(cursor)


def list_entries(session: SpaceSession) -> list[SpaceEntry]:
    """The entries that are not deleted, each as its current version, checked alone.

    An entry whose metadata does not belong to its slot is left out: it is never shown.

    Raises:
        SpaceAlarmError: An entry's current version is not a link of its entry, or is behind
            this client's high-water mark.
    """
    ring = session.ring()
    entries: list[SpaceEntry] = []
    for entry in pages(session):
        status = check_current(session, entry.current)
        if entry.deleted:
            continue
        try:
            meta = open_row_meta(ring, session.space_id, entry.current.row)
        except SpaceMetaMismatchError:
            continue
        entries.append(space_entry(entry.entry_id, entry.current, status, meta))
    return entries


def readable_version(
    session: SpaceSession, ring: EnvelopeKeys, log: CheckedLog, n: int
) -> ReadableVersion:
    """Version ``n`` of a checked log, if it may be opened.

    Raises:
        SpaceVersionUnavailableError: ``refusal`` says why not: no such version, no content
            left, an author that did not verify, no key for its epoch, or it is a delete.
        SpaceMetaMismatchError: The version's metadata does not belong to its slot.
    """
    read = log.version(n)
    if read is None:
        raise SpaceVersionUnavailableError(VersionRefusal.NO_SUCH_VERSION)
    row = read.row
    status = log.status(n)
    if not row.state.holds_content:
        raise SpaceVersionUnavailableError(VersionRefusal.NO_CONTENT)
    if status is not VersionStatus.VERIFIED:
        raise SpaceVersionUnavailableError(VersionRefusal.NOT_VERIFIED, status)
    subkeys = epoch_subkeys(ring, session.space_id, row.key_epoch)
    if subkeys is None:
        raise SpaceVersionUnavailableError(VersionRefusal.NO_EPOCH_KEY)
    meta = open_row_meta(ring, session.space_id, row)
    if isinstance(meta, Tombstone):
        raise SpaceVersionUnavailableError(VersionRefusal.DELETED)
    if not isinstance(meta, FileMeta):
        raise SpaceVersionUnavailableError(VersionRefusal.NO_CONTENT)
    return ReadableVersion(read, row, meta, subkeys, session.space_id)


def get_file(session: SpaceSession, path: str, version: int | None) -> SpaceFile:
    """The bytes of a file, opened against its signed version.

    Raises:
        NotFoundError: The space has no entry at ``path``.
        SpaceVersionUnavailableError: The version cannot be read (see :func:`readable_version`).
        SpaceAlarmError: The log is not trustworthy.
        BlobIntegrityError: The download fails a check against the signed version.
    """
    ring = session.ring()
    log = read_log(session, path_tag(ring.path_key, normalize_path(path)))
    n = log.current_n if version is None else version
    if n is None:
        raise SpaceVersionUnavailableError(VersionRefusal.NO_CONTENT)
    found = readable_version(session, ring, log, n)
    read, row, meta = found.read, found.row, found.meta
    if read.blob_id is None or read.cipher_size is None or row.key_commit is None:
        raise SpaceVersionUnavailableError(VersionRefusal.NO_CONTENT)
    sealed = fetch_blob(
        session.http, read.blob_id, cipher_size=read.cipher_size, headers=session.headers
    )
    data = decrypt_blob(
        sealed,
        key=found.file_key,
        key_commit=row.key_commit,
        cipher_size=read.cipher_size,
        sha256_cipher=row.sha256_cipher or b"",
        size=meta.size,
        sha256_plain=meta.sha256_plain,
    )
    entry = space_entry(log.entry_id, read, VersionStatus.VERIFIED, meta)
    return SpaceFile(data, entry, agent_id_from_kid(row.author_kid))


def _versions_of(session: SpaceSession, ring: EnvelopeKeys, tag: str) -> list[SpaceVersion]:
    log = read_log(session, tag)
    versions: list[SpaceVersion] = []
    for read in log.reads:
        try:
            meta = open_row_meta(ring, session.space_id, read.row)
        except SpaceMetaMismatchError:
            continue
        versions.append(space_version(read, log.status(read.n), meta))
    return versions


def version_log(session: SpaceSession, path: str | None) -> list[SpaceVersion]:
    """Every version of one entry, oldest first, or of every entry in the order written.

    Versions whose metadata does not belong to their slot are left out. Without a path this
    reads one log per entry.

    Raises:
        SpaceAlarmError: A log is not trustworthy.
    """
    ring = session.ring()
    if path is not None:
        return _versions_of(session, ring, path_tag(ring.path_key, normalize_path(path)))
    versions = [v for entry in pages(session) for v in _versions_of(session, ring, entry.path_tag)]
    return sorted(versions, key=lambda v: (v.created_at, v.n))
