"""Writing to a space: building and sending a signed version, and putting a file.

A version is built from fresh keys and a fresh log every time it is tried, because both can move
under a write. The blob of a file is sealed and uploaded once: it holds no epoch or position,
only its own key, and an upload nothing references yet can be attached by the next attempt.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import TYPE_CHECKING

from rine._files.api import BlobPurpose, upload_blob
from rine._files.crypto import encrypt_blob
from rine._files.errors import ManifestInvalidError
from rine._files.names import media_type_problem
from rine._files.plan import DEFAULT_MEDIA_TYPE
from rine._files.refusal import ManifestRefusal
from rine._spaces.chain import ChainLink
from rine._spaces.enc_meta import FileMeta, check_note, enc_meta_digest, seal_meta
from rine._spaces.entry_view import epoch_subkeys, space_entry
from rine._spaces.errors import (
    ListingAlarm,
    SpaceAlarmError,
    SpaceKeysPendingError,
    VersionStatus,
)
from rine._spaces.listing import advance_mark, read_log_or_none
from rine._spaces.notice import NoticeKind, notice_payload
from rine._spaces.paths import normalize_path, path_tag
from rine._spaces.rows import VersionContent
from rine._spaces.session import with_retry
from rine._spaces.signatures import sign_version
from rine._spaces.wire_requests import WriteVersion
from rine._spaces.wrap import wrap_file_key

if TYPE_CHECKING:
    from rine._spaces.enc_meta import SpaceMeta
    from rine._spaces.envelope_body import EnvelopeKeys
    from rine._spaces.listing import CheckedLog
    from rine._spaces.public import SpaceEntry
    from rine._spaces.session import SpaceSession


@dataclass(frozen=True, slots=True)
class Content:
    """What a file version carries besides its metadata; a delete carries none."""

    blob_id: str
    sha256_cipher: bytes
    key_commit: bytes
    file_key: bytes


@dataclass(frozen=True, slots=True)
class BuiltVersion:
    """A signed write, and the position and hash it was signed for."""

    write: WriteVersion
    link: ChainLink
    version_hash: bytes


def build_version(  # noqa: PLR0913 - a version is its slot, its metadata, its content and its notice
    session: SpaceSession,
    ring: EnvelopeKeys,
    tag: str,
    link: ChainLink,
    meta: SpaceMeta,
    content: Content | None,
    kind: NoticeKind,
) -> BuiltVersion:
    """Seal, sign and announce one version at epoch ``ring.max_epoch``, in slot ``link.n``."""
    space_id, epoch = session.space_id, ring.max_epoch
    subkeys = epoch_subkeys(ring, space_id, epoch)
    if subkeys is None:
        raise SpaceKeysPendingError
    enc_meta = seal_meta(subkeys.meta_key, meta, space_id, tag, link.n, epoch)
    wrapped = None
    if content is not None:
        wrapped = wrap_file_key(subkeys.wrap_key, content.file_key, space_id, tag, link.n, epoch)
    signed = sign_version(
        session.me.signing_seed,
        space_id,
        VersionContent(
            path_tag=tag,
            n=link.n,
            sha256_cipher=None if content is None else content.sha256_cipher,
            key_commit=None if content is None else content.key_commit,
            enc_meta_sha256=enc_meta_digest(enc_meta),
            key_epoch=epoch,
            prev_version_hash=link.prev_version_hash,
        ),
    )
    notice = session.seal_notice(
        notice_payload(space_id, tag, link.n, signed.version_hash, kind, meta.note)
    )
    write = WriteVersion(
        enc_meta=enc_meta,
        key_epoch=epoch,
        signature=signed.signature,
        kid=session.me.kid,
        notice=notice,
        blob_id=None if content is None else content.blob_id,
        wrapped_file_key=wrapped,
        key_commit=None if content is None else content.key_commit,
        prev_version_hash=link.prev_version_hash,
    )
    return BuiltVersion(write, link, signed.version_hash)


def head_of(log: CheckedLog | None) -> int | None:
    """The newest version number of an entry, or ``None`` for an entry that does not exist."""
    return None if log is None or not log.rows else log.link.n - 1


def send_version(  # noqa: PLR0913 - the write, what it follows and how it is shown
    session: SpaceSession,
    tag: str,
    built: BuiltVersion,
    log: CheckedLog | None,
    meta: SpaceMeta,
    *,
    if_version: int | None = None,
) -> SpaceEntry:
    """Store a built version after the one the caller named, or after the entry's newest.

    Raises:
        SpaceAlarmError: The server stored something other than what was signed.
    """
    match = head_of(log) if if_version is None else if_version
    sent = session.api.put(tag, built.write, if_match=match, if_none_match=match is None)
    row = sent.row
    if row.n != built.link.n or row.version_hash != built.version_hash:
        raise SpaceAlarmError(ListingAlarm.SPACE_CHAIN_BROKEN)
    advance_mark(session, row)
    return space_entry(None if log is None else log.entry_id, sent, VersionStatus.VERIFIED, meta)


def put_file(  # noqa: PLR0913 - one file, how it is described and what it must follow
    session: SpaceSession,
    path: str,
    data: bytes,
    media_type: str | None,
    note: str | None,
    if_version: int | None,
) -> SpaceEntry:
    """Write ``data`` as the next version of ``path``, the first when the entry is new.

    Raises:
        SpacePathError, SpaceNoteError, ManifestInvalidError: The path, note or media type is
            refused; nothing is uploaded.
        VersionConflictError: ``if_version`` is not the entry's newest version, or the entry
            moved on twice while the write was retried.
        SpaceAlarmError: The entry's log is not trustworthy.
    """
    norm = normalize_path(path)
    if note is not None:
        check_note(note)
    media = DEFAULT_MEDIA_TYPE if media_type is None else media_type
    if media_type_problem(media):
        raise ManifestInvalidError(ManifestRefusal.BAD_MEDIA_TYPE)
    sealed = encrypt_blob(data)
    meta = FileMeta(
        norm,
        norm.rsplit("/", 1)[-1],
        media,
        len(data),
        hashlib.sha256(data).digest(),
        note,
    )
    uploaded: list[str] = []

    def attempt() -> SpaceEntry:
        ring = session.ring()
        tag = path_tag(ring.path_key, norm)
        log = read_log_or_none(session, tag)
        if not uploaded:
            uploaded.append(
                upload_blob(
                    session.http,
                    sealed,
                    purpose=BlobPurpose.SPACE,
                    group_id=session.target.group_id,
                    headers=session.headers,
                )
            )
        content = Content(uploaded[0], sealed.sha256_cipher, sealed.key_commit, sealed.key)
        link = ChainLink(1, None) if log is None else log.link
        built = build_version(session, ring, tag, link, meta, content, NoticeKind.WRITE)
        return send_version(session, tag, built, log, meta, if_version=if_version)

    return with_retry(attempt, if_version=if_version)
