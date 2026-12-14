"""Reading the attachments of a decrypted message.

The manifest is the ``attachments`` array of the signed, sealed payload. A reader validates it
whole: a manifest that fails is reported as malformed and none of its entries are shown, while the
rest of the payload stays readable. The message's own list of blobs (``MessageRead.blobs``)
decides which blob entries are granted; a message that came without one (a streamed frame) leaves
the grant unknown, and the server answers it when the blob is opened.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from rine._constants import RECEIVE_ATTACHMENT_LIMIT
from rine._files.entries import AttachmentKind
from rine._files.manifest import ManifestRefused, validate_manifest
from rine._files.types import Attachment, BlobRef, MalformedAttachments
from rine._utils import loads_exact

if TYPE_CHECKING:
    from collections.abc import Sequence


def attachments_from_plaintext(
    plaintext: str | None, blobs: Sequence[BlobRef] | None
) -> tuple[list[Attachment], MalformedAttachments | None]:
    """The attachments a decrypted payload carries, or why its manifest is malformed.

    ``blobs`` is the message's own list from the server: a blob entry whose id is not in it is
    returned with ``granted=False``. ``None`` means the message came without the list, and every
    blob entry is returned with ``granted=None``. A payload that is not a JSON object, or has no
    ``attachments`` member, has no attachments and is not malformed.
    """
    if not plaintext:
        return [], None
    try:
        payload = loads_exact(plaintext)
    except ValueError:
        return [], None
    if not isinstance(payload, dict) or "attachments" not in payload:
        return [], None
    by_id = None if blobs is None else {blob.blob_id: blob for blob in blobs}
    entries = payload["attachments"]
    verdict = validate_manifest(
        entries, limit=RECEIVE_ATTACHMENT_LIMIT, blob_ids=None if by_id is None else by_id.keys()
    )
    if isinstance(verdict, ManifestRefused):
        return [], MalformedAttachments(reason=verdict.reason, index=verdict.index)
    return [
        Attachment.from_entry(
            entries[status.index],
            index=status.index,
            granted=status.granted,
            blob=by_id.get(entries[status.index]["blob_id"])
            if by_id is not None and status.kind == AttachmentKind.BLOB
            else None,
        )
        for status in verdict.entries
    ], None
