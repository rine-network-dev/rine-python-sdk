"""Turning the files a caller attaches into the payload that is signed and the fields beside it.

Everything that can refuse does so before the first upload: the payload's shape, every name and
media type, the inline budget and the manifest's own validation. Only then are blobs sealed and
uploaded.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from rine._files.api import upload_blob
from rine._files.crypto import encrypt_blob
from rine._files.entries import AttachmentKind
from rine._files.errors import ManifestInvalidError
from rine._files.manifest import ManifestRefused, validate_manifest
from rine._files.payload import (
    attach_to_payload,
    check_payload_shape,
    ensure_inline_budget,
    payload_schema_for,
)
from rine._files.plan import PlannedItem, blob_fields, entry_of, plan_items
from rine._utils import to_base64url

if TYPE_CHECKING:
    from collections.abc import Sequence

    from rine._files.api import Headers
    from rine._files.types import Attachment, AttachmentInput
    from rine._http import SyncHttpClient


def _uploaded(http: SyncHttpClient, item: PlannedItem, headers: Headers) -> dict[str, Any]:
    """The item's final entry: a blob is sealed under a new key and uploaded first."""
    if item.source is None:
        return item.entry
    sealed = encrypt_blob(item.source.data)
    fields = blob_fields(
        upload_blob(http, sealed, headers=headers),
        len(sealed.object),
        to_base64url(sealed.sha256_cipher),
        to_base64url(sealed.key),
        to_base64url(sealed.key_commit),
    )
    return entry_of(AttachmentKind.BLOB, item.source.common, fields)


def prepare_attachments(
    http: SyncHttpClient,
    payload: Any,
    files: Sequence[AttachmentInput | Attachment],
    *,
    headers: Headers = None,
) -> tuple[Any, dict[str, Any]]:
    """The payload to sign and the cleartext body fields (``blob_ids``, ``payload_schema``).

    With no files this is ``(payload, {})``. Otherwise the blobs are sealed and uploaded in order,
    and the payload gains the fallback line and the ``attachments`` manifest.

    Raises:
        PayloadShapeError: The payload cannot take attachments.
        AttachmentNotGrantedError: A received blob that its message did not grant is forwarded.
        InlineBudgetExceededError: The payload with its inline files, or one forced-inline file, is
            over the inline budget.
        ManifestInvalidError: A name or media type is unusable, forced-inline data is not UTF-8
            text, or the finished manifest would not pass a reader's validation.
        RineApiError: A file code of the API refused an upload (``over_quota``, ...).
        BlobTransferError: The object store refused an upload.
    """
    if not files:
        return payload, {}
    base = check_payload_shape(payload)
    items = plan_items(base, files)
    planned = [item.entry for item in items]
    ensure_inline_budget(attach_to_payload(base, planned))
    verdict = validate_manifest(
        planned,
        limit=len(planned),
        blob_ids={e["blob_id"] for e in planned if e["kind"] == AttachmentKind.BLOB},
    )
    if isinstance(verdict, ManifestRefused):
        raise ManifestInvalidError(verdict.reason, verdict.index)
    entries = [_uploaded(http, item, headers) for item in items]
    blob_ids = list(
        dict.fromkeys(e["blob_id"] for e in entries if e["kind"] == AttachmentKind.BLOB)
    )
    schema = payload_schema_for(blob_ids)
    fields = {"blob_ids": blob_ids, "payload_schema": schema} if schema else {}
    return attach_to_payload(base, entries), fields
