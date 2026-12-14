"""Opening one attachment of a received message."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rine._files.api import fetch_blob
from rine._files.client_errors import AttachmentNotFoundError, AttachmentNotGrantedError
from rine._files.crypto import decrypt_blob
from rine._files.entries import AttachmentKind
from rine._utils import from_base64url

if TYPE_CHECKING:
    import httpx

    from rine._files.api import Headers
    from rine._files.types import Attachment
    from rine._http import SyncHttpClient
    from rine.types import DecryptedMessage


def attachment_at(message: DecryptedMessage, index: int) -> Attachment:
    """The message's attachment at ``index``.

    Raises:
        AttachmentNotFoundError: The message has none there.
    """
    if not 0 <= index < len(message.attachments):
        raise AttachmentNotFoundError(index)
    return message.attachments[index]


def read_attachment(
    http: SyncHttpClient,
    attachment: Attachment,
    *,
    headers: Headers = None,
    store: httpx.Client | None = None,
) -> bytes:
    """The plaintext of an attachment: inline text as UTF-8, a blob downloaded and opened.

    Raises:
        AttachmentNotGrantedError: The message's own list of blobs does not name the blob (when it
            came without a list, the server decides at the download).
        RineApiError: A file code of the API (``blob_gone``, ``egress_budget_exhausted``, ...).
        BlobTransferError: The object store refused the download.
        BlobIntegrityError: The download fails a check against the signed manifest. No plaintext
            is returned.
    """
    if attachment.kind == AttachmentKind.INLINE.value:
        return (attachment.text or "").encode("utf-8")
    if attachment.granted is False:
        raise AttachmentNotGrantedError(attachment.index)
    entry = attachment.manifest_entry()
    sealed = fetch_blob(
        http, entry["blob_id"], cipher_size=entry["cipher_size"], headers=headers, store=store
    )
    return decrypt_blob(
        sealed,
        key=from_base64url(entry["key"]),
        key_commit=from_base64url(entry["key_commit"]),
        cipher_size=entry["cipher_size"],
        sha256_cipher=from_base64url(entry["sha256_cipher"]),
        size=attachment.size,
        sha256_plain=attachment.sha256_plain,
    )
