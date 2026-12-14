"""Blob upload and download: the blob routes of the API and the object store behind them.

The API calls go through the SDK's authenticated sync HTTP client. The store is a different party:
its presigned URLs are the whole of its authorisation, so it gets a bare ``httpx`` client that
sends no rine credentials, follows no redirect and takes no more bytes than the manifest said.
The async client runs these same functions on a worker thread
(:func:`rine._mls.bridge.with_sync_http`), so there is one implementation of the protocol.
"""

from __future__ import annotations

from enum import StrEnum
from http import HTTPStatus
from typing import TYPE_CHECKING, Any

import httpx

from rine._files.errors import (
    BlobIntegrityError,
    BlobIntegrityStep,
    BlobTransferError,
    BlobTransferProblem,
    BlobTransferStage,
)
from rine._files.types import BlobPage, FilesUsage
from rine._utils import to_base64url

if TYPE_CHECKING:
    from rine._files.crypto import EncryptedBlob
    from rine._http import SyncHttpClient

_STORE_TIMEOUT = httpx.Timeout(300.0, connect=15.0)
_STORED = frozenset({200, 201, 204})

Headers = dict[str, str] | None


class BlobPurpose(StrEnum):
    """What a blob is for, as ``POST /blobs`` takes it."""

    ATTACHMENT = "attachment"
    SPACE = "space"


def _store_client() -> httpx.Client:
    """A client for the object store: no auth, no redirects, no shared cookies or base URL."""
    return httpx.Client(follow_redirects=False, timeout=_STORE_TIMEOUT)


def _refused(status: int, stage: BlobTransferStage) -> BlobTransferError:
    redirect = HTTPStatus.MULTIPLE_CHOICES <= status < HTTPStatus.BAD_REQUEST
    problem = BlobTransferProblem.REDIRECT if redirect else BlobTransferProblem.STATUS
    return BlobTransferError(stage, problem, status)


def upload_blob(  # noqa: PLR0913 - the blob, who it is for and the two clients' seams
    http: SyncHttpClient,
    sealed: EncryptedBlob,
    *,
    purpose: BlobPurpose = BlobPurpose.ATTACHMENT,
    group_id: str | None = None,
    headers: Headers = None,
    store: httpx.Client | None = None,
) -> str:
    """Upload a sealed blob and commit it; returns its ``blob_id``.

    The blob is an attachment unless ``purpose`` says it is the content of a space version, in
    which case ``group_id`` names the group whose space it is for (and only then). The object
    goes to the store with exactly the headers the server signed and no rine ``Authorization``.
    A refused PUT leaves the blob ``pending`` for the server's sweep.

    Raises:
        ValueError: ``group_id`` is missing for a space blob or given for an attachment.
        RineApiError: A file code of the API (``file_too_large``, ``over_quota``,
            ``upload_mismatch``, ...).
        BlobTransferError: The store refused the PUT.
    """
    if (purpose is BlobPurpose.SPACE) != (group_id is not None):
        raise ValueError("group_id is required for a space blob and refused for an attachment")
    created = http.post(
        "/blobs",
        json_body={
            "purpose": purpose.value,
            "cipher_size": len(sealed.object),
            "sha256_cipher": to_base64url(sealed.sha256_cipher),
            **({} if group_id is None else {"group_id": group_id}),
        },
        extra_headers=headers,
    )
    upload = created["upload"]
    with store or _store_client() as client:
        response = client.put(upload["url"], content=sealed.object, headers=upload["headers"])
    if response.status_code not in _STORED:
        raise _refused(response.status_code, BlobTransferStage.UPLOAD)
    blob_id = str(created["blob_id"])
    http.post(f"/blobs/{blob_id}/commit", extra_headers=headers)
    return blob_id


def fetch_blob(
    http: SyncHttpClient,
    blob_id: str,
    *,
    cipher_size: int,
    headers: Headers = None,
    store: httpx.Client | None = None,
) -> bytes:
    """Download a blob's stored object, which is exactly ``cipher_size`` bytes or an error.

    ``cipher_size`` is the signed manifest's, never the server's: the server's answer is checked
    against it, a longer stream is cut off as it passes it, and a redirect is refused.

    Raises:
        RineApiError: A file code of the API (``blob_not_found``, ``blob_gone``, ...).
        BlobTransferError: The store answered anything but 200 (``problem``: redirect or status).
        BlobIntegrityError: ``step`` is ``cipher_size``: the server or the store disagrees with
            the manifest about the object's length.
    """
    presigned: dict[str, Any] = http.get(f"/blobs/{blob_id}", extra_headers=headers)
    if presigned.get("cipher_size") != cipher_size:
        raise BlobIntegrityError(BlobIntegrityStep.CIPHER_SIZE)
    received = bytearray()
    with (
        store or _store_client() as client,
        client.stream("GET", presigned["url"]) as response,
    ):
        if response.status_code != 200:
            raise _refused(response.status_code, BlobTransferStage.DOWNLOAD)
        for chunk in response.iter_bytes():
            received += chunk
            if len(received) > cipher_size:
                raise BlobIntegrityError(BlobIntegrityStep.CIPHER_SIZE)
    if len(received) != cipher_size:
        raise BlobIntegrityError(BlobIntegrityStep.CIPHER_SIZE)
    return bytes(received)


def list_blobs(
    http: SyncHttpClient, cursor: str | None = None, *, headers: Headers = None
) -> BlobPage:
    """One page of the calling agent's uploads, newest first."""
    return BlobPage.model_validate(
        http.get("/blobs", params={"cursor": cursor}, extra_headers=headers)
    )


def files_usage(http: SyncHttpClient, *, headers: Headers = None) -> FilesUsage:
    """The org's file storage meter and the calling agent's own breakdowns."""
    return FilesUsage.model_validate(http.get("/org/files/usage", extra_headers=headers))
