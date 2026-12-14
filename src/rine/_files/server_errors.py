"""Typed refusals for every file code the server answers with.

Each class is the status class a caller already catches for that status (a 429 stays a
:class:`~rine.errors.RateLimitError`) plus the fields its body names. Branch on the class or on
``code``, never on ``detail``. ``file_error_map`` maps a response's code to its class.
"""

from __future__ import annotations

from datetime import datetime  # noqa: TC003 - the return type of a public property

from rine._error_fields import int_field, text_field, time_field
from rine.errors import (
    ConflictError,
    NotFoundError,
    RateLimitError,
    RineApiError,
    ServiceUnavailableError,
    ValidationError,
)


class FilesDisabledError(ServiceUnavailableError):
    """503: the master switch is off; every file route answers it."""


class UploadsDisabledError(ServiceUnavailableError):
    """503: uploads are switched off, for the server or for this org."""


class DownloadsDisabledError(ServiceUnavailableError):
    """503: downloads are switched off, for the server or for this org."""


class FileTooLargeError(RineApiError):
    """413: the file is over the limit of this tier."""

    def __init__(self, detail: str = "File too large", raw: object = None) -> None:
        super().__init__(413, detail, raw)

    @property
    def limit(self) -> int | None:
        """The largest sealed (padded, encrypted) object a tier takes, in bytes."""
        return int_field(self, "limit")


class UploadBudgetExhaustedError(RateLimitError):
    """429: the agent's daily upload bytes are spent; ``retry_after`` runs to midnight UTC."""


class OverQuotaError(RateLimitError):
    """429: the org's file storage is full."""

    @property
    def limit(self) -> int | None:
        """The org's storage limit, in bytes."""
        return int_field(self, "limit")

    @property
    def used(self) -> int | None:
        """The bytes the org's files use."""
        return int_field(self, "used")

    @property
    def frees_at(self) -> datetime | None:
        """When the earliest stored file expires and storage frees up, if any does."""
        return time_field(self, "frees_at")


class ObjectLimitError(RateLimitError):
    """429: the org holds the most stored files its tier allows."""


class UploadMismatchError(ValidationError):
    """422: the stored object is not the declared one; it was deleted."""


class UploadIncompleteError(ConflictError):
    """409: the object has not been uploaded yet."""


class BlobNotFoundError(NotFoundError):
    """404: unknown, pending, deleted and unreadable blobs all answer alike."""


class BlobNotAttachableError(ValidationError):
    """422: the blob is not a committed attachment."""

    @property
    def blob_id(self) -> str | None:
        """The blob that cannot be attached."""
        return text_field(self, "blob_id")


class BlobGoneError(RineApiError):
    """410: the blob left the store."""

    def __init__(self, detail: str = "Blob deleted", raw: object = None) -> None:
        super().__init__(410, detail, raw)

    @property
    def reason(self) -> str | None:
        """``expired``, ``purged``, ``pruned``, ``erased``, ``taken_down`` or ``unreferenced``."""
        return text_field(self, "reason")

    @property
    def gone_at(self) -> datetime | None:
        """When it was deleted."""
        return time_field(self, "gone_at")


class BlobLostError(RineApiError):
    """410: the blob's object is missing from the store."""

    def __init__(self, detail: str = "Blob lost", raw: object = None) -> None:
        super().__init__(410, detail, raw)


class PresignLimitError(RateLimitError):
    """429: too many download links were minted for this blob today."""


class EgressBudgetExhaustedError(RateLimitError):
    """429: the org's daily download budget, or one uploader's share of it, is spent."""

    @property
    def uploader_org(self) -> str | None:
        """Set when the uploader's share is spent rather than the whole budget."""
        return text_field(self, "uploader_org")


class TooManyAttachmentsError(ValidationError):
    """422: more attachments than the tier allows on one message."""

    @property
    def limit(self) -> int | None:
        """The tier's attachments per message."""
        return int_field(self, "limit")


class AttachmentsNotAllowedError(ValidationError):
    """422: this message cannot carry attachments (cleartext, or files are off)."""


class AttachmentsNotAllowedInOpenGroupsError(ValidationError):
    """422: open groups take no attachments."""


class ReservedMessageTypeError(ValidationError):
    """422: the message type is posted only by the space write path."""
