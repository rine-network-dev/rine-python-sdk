"""Refusal vocabulary and typed errors of attachment crypto and manifests.

Every value is a stable machine-readable code shared with the TypeScript stack and pinned by the
vectors in ``tests/vectors/files``. Branch on the code, never on the message.
"""

from __future__ import annotations

from enum import StrEnum
from typing import TYPE_CHECKING

from rine.errors import RineError

if TYPE_CHECKING:
    from rine._files.refusal import ManifestRefusal

#: The stable code of :class:`BlobTransferError`.
BLOB_TRANSFER_CODE = "blob_transfer"
#: The stable code of :class:`BlobIntegrityError`.
BLOB_INTEGRITY_CODE = "blob_integrity"
#: The stable code of :class:`ManifestInvalidError`.
MANIFEST_INVALID_CODE = "manifest_invalid"
#: The stable code of :class:`InlineBudgetExceededError`.
INLINE_BUDGET_EXCEEDED_CODE = "inline_budget_exceeded"
#: The stable code of :class:`ForbiddenCharacterError`.
FORBIDDEN_CHARACTER_CODE = "forbidden_character"


class BlobIntegrityStep(StrEnum):
    """The decrypt check a blob failed, in the order the checks run."""

    CIPHER_SIZE = "cipher_size"
    SHA256_CIPHER = "sha256_cipher"
    KEY_COMMIT = "key_commit"
    HEADER = "header"
    PADDED_LEN = "padded_len"
    #: A short or over-long object, a bad tag, or a wrong last-chunk flag.
    CHUNK = "chunk"
    PADDING = "padding"
    SHA256_PLAIN = "sha256_plain"


class NameProblem(StrEnum):
    """Why an attachment name is refused."""

    NOT_STRING = "not_string"
    EMPTY = "empty"
    TOO_LONG = "too_long"
    NOT_NFC = "not_nfc"
    SEPARATOR = "separator"
    FORBIDDEN_CHARACTER = "forbidden_character"


class MediaTypeProblem(StrEnum):
    """Why a media type is refused."""

    EMPTY = "empty"
    TOO_LONG = "too_long"
    NOT_LOWERCASE = "not_lowercase"
    BAD_FORM = "bad_form"


class PayloadShapeRefusal(StrEnum):
    """Why a payload cannot carry attachments; each value is also the error code."""

    NEED_OBJECT_PAYLOAD = "attachments_need_object_payload"
    KEY_RESERVED = "attachments_key_reserved"
    TEXT_NOT_STRING = "attachments_text_not_string"


class TextField(StrEnum):
    """Free text a sender supplies that must be well-formed Unicode."""

    INLINE_TEXT = "inline_text"
    NOTE = "note"
    #: The message text, a name or any other string of a payload that is measured or digested.
    PAYLOAD = "payload"


class BlobTransferStage(StrEnum):
    """Which leg of a transfer the object store refused."""

    UPLOAD = "upload"
    DOWNLOAD = "download"


class BlobTransferProblem(StrEnum):
    """What the object store did instead of serving the request."""

    REDIRECT = "redirect"
    STATUS = "status"


class BlobTransferError(RineError):
    """The object store answered a signed request with a redirect (never followed) or a refusal."""

    code = BLOB_TRANSFER_CODE

    def __init__(
        self, stage: BlobTransferStage, problem: BlobTransferProblem, status: int
    ) -> None:
        """Carry the failed ``stage``, what the store did (``problem``) and its HTTP ``status``."""
        super().__init__(
            f"The object store refused the {stage.value} ({problem.value}, status {status})."
        )
        self.stage = stage
        self.problem = problem
        self.status = status


class BlobIntegrityError(RineError):
    """A downloaded blob failed a check. No plaintext is returned."""

    code = BLOB_INTEGRITY_CODE

    def __init__(self, step: BlobIntegrityStep) -> None:
        """Carry ``step``, the decrypt check that failed."""
        super().__init__(f"The file failed its integrity check ({step.value}).")
        self.step = step


class ManifestInvalidError(RineError):
    """A received attachments list is malformed; the rest of the payload is still readable."""

    code = MANIFEST_INVALID_CODE

    def __init__(self, reason: ManifestRefusal, index: int | None = None) -> None:
        """Carry ``reason`` and, when one entry is at fault, its ``index``."""
        where = "" if index is None else f" (entry {index})"
        super().__init__(f"Malformed attachments: {reason.value}{where}.")
        self.reason = reason
        self.index = index


class PayloadShapeError(RineError):
    """The payload cannot take attachments. Nothing was uploaded."""

    def __init__(self, reason: PayloadShapeRefusal) -> None:
        """Carry ``reason``; ``code`` is its value."""
        super().__init__(_PAYLOAD_SHAPE_MESSAGES[reason])
        self.reason = reason
        self.code = reason.value


class InlineBudgetExceededError(RineError):
    """The payload with its inline entries would pass the inline budget."""

    code = INLINE_BUDGET_EXCEEDED_CODE

    def __init__(self, size: int, limit: int) -> None:
        """Carry the serialized ``size`` and the ``limit`` it passed, both in bytes."""
        super().__init__(
            f"The message with its inline files is {size} bytes; the limit is {limit}. "
            "Send the larger files as blobs."
        )
        self.size = size
        self.limit = limit


class ForbiddenCharacterError(RineError):
    """Free text holds a lone surrogate, which has no UTF-8 form. Nothing was sent."""

    code = FORBIDDEN_CHARACTER_CODE

    def __init__(self, field: TextField) -> None:
        """Carry ``field``, the text that holds the character."""
        super().__init__(f"The {field.value.replace('_', ' ')} holds an unpaired surrogate.")
        self.field = field


_PAYLOAD_SHAPE_MESSAGES: dict[PayloadShapeRefusal, str] = {
    PayloadShapeRefusal.NEED_OBJECT_PAYLOAD: "Attachments need a payload that is a JSON object.",
    PayloadShapeRefusal.KEY_RESERVED: (
        "The payload already has an 'attachments' key; it is reserved for attached files."
    ),
    PayloadShapeRefusal.TEXT_NOT_STRING: "The payload's 'text' must be a string to attach files.",
}
