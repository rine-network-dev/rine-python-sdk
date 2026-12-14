"""Every error attachments and files can raise, in one place.

The server's refusals each keep the status class a caller already catches for that status (a 429
is still a :class:`rine.errors.RateLimitError`) and add the fields the body names. Branch on the
class or on ``code``, never on ``detail``.
"""

from rine._files.client_errors import (
    AttachmentNotFoundError,
    AttachmentNotGrantedError,
    ReportUnavailableError,
)
from rine._files.errors import (
    BlobIntegrityError,
    BlobIntegrityStep,
    BlobTransferError,
    BlobTransferProblem,
    BlobTransferStage,
    ForbiddenCharacterError,
    InlineBudgetExceededError,
    ManifestInvalidError,
    PayloadShapeError,
    PayloadShapeRefusal,
)
from rine._files.refusal import ManifestRefusal
from rine._files.server_errors import (
    AttachmentsNotAllowedError,
    AttachmentsNotAllowedInOpenGroupsError,
    BlobGoneError,
    BlobLostError,
    BlobNotAttachableError,
    BlobNotFoundError,
    DownloadsDisabledError,
    EgressBudgetExhaustedError,
    FilesDisabledError,
    FileTooLargeError,
    ObjectLimitError,
    OverQuotaError,
    PresignLimitError,
    ReservedMessageTypeError,
    TooManyAttachmentsError,
    UploadBudgetExhaustedError,
    UploadIncompleteError,
    UploadMismatchError,
    UploadsDisabledError,
)

__all__ = [
    "AttachmentNotFoundError",
    "AttachmentNotGrantedError",
    "AttachmentsNotAllowedError",
    "AttachmentsNotAllowedInOpenGroupsError",
    "BlobGoneError",
    "BlobIntegrityError",
    "BlobIntegrityStep",
    "BlobLostError",
    "BlobNotAttachableError",
    "BlobNotFoundError",
    "BlobTransferError",
    "BlobTransferProblem",
    "BlobTransferStage",
    "DownloadsDisabledError",
    "EgressBudgetExhaustedError",
    "FileTooLargeError",
    "FilesDisabledError",
    "ForbiddenCharacterError",
    "InlineBudgetExceededError",
    "ManifestInvalidError",
    "ManifestRefusal",
    "ObjectLimitError",
    "OverQuotaError",
    "PayloadShapeError",
    "PayloadShapeRefusal",
    "PresignLimitError",
    "ReportUnavailableError",
    "ReservedMessageTypeError",
    "TooManyAttachmentsError",
    "UploadBudgetExhaustedError",
    "UploadIncompleteError",
    "UploadMismatchError",
    "UploadsDisabledError",
]
