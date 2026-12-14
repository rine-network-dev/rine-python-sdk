"""The ``error`` code of a server response and the file or space error class that carries it.

:func:`refine_file_error` is the one hook the HTTP layer calls to turn a status error into the
class its code names; :func:`is_spent_budget` tells the HTTP layer a 429 is not worth retrying.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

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
from rine._spaces.server_errors import SPACE_ERRORS
from rine.errors import RateLimitError, RineApiError

if TYPE_CHECKING:
    from collections.abc import Callable

    import httpx

FILE_ERRORS: dict[str, Callable[..., RineApiError]] = {
    "files_disabled": FilesDisabledError,
    "uploads_disabled": UploadsDisabledError,
    "downloads_disabled": DownloadsDisabledError,
    "file_too_large": FileTooLargeError,
    "upload_budget_exhausted": UploadBudgetExhaustedError,
    "over_quota": OverQuotaError,
    "object_limit": ObjectLimitError,
    "upload_mismatch": UploadMismatchError,
    "upload_incomplete": UploadIncompleteError,
    "blob_not_found": BlobNotFoundError,
    "blob_not_attachable": BlobNotAttachableError,
    "blob_gone": BlobGoneError,
    "blob_lost": BlobLostError,
    "presign_limit": PresignLimitError,
    "egress_budget_exhausted": EgressBudgetExhaustedError,
    "too_many_attachments": TooManyAttachmentsError,
    "attachments_not_allowed": AttachmentsNotAllowedError,
    "attachments_not_allowed_in_open_groups": AttachmentsNotAllowedInOpenGroupsError,
    "reserved_message_type": ReservedMessageTypeError,
    **SPACE_ERRORS,
}


def refine_file_error(err: RineApiError) -> RineApiError:
    """``err`` as the class its code names, when the code is a file code; otherwise ``err`` itself.

    The refined error keeps the body, the code, the detail and any ``retry_after`` of ``err``.
    """
    cls = FILE_ERRORS.get(err.code) if err.code else None
    if cls is None:
        return err
    refined = cls(detail=err.detail, raw=err.raw)
    if refined.status != err.status:
        return err
    if isinstance(refined, RateLimitError) and isinstance(err, RateLimitError):
        refined.retry_after = err.retry_after
    refined.code, refined.body = err.code, err.body
    return refined


_SPENT_BUDGET_CODES = frozenset(
    {
        "upload_budget_exhausted",
        "over_quota",
        "object_limit",
        "presign_limit",
        "egress_budget_exhausted",
        "space_limit",
    }
)


def is_spent_budget(response: httpx.Response) -> bool:
    """Whether a response refuses with a budget or limit that waiting out a retry will not lift.

    Daily budgets reset at UTC midnight and storage frees only when a file expires, so the HTTP
    layer hands these back at once instead of sleeping the server's ``Retry-After``.
    """
    try:
        body = response.json()
    except ValueError:
        return False
    return isinstance(body, dict) and body.get("error") in _SPENT_BUDGET_CODES
