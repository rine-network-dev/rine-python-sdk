"""Refusals the client raises about attachments before or without a request to the server."""

from __future__ import annotations

from rine.errors import RineError

#: The stable code of :class:`AttachmentNotFoundError`.
ATTACHMENT_NOT_FOUND_CODE = "attachment_not_found"
#: The stable code of :class:`AttachmentNotGrantedError`.
ATTACHMENT_NOT_GRANTED_CODE = "attachment_not_granted"
#: The stable code of :class:`ReportUnavailableError`.
REPORT_UNAVAILABLE_CODE = "report_unavailable"


class AttachmentNotFoundError(RineError):
    """The message has no attachment at this index."""

    code = ATTACHMENT_NOT_FOUND_CODE

    def __init__(self, index: int) -> None:
        """Carry the zero-based ``index`` that was asked for."""
        super().__init__(f"The message has no attachment {index}.")
        self.index = index


class AttachmentNotGrantedError(RineError):
    """The message's own list of blobs does not name this attachment, so it is never fetched.

    A message that arrived without that list (a streamed frame) is not refused here: the server
    answers ``GET /blobs/{id}`` for an attachment its reader may open.
    """

    code = ATTACHMENT_NOT_GRANTED_CODE

    def __init__(self, index: int) -> None:
        """Carry the zero-based ``index`` of the attachment."""
        super().__init__(f"Attachment {index} is not granted by this message.")
        self.index = index


class ReportUnavailableError(RineError):
    """The message did not open as a signed envelope, so an operator has nothing to verify."""

    code = REPORT_UNAVAILABLE_CODE

    def __init__(self) -> None:
        """Say why no report can be built."""
        super().__init__("Only a message that opened and named its sender can be reported.")
