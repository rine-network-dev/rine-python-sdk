"""Verifiable reports: what a recipient hands the operator about a file it received.

A report carries the message's signed inner envelope (key id, signature and payload, exactly as
they opened) and the ids that place it. With it the operator checks the sender's signature over
the payload, finds the blob the signed manifest names and opens it, without any key of the
reporter's. Sending a report discloses the reported file, and the rest of the payload, to the
operator.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel, ConfigDict

from rine._files.client_errors import ReportUnavailableError
from rine._files.read import attachment_at
from rine._utils import to_base64url

if TYPE_CHECKING:
    from rine.types import DecryptedMessage

#: The only report format there is.
REPORT_VERSION: Literal[1] = 1


class MessageReport(BaseModel):
    """The report file. ``model_dump_json()`` is what the operator receives."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    v: Literal[1] = REPORT_VERSION
    message_id: str
    conversation_id: str
    group_id: str | None
    encryption_version: str
    sender_agent_id: str
    recipient_agent_id: str
    kid: str
    signature: str
    payload: str
    blob_ids: list[str]
    attachment_index: int | None
    reporter_note: str | None


def build_report(
    message: DecryptedMessage,
    index: int | None = None,
    *,
    reader_agent_id: str | None = None,
    note: str | None = None,
) -> MessageReport:
    """The report on attachment ``index`` of a received message, or on all of it.

    The signature covers the 1:1 recipient, so a 1:1 report names the message's recipient; a
    group report names ``reader_agent_id``, the member filing it, which a group report needs.

    Raises:
        ReportUnavailableError: The message did not open, so there is no signed envelope, or a
            group report has no ``reader_agent_id``.
        AttachmentNotFoundError: The message has no attachment at ``index``.
    """
    envelope = message.envelope
    if envelope is None or message.from_agent_id is None:
        raise ReportUnavailableError
    chosen = message.attachments if index is None else [attachment_at(message, index)]
    blob_ids = [a.blob_id for a in chosen if a.blob_id is not None]
    recipient = reader_agent_id if message.group_id is not None else message.to_agent_id
    if recipient is None:
        raise ReportUnavailableError
    return MessageReport(
        message_id=str(message.id),
        conversation_id=str(message.conversation_id),
        group_id=None if message.group_id is None else str(message.group_id),
        encryption_version=message.encryption_version,
        sender_agent_id=str(message.from_agent_id),
        recipient_agent_id=str(recipient),
        kid=envelope.kid,
        signature=to_base64url(envelope.signature),
        payload=to_base64url(envelope.payload),
        blob_ids=list(dict.fromkeys(blob_ids)),
        attachment_index=index,
        reporter_note=note,
    )
