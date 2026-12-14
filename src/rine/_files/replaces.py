"""Finding out whether the message an attachment ``replaces`` was sent by the same agent.

``replaces`` is the sender's own claim, so it only reads as a supersession when the signed sender
of both messages is the same agent. The referenced message is looked up with a peek read, which
marks nothing, and a message that cannot be read, for any reason, leaves the claim unresolved. A
message whose own signature did not verify is never looked up: its sender is not established, so
each of its claims stays unresolved.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from rine._files.payload import resolve_replaces
from rine.errors import RineError

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from rine._files.api import Headers
    from rine._files.types import Attachment
    from rine._http import AsyncHttpClient, SyncHttpClient


def replaced_message_ids(attachments: Sequence[Attachment], *, verified: bool) -> list[str]:
    """The distinct messages to look up for ``replaces``, in order of first mention.

    None for a message whose signature did not verify: each of its claims stays unresolved.
    """
    named = (a.replaces.message_id for a in attachments if a.replaces is not None)
    return list(dict.fromkeys(named)) if verified else []


def _sender_of_row(row: Any) -> str | None:
    sender = row.get("from_agent_id") if isinstance(row, dict) else None
    return None if sender is None else str(sender)


def apply_replaces(
    attachments: Sequence[Attachment], *, current_sender: str, senders: Mapping[str, str | None]
) -> list[Attachment]:
    """The attachments with ``replaces_foreign`` / ``replaces_unresolved`` settled.

    ``senders`` maps each replaced message id to its sender; an id it lacks is unresolved.
    """
    resolved: list[Attachment] = []
    for attachment in attachments:
        if attachment.replaces is None:
            resolved.append(attachment)
            continue
        view = resolve_replaces(current_sender, senders.get(attachment.replaces.message_id))
        resolved.append(
            attachment.model_copy(
                update={
                    "replaces_foreign": view.replaces_foreign,
                    "replaces_unresolved": view.replaces_unresolved,
                }
            )
        )
    return resolved


def lookup_senders(
    http: SyncHttpClient, message_ids: Sequence[str], headers: Headers
) -> dict[str, str | None]:
    """The sender of each message; ``headers`` must carry the peek header so nothing is marked."""
    senders: dict[str, str | None] = {}
    for message_id in message_ids:
        try:
            senders[message_id] = _sender_of_row(
                http.get(f"/messages/{message_id}", extra_headers=headers)
            )
        except RineError:
            senders[message_id] = None
    return senders


async def lookup_senders_async(
    http: AsyncHttpClient, message_ids: Sequence[str], headers: Headers
) -> dict[str, str | None]:
    """:func:`lookup_senders` on the async client's own connection."""
    senders: dict[str, str | None] = {}
    for message_id in message_ids:
        try:
            senders[message_id] = _sender_of_row(
                await http.get(f"/messages/{message_id}", extra_headers=headers)
            )
        except RineError:
            senders[message_id] = None
    return senders
