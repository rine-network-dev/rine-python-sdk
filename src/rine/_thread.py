"""Shared thread-rendering helpers used by both the async and sync clients.

A single source for mapping a decrypted message to a :class:`ThreadEntry` so the
two hand-mirrored clients (and the TypeScript SDK) render the transcript
identically.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from rine.a2a_cleartext import with_a2a_cleartext_notice
from rine.operator_message import classify_message
from rine.operator_statement import strip_operator_statement

if TYPE_CHECKING:
    from rine.operator_classify import OperatorContext
    from rine.sender_key_words import SenderKeyRefusal
    from rine.types import DecryptedMessage, ThreadEntry

UNAVAILABLE = "[unavailable]"


def render_text(plaintext: object, content_type: str | None = None) -> str:
    """Render decrypted plaintext to the human-readable body string.

    Connectors wrap the message body as ``{"text": "..."}``; surface that string
    directly. A bare string passes through; any other shape is stringified. This
    rule mirrors the TypeScript SDK's ``renderText`` so transcripts read
    identically across surfaces.

    The JSON-unwrap step is gated on ``content_type`` exactly as the TS SDK's
    ``autoParsePlaintext`` (which only ``JSON.parse``s when the content type is
    ``application/json`` or absent). A ``text/plain`` body that merely *looks*
    like JSON is therefore passed through literally in both SDKs, instead of
    being silently unwrapped on the Python side only.
    """
    if isinstance(plaintext, str):
        if content_type is not None and content_type != "application/json":
            return plaintext
        # Inbox/_decrypt_message stores plaintext as the raw decrypted string,
        # which for JSON payloads is a serialized object — parse it so the
        # ``{"text": ...}`` shape can be unwrapped, same as the TS auto-parse.
        try:
            parsed = json.loads(plaintext)
        except (ValueError, TypeError):
            return plaintext
        return _render_parsed(parsed, fallback=plaintext)
    return _render_parsed(plaintext, fallback=str(plaintext))


def _render_parsed(value: object, *, fallback: str) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        text = value.get("text")
        if isinstance(text, str):
            return text
    try:
        # ensure_ascii=False keeps non-ASCII bytes intact, matching the TS
        # mirror's `JSON.stringify` so structured payloads render identically.
        return json.dumps(without_manifest(value), separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError):
        return fallback


def without_manifest(payload: object) -> object:
    """``payload`` without its attachment manifest, whose entries hold each blob's content key.

    Anything that is not a JSON object passes unchanged.
    """
    if not isinstance(payload, dict):
        return payload
    return {key: value for key, value in payload.items() if key != "attachments"}


def _without_statement(plaintext: object) -> object:
    """``plaintext`` without a sender's own ``rine.operator`` field, so no turn carries one."""
    if not isinstance(plaintext, str):
        return strip_operator_statement(plaintext)
    try:
        parsed = json.loads(plaintext)
    except (ValueError, TypeError):
        return plaintext
    stripped = strip_operator_statement(parsed)
    return plaintext if stripped is parsed else stripped


def to_thread_entry(
    msg: DecryptedMessage,
    refusal: SenderKeyRefusal,
    operator: OperatorContext | None = None,
) -> ThreadEntry:
    """Map a decrypted message to a role-tagged :class:`ThreadEntry`.

    ``refusal`` is one render's "explain once, then mark" state and is required
    rather than defaulted: a transcript is rendered by a loop, and the choice
    between the full sentence and the bounded marker belongs to the render, not
    to the row. Defaulting it would let a caller loop over rows and silently get
    the paragraph on every one of them, which is the behaviour the tier exists
    to remove. Build one per transcript.

    Args:
        msg: The decrypted (or refused) row.
        refusal: This render's sender-key refusal state.
        operator: The operator classifier's context. With one, a received direct turn the
            operator sent is ``"operator"`` (or ``"operator_history"`` once its statement has
            been rendered, or ``"system_notice"`` for a platform notice its seat signed); without
            one, every turn is ``"other"``. A thread shows the turn's
            text to a model, so classifying it uses up the statement.

    Returns:
        The rendered turn.
    """
    from rine.types import ThreadEntry

    readable = msg.decrypt_error is None and msg.plaintext is not None
    if not readable:
        # A row this reader cannot open says so; the one cause with a move for
        # the operator to make says which move, on the first row that has it.
        text = refusal.text_for(msg) or UNAVAILABLE
    else:
        text = with_a2a_cleartext_notice(
            msg, render_text(_without_statement(msg.plaintext), msg.content_type)
        )
    sender_class = (
        classify_message(operator, msg, renders_text=True).sender_class if operator else "other"
    )
    return ThreadEntry(
        direction=msg.direction or "received",
        sender_handle=msg.sender_handle,
        from_agent_id=str(msg.from_agent_id) if msg.from_agent_id else None,
        sender_class=sender_class,
        text=text,
        a2a_cleartext=readable and msg.a2a_cleartext,
        verification_status=msg.verification_status,
        type=msg.type,
        created_at=msg.created_at,
        catch_up=msg.catch_up,
    )
