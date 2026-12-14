"""Shared utilities: base64url encoding, compact JSON and strict JSON reading."""

from __future__ import annotations

import base64
import json
from typing import Any

_B64U_32_CHARS = 43
_MAX_COUNT = 2**53 - 1


def to_base64url(data: bytes) -> str:
    """Encode bytes to unpadded base64url string.

    Matches Node.js ``Buffer.toString('base64url')`` (no ``=`` padding).

    Args:
        data: Raw bytes to encode.

    Returns:
        Unpadded base64url string.
    """
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def from_base64url(s: str) -> bytes:
    """Decode an unpadded base64url string to bytes.

    Adds ``=`` padding as needed before decoding.

    Args:
        s: Base64url string (with or without padding).

    Returns:
        Decoded bytes.
    """
    padding = 4 - len(s) % 4
    if padding != 4:
        s += "=" * padding
    return base64.urlsafe_b64decode(s)


def apply_cleartext_fields(
    body: dict[str, Any],
    metadata: dict[str, Any] | None,
    content_type: str | None,
) -> None:
    """Attach optional cleartext ``metadata``/``content_type`` to a send body.

    Only present values are added, so existing callers (which pass neither) keep
    their exact wire shape. Mirrors the TypeScript SDK's ``buildSendBody``.
    """
    if content_type is not None:
        body["content_type"] = content_type
    if metadata is not None:
        body["metadata"] = metadata


def lp(data: bytes) -> bytes:
    """A 4-byte big-endian length followed by ``data``."""
    return len(data).to_bytes(4, "big") + data


def decode_base64url_32(value: object) -> bytes | None:
    """The 32 bytes ``value`` encodes, or ``None`` unless it is canonical unpadded base64url.

    Padding, other alphabets, a non-canonical final character and any length but 32 bytes all
    give ``None``, so a reader never takes a second spelling of the same bytes.
    """
    if not isinstance(value, str) or len(value) != _B64U_32_CHARS or not value.isascii():
        return None
    try:
        raw = from_base64url(value)
    except ValueError:
        return None
    return raw if to_base64url(raw) == value else None


def is_count(value: object) -> bool:
    """Whether ``value`` is a count written as plain digits: 0 to 2^53-1, never a float or bool.

    ``15.0``, ``1e3`` and ``1e400`` are refused even where a runtime reads them as whole numbers.
    """
    return type(value) is int and 0 <= value <= _MAX_COUNT


def _count_text(text: str) -> int | float:
    """A JSON integer as ``int``; ``-0`` as a float, which no count check accepts."""
    return -0.0 if text == "-0" else int(text)


def _refuse_constant(token: str) -> Any:
    """``NaN``, ``Infinity`` and ``-Infinity`` are not JSON, though Python reads them."""
    raise ValueError(f"{token} is not a JSON value")


def loads_exact(data: bytes | str) -> Any:
    """Parse JSON the way every reader of a signed or sealed body must.

    Bytes are strict UTF-8 with no byte order mark (a stock ``json.loads`` on bytes would also
    read UTF-16). A number with a fraction or an exponent is a ``float`` and ``-0`` is too, so
    ``isinstance(value, int)`` alone says a count was written as plain digits (``bool`` aside).
    The tokens ``NaN``, ``Infinity`` and ``-Infinity`` are refused, as ``JSON.parse`` refuses them.

    Raises:
        ValueError: ``data`` is not valid JSON or not valid UTF-8, or nests deeper than the
            parser can follow (which no other reader could parse either).
    """
    text = data.decode("utf-8") if isinstance(data, bytes) else data
    try:
        return json.loads(text, parse_int=_count_text, parse_constant=_refuse_constant)
    except RecursionError as error:
        raise ValueError("JSON nests too deeply") from error


def compact_json(obj: Any) -> bytes:
    """Serialise to compact JSON bytes (no whitespace).

    Matches ``JSON.stringify()`` output for cross-language compatibility.

    Args:
        obj: JSON-serializable object.

    Returns:
        UTF-8 encoded compact JSON bytes.
    """
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
