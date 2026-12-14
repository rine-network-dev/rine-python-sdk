"""Reads of the fields a server error body names, for the typed error classes."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from rine.errors import RineApiError


def body_field(err: RineApiError, key: str) -> object:
    """The body's member ``key``, or ``None`` when the error carries no body or no such member."""
    return None if err.body is None else err.body.get(key)


def int_field(err: RineApiError, key: str) -> int | None:
    """The body's integer member ``key``; a boolean or any other type reads as absent."""
    value = body_field(err, key)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def text_field(err: RineApiError, key: str) -> str | None:
    """The body's string member ``key``, or ``None``."""
    value = body_field(err, key)
    return value if isinstance(value, str) else None


def time_field(err: RineApiError, key: str) -> datetime | None:
    """The body's ISO-8601 member ``key`` as a datetime, or ``None`` when absent or not one."""
    text = text_field(err, key)
    if text is None:
        return None
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None
