"""The query string of a transcript read."""

from __future__ import annotations


def transcript_query(limit: int | None, before: str | None) -> dict[str, str | int] | None:
    """The query of a transcript read; ``None`` when neither argument is given.

    Both transcript routes take the same two parameters: ``limit`` (the newest window's size) and
    ``before`` (a previous page's ``next_before``, to read the page of older rows).
    """
    params: dict[str, str | int] = {}
    if limit:
        params["limit"] = limit
    if before:
        params["before"] = before
    return params or None
