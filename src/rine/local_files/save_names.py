"""The name a received attachment is saved under: ``<message_short>-<index>-<safe name>``.

The twin of ``rine-core/src/files/save-names.ts``.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from rine.local_files._refusal import SaveRefusal, SaveRefusedError
from rine.local_files.file_names import (
    MAX_NAME_BYTES,
    BadFileName,
    clip_to_bytes,
    sanitize_name,
)

_MESSAGE_SHORT = re.compile(r"[0-9a-f]{8}")
# A final extension: a dot and up to 15 characters that are not dots or spaces. `\Z`, not `$`:
# `$` would also match before a trailing newline.
_EXTENSION = re.compile(r"\.[^. ]{1,15}\Z")
_MAX_INDEX = 2**53 - 1  # JavaScript's largest safe integer, so both stacks agree
_PATH_SEPARATORS = re.compile(r"[/\\]")
# Names a coding harness loads on its own, matched against the name as sent and as sanitized.
_HARNESS_FILES = frozenset(
    {"claude.md", "agents.md", "skill.md", ".cursorrules", "gemini.md", ".mcp.json"}
)


@dataclass(frozen=True, slots=True)
class SaveSlot:
    """Which attachment of which message a file is: the hex head of its id, and its index."""

    message_short: str
    index: int


def message_short(message_id: str) -> str:
    """The first 8 hex digits of a message id, the ``<message_short>`` of a saved name.

    Raises:
        SaveRefusedError: ``bad_slot``, when the id does not begin with 8 hex digits.
    """
    short = message_id.replace("-", "").lower()[:8]
    if not _MESSAGE_SHORT.fullmatch(short):
        raise SaveRefusedError(SaveRefusal.BAD_SLOT)
    return short


def _split_extension(name: str) -> tuple[str, str]:
    found = _EXTENSION.search(name)
    extension = found.group(0) if found else ""
    return name[: len(name) - len(extension)], extension


def _is_index(index: object) -> bool:
    """A manifest index: a whole number from 0 up to the largest the other stack can count."""
    return isinstance(index, int) and not isinstance(index, bool) and 0 <= index <= _MAX_INDEX


def _is_harness_file(name: str) -> bool:
    return unicodedata.normalize("NFKC", name).lower() in _HARNESS_FILES


def with_suffix(name: str, attempt: int) -> str:
    """``name`` for the ``attempt``th try: attempt 1 is ``name``, then ``<stem>-2<ext>``, ..."""
    if attempt <= 1:
        return name
    stem, extension = _split_extension(name)
    return f"{stem}-{attempt}{extension}"


def safe_save_name(slot: SaveSlot, name: str) -> str:
    """The file name to save attachment ``slot`` of a message as, from the name its sender gave.

    The sender's name is sanitized, loses trailing dots (Windows drops them), gets a ``_`` in
    front when it is one a harness loads on its own (``claude.md``, ``.cursorrules``, ...), and
    is cut, extension kept, so the whole name stays within ``MAX_NAME_BYTES``.

    Raises:
        SaveRefusedError: ``bad_slot`` or ``bad_name``.
    """
    if not _MESSAGE_SHORT.fullmatch(slot.message_short) or not _is_index(slot.index):
        raise SaveRefusedError(SaveRefusal.BAD_SLOT)
    try:
        safe = sanitize_name(name).rstrip(".")
    except BadFileName as error:
        raise SaveRefusedError(SaveRefusal.BAD_NAME) from error
    sent_base = _PATH_SEPARATORS.split(name)[-1]
    marked = f"_{safe}" if _is_harness_file(sent_base) or _is_harness_file(safe) else safe
    prefix = f"{slot.message_short}-{slot.index}-"
    stem, extension = _split_extension(marked)
    room = MAX_NAME_BYTES - len((prefix + extension).encode())
    return prefix + clip_to_bytes(stem, room) + extension
