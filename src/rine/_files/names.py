"""Rules for attachment names and media types, and the UTF-8 view of free text.

A check returns ``None`` when it accepts and the first refusal otherwise. The character rule is
the one ``rine.local_files`` applies to paths: control, format, surrogate, unassigned and
separator code points are never allowed. Refusing unassigned ones fails closed: a code point newly
assigned as a letter reads as malformed on an older Unicode table only, and no bypass follows.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from rine._files.errors import ForbiddenCharacterError, MediaTypeProblem, NameProblem, TextField
from rine.local_files.file_names import has_forbidden_character

NAME_MAX_BYTES = 255
MEDIA_TYPE_MAX_BYTES = 127
#: The longest space meta note, in Unicode code points.
NOTE_MAX_CODE_POINTS = 280

_MEDIA_TYPE = re.compile(r"[!-.0-~]+/[!-.0-~]+")
_LONE_SURROGATE = re.compile("[\ud800-\udfff]")
_REPLACEMENT = "\ufffd"


def utf8_bytes(text: str) -> bytes:
    """``text`` as UTF-8 the way the TypeScript ``TextEncoder`` does: a lone surrogate is U+FFFD.

    Only for a length the TypeScript stack also takes lossily (the media type). Anything that is
    hashed, digested or sealed goes through :func:`strict_utf8` instead.
    """
    return _LONE_SURROGATE.sub(_REPLACEMENT, text).encode("utf-8")


def has_lone_surrogate(text: str) -> bool:
    """Whether ``text`` holds an unpaired surrogate, which has no UTF-8 form."""
    return _LONE_SURROGATE.search(text) is not None


def require_well_formed(text: str, field: TextField) -> None:
    """Refuse text that holds a lone surrogate.

    Raises:
        ForbiddenCharacterError: ``text`` has an unpaired surrogate, which has no UTF-8 form.
    """
    if has_lone_surrogate(text):
        raise ForbiddenCharacterError(field)


def strict_utf8(text: str, field: TextField = TextField.PAYLOAD) -> bytes:
    """``text`` as UTF-8, refusing a lone surrogate before any byte is counted or hashed.

    Raises:
        ForbiddenCharacterError: ``text`` has an unpaired surrogate.
    """
    require_well_formed(text, field)
    return text.encode("utf-8")


def name_problem(name: object) -> NameProblem | None:
    """Why ``name`` is not a valid attachment name, or ``None``.

    1 to 255 bytes of UTF-8, already NFC, no ``/`` or ``\\``, and no forbidden code point. Checks
    run in the order ``not_string``, ``empty``, ``forbidden_character``, ``too_long``, ``not_nfc``,
    ``separator``. Readers never normalise, so a non-NFC name is refused as received.
    """
    if not isinstance(name, str):
        return NameProblem.NOT_STRING
    if not name:
        return NameProblem.EMPTY
    if has_forbidden_character(name):
        return NameProblem.FORBIDDEN_CHARACTER
    if len(name.encode("utf-8")) > NAME_MAX_BYTES:
        return NameProblem.TOO_LONG
    if name != unicodedata.normalize("NFC", name):
        return NameProblem.NOT_NFC
    if "/" in name or "\\" in name:
        return NameProblem.SEPARATOR
    return None


def note_problem(note: object) -> NameProblem | None:
    """Why ``note`` is not a valid space meta note, or ``None``.

    A string with no forbidden character (checked first, so a lone surrogate is never counted)
    and at most 280 code points: not UTF-16 units, bytes or grapheme clusters.
    """
    if not isinstance(note, str):
        return NameProblem.NOT_STRING
    if has_forbidden_character(note):
        return NameProblem.FORBIDDEN_CHARACTER
    return NameProblem.TOO_LONG if len(note) > NOTE_MAX_CODE_POINTS else None


@dataclass(frozen=True)
class SenderName:
    """A sender's filename for a manifest: ``name`` is set, or ``problem`` says why not."""

    name: str | None = None
    problem: NameProblem | None = None


def sender_name(raw: object) -> SenderName:
    """What a sender puts in the manifest for a filename.

    NFC is applied first, then the checks a reader runs, so a sender never emits a name its own
    readers would refuse.
    """
    if not isinstance(raw, str):
        return SenderName(problem=NameProblem.NOT_STRING)
    name = unicodedata.normalize("NFC", raw)
    problem = name_problem(name)
    return SenderName(problem=problem) if problem else SenderName(name=name)


def media_type_problem(value: object) -> MediaTypeProblem | None:
    """Why ``value`` is not a valid media type, or ``None``.

    Advisory only: at most 127 bytes of lowercase ``type/subtype`` made of printable ASCII.
    """
    if not isinstance(value, str) or not value:
        return MediaTypeProblem.EMPTY
    if len(utf8_bytes(value)) > MEDIA_TYPE_MAX_BYTES:
        return MediaTypeProblem.TOO_LONG
    if value != value.lower():
        return MediaTypeProblem.NOT_LOWERCASE
    return None if _MEDIA_TYPE.fullmatch(value) else MediaTypeProblem.BAD_FORM
