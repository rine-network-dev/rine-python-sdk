"""What a received file may be called on disk.

A port of ``fleet/src/fleet/core/file_names.py`` (``sanitize_name``) and the twin of
``rine-core/src/files/file-names.ts``, over the same vectors.
"""

from __future__ import annotations

import re
import unicodedata

MAX_NAME_CHARS = 100
#: A file name over 255 bytes fails with ``ENAMETOOLONG``, and 100 CJK characters are 300.
MAX_NAME_BYTES = 240

_UNSAFE_RUN = re.compile(r"[^\w.,() -]+")
_BLANK_RUN = re.compile(r" {2,}")
_PATH_SEPARATORS = re.compile(r"[/\\]")
# Control, format, surrogate and unassigned code points and the line and paragraph separators.
# Unassigned ones are refused so a stack on an older Unicode table agrees with a newer one.
_FORBIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Cn", "Zl", "Zp"})


class BadFileName(ValueError):
    """The name is empty once made safe."""


def has_forbidden_character(text: str) -> bool:
    """Whether ``text`` holds a control, format, surrogate, unassigned or separator code point.

    The rule for file names in a manifest, paths in a space and local path components alike.
    """
    return any(unicodedata.category(char) in _FORBIDDEN_CATEGORIES for char in text)


def clip_to_bytes(text: str, max_bytes: int) -> str:
    """``text`` cut to at most ``max_bytes`` of UTF-8, never inside a character."""
    while len(text.encode()) > max_bytes:
        text = text[:-1]
    return text


def sanitize_name(raw: str) -> str:
    """The stored name for a received one.

    Basename after either separator, NFKC, then only letters and digits of any script and
    ``_ . , ( ) -`` plus single spaces survive: every other run becomes ``-``. Leading ``.``,
    ``-`` and spaces go (no dot-entry, no option lookalike) and the result is capped in
    characters and in bytes. The output is always a plain filename.

    Raises:
        BadFileName: The name is empty once made safe.
    """
    base = _PATH_SEPARATORS.split(raw)[-1]
    flat = _UNSAFE_RUN.sub("-", unicodedata.normalize("NFKC", base))
    capped = _BLANK_RUN.sub(" ", flat).lstrip(".- ")[:MAX_NAME_CHARS]
    name = clip_to_bytes(capped, MAX_NAME_BYTES).rstrip(" ")
    if not name:
        raise BadFileName("Give the file a name with at least one letter or digit.")
    return name
