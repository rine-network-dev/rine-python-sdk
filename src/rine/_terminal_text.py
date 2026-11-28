"""Terminal-safe one-line text: the twin of rine-core's ``scrub(text, true)`` (terminal-text.ts).

Both stacks strip a value from a file someone else may have written the same way, so text one
shows (a handle in the refusal notice) is text the other accepts back. rine-core's
``test/fixtures/terminal-text-vectors.json`` pins the rule for both.
"""

from __future__ import annotations

import re
import unicodedata

# A control string runs to its terminator, or to the end of the input when it has none, so an
# unterminated sequence never leaves its payload on screen. The 8-bit introducers are handled
# like their ESC forms.
_OSC = re.compile(r"(?:\x1b\]|\x9d)[\s\S]*?(?:\x07|\x1b\\|\x9c|\Z)")
_OTHER_STRING = re.compile(r"(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[\s\S]*?(?:\x1b\\|\x9c|\Z)")
_CSI = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_SPACE = re.compile(r"\s+")

#: Default_Ignorable_Code_Point (Unicode 16) outside the Cf category, which goes by category.
_IGNORABLE = (
    (0x034F, 0x034F),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180D),
    (0x180F, 0x180F),
    (0x2065, 0x2065),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0xE0000, 0xE0000),
    (0xE0002, 0xE001F),
    (0xE0080, 0xE0FFF),
)


def _invisible(ch: str) -> bool:
    code = ord(ch)
    return unicodedata.category(ch) == "Cf" or any(lo <= code <= hi for lo, hi in _IGNORABLE)


def strip_control(text: str) -> str:
    """``text`` on one line, without control sequences, controls or invisible characters."""
    for pattern in (_OSC, _OTHER_STRING, _CSI):
        text = pattern.sub("", text)
    text = _CONTROL.sub("", text.replace("\x1b", ""))
    kept = "".join(ch for ch in text if not _invisible(ch))
    return _SPACE.sub(" ", kept).strip()
