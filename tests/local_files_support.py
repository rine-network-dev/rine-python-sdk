"""Loads the hand-authored vectors in ``tests/vectors/files-local/`` and builds their fixtures.

The twin of ``rine-core/test/files-local-support.ts``; both read the same JSON.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

VECTOR_DIR = Path(__file__).resolve().parents[2] / "tests" / "vectors" / "files-local"


def load_vector(name: str) -> Any:
    """Parse one vector file."""
    return json.loads((VECTOR_DIR / name).read_text(encoding="utf-8"))


def expand(value: Any) -> str:
    """A vector string: plain, repeated (``{"repeat", "times"}``), or ``{"concat": [...]}``."""
    if isinstance(value, str):
        return value
    if "repeat" in value:
        return str(value["repeat"]) * int(value["times"])
    return "".join(expand(part) for part in value["concat"])


def fill(value: Any, tmp: Path | str) -> str:
    """``value`` expanded, with ``{tmp}`` replaced by the scratch dir."""
    return expand(value).replace("{tmp}", str(tmp))


def place(tmp: Path, entry: dict[str, Any]) -> None:
    """Create one fixture entry (``file``, ``dir``, ``symlink``, ``hardlink`` or ``fifo``)."""
    path = tmp / entry["path"]
    path.parent.mkdir(parents=True, exist_ok=True)
    kind = entry["type"]
    if kind == "dir":
        path.mkdir(parents=True, exist_ok=True)
    elif kind == "file":
        path.write_text(entry.get("content", ""), encoding="utf-8")
    elif kind == "symlink":
        os.symlink(fill(entry.get("target", ""), tmp), path)
    elif kind == "hardlink":
        os.link(tmp / entry["target"], path)
    else:
        os.mkfifo(path)


def build(tmp: Path, entries: list[dict[str, Any]]) -> None:
    """Create every fixture entry under ``tmp``."""
    for entry in entries:
        place(tmp, entry)
