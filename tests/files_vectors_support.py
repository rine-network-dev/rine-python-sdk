"""Loads the generated vectors in ``tests/vectors/files/`` and rebuilds their derived inputs.

The twin of the TypeScript loader; both stacks read the same JSON, which
``scripts/vectors/gen-files-v1.mjs`` writes.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

VECTOR_DIR = Path(__file__).resolve().parents[2] / "tests" / "vectors" / "files"


def load_vector(name: str) -> Any:
    """Parse one vector file."""
    return json.loads((VECTOR_DIR / name).read_text(encoding="utf-8"))


def deep_text(case: dict[str, Any]) -> str:
    """The payload text a ``deep_payloads`` recipe describes."""
    depth = case["depth"]
    return case["prefix"] + case["open"] * depth + case["close"] * depth + case["suffix"]


def det_bytes(label: str, length: int) -> bytes:
    """The generator's pseudo-random bytes: ``SHA-256(label || 0x00 || u32be(counter))`` blocks."""
    blocks = bytearray()
    counter = 0
    while len(blocks) < length:
        blocks += hashlib.sha256(label.encode() + b"\x00" + counter.to_bytes(4, "big")).digest()
        counter += 1
    return bytes(blocks[:length])
