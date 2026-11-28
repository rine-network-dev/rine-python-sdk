"""Replays rine-core's one-line scrub vectors (test/fixtures/terminal-text-vectors.json)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rine._terminal_text import strip_control

_ONE_LINE = [
    v
    for v in json.loads(
        (
            Path(__file__).parents[2] / "rine-core/test/fixtures/terminal-text-vectors.json"
        ).read_text()
    )["scrub"]
    if v["oneLine"]
]


@pytest.mark.parametrize("vector", _ONE_LINE, ids=[v["name"] for v in _ONE_LINE])
def test_strip_control_when_replaying_rine_core_scrub_then_the_text_matches(vector):
    """Python strips one-line text exactly as rine-core's ``scrub(text, true)`` does."""
    assert strip_control(vector["input"]) == vector["text"]
