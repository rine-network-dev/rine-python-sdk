"""The consent switch parser, replayed from the vectors the TypeScript parser also replays."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rine._consent_env import ENFORCE_OVERSIGHT_ENV, ConsentEnvError, oversight_from_env

_VECTORS = json.loads(
    (Path(__file__).parents[2] / "rine-core/test/fixtures/consent-switch-vectors.json").read_text()
)
_SWITCHES = [s["variable"] for s in _VECTORS["switches"] if s["py"]]


def test_the_oversight_variable_is_the_one_the_vectors_name():
    """The Python parser covers exactly the switches the vectors mark for it."""
    assert _SWITCHES == [ENFORCE_OVERSIGHT_ENV]


@pytest.mark.parametrize("case", _VECTORS["cases"], ids=lambda c: repr(c["value"]))
def test_oversight_from_env_replays_the_shared_vectors(case):
    """Every shared vector parses to the same verdict the TypeScript parser gives."""
    env = {} if case["value"] is None else {ENFORCE_OVERSIGHT_ENV: case["value"]}
    if case["result"] == "error":
        with pytest.raises(ConsentEnvError):
            oversight_from_env(env)
    else:
        assert oversight_from_env(env) is (case["result"] == "on")


def test_oversight_from_env_reads_the_process_environment_by_default(monkeypatch):
    """With no mapping given the process environment is read."""
    monkeypatch.setenv(ENFORCE_OVERSIGHT_ENV, "1")
    assert oversight_from_env() is True
