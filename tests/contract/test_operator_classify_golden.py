"""The Python half of the classifier decision gate.

What class and reason a row gets is replayed from one hand-written fixture shared with
``rine-core/test/operator-classify-golden.test.ts``. Neither stack regenerates it, so a
stack cannot move its own goalposts. It lives under ``tests/contract`` because ``ci.sh``
stage 4 runs that directory and nothing else of this package.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from rine import (
    OperatorContext,
    OperatorPin,
    OperatorRowInput,
    classify_operator_row,
)
from rine._crypto.message import DecryptResult
from rine._utils import from_base64url

FIXTURE_DIR = Path(__file__).resolve().parents[3] / "rine-core" / "test" / "fixtures"
FIXTURE = FIXTURE_DIR / "operator-classify-vectors.json"

needs_the_goldens = pytest.mark.skipif(
    not FIXTURE_DIR.is_dir(),
    reason="the golden vectors are not in this checkout (published sdist or mirror)",
)


def _cases() -> list[dict[str, Any]]:
    if not FIXTURE.exists():
        raise AssertionError(
            f"classifier vectors missing at {FIXTURE} — restore them (git checkout)."
        )
    return json.loads(FIXTURE.read_text())["cases"]


def _result(step: dict[str, Any]) -> DecryptResult:
    key = step["verifying_key"]
    return DecryptResult(
        step["plaintext"],
        "kid",
        step["verified"],
        "verified" if step["verified"] else "unverifiable",
        None if key is None else from_base64url(key),
    )


@needs_the_goldens
def test_classify_vectors_when_loaded_then_every_class_is_covered() -> None:
    """Classify vectors when loaded then every class is covered."""
    cases = _cases()
    classes = {step["expected"]["class"] for case in cases for step in case["steps"]}
    assert classes == {"operator", "operator_history", "other", "system_notice"}
    assert len(cases) > 25


@needs_the_goldens
def test_classify_when_vectors_replayed_then_matches_golden(tmp_path: Path) -> None:
    """Both stacks give every vector row the very same class and reason."""
    for index, case in enumerate(_cases()):
        pin = case["pin"]
        now_ms = int(datetime.fromisoformat(case["now"].replace("Z", "+00:00")).timestamp() * 1000)
        config_dir = tmp_path / str(index)
        config_dir.mkdir()
        ctx = OperatorContext(
            pin=None if pin is None else OperatorPin(pin["agent_id"], pin["signing_key"]),
            self_agent_id=case["self_id"],
            config_dir=str(config_dir),
            now=lambda ms=now_ms: ms,
            warn=lambda _msg: None,
        )
        for step in case["steps"]:
            if step["expected"]["reason"] == "control_frame":
                # Decided by the row's type in core's classifyShown, before the classifier;
                # this package has no such step, its surfaces never ask for a control frame.
                continue
            verdict = classify_operator_row(
                ctx,
                OperatorRowInput(
                    row_id=step["row_id"],
                    from_agent_id=step["from_agent_id"],
                    encryption_version=step["encryption_version"],
                    encrypted_payload=step["encrypted_payload"],
                    result=_result(step),
                    renders_text=step["renders_text"],
                    context_only=step["context_only"],
                ),
            )
            assert {
                "case": case["name"],
                "row": step["row_id"],
                "class": verdict.sender_class,
                "reason": verdict.reason,
            } == {
                "case": case["name"],
                "row": step["row_id"],
                "class": step["expected"]["class"],
                "reason": step["expected"]["reason"],
            }
