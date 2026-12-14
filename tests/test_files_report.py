"""The verifiable report: rebuilt from the shared vector's signed envelopes, and its signature."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest

from rine import MessageReport, build_report
from rine._crypto.envelope import decode_envelope
from rine._crypto.sign import GroupSig, MessageSig, verify_message_signature
from rine._files.receive import attachments_from_plaintext
from rine._utils import from_base64url
from rine.file_errors import AttachmentNotFoundError, ReportUnavailableError
from rine.types import DecryptedMessage
from tests.files_vectors_support import load_vector

VECTOR = load_vector("report.json")
SENDER_KEY = from_base64url(VECTOR["sender"]["signing_public_key_b64u"])


def _received(case: dict[str, Any], *, opened: bool = True) -> DecryptedMessage:
    """The message as a client holds it after a read that opened ``case``'s envelope."""
    msg = DecryptedMessage(
        **case["message"],
        type="rine.v1.text",
        encrypted_payload="",
        created_at=datetime(2026, 12, 1, tzinfo=UTC),
    )
    if not opened:
        return msg
    envelope = decode_envelope(from_base64url(case["envelope_b64u"]))
    msg.plaintext = envelope.payload.decode()
    msg.attachments, _ = attachments_from_plaintext(msg.plaintext, None)
    msg._envelope = envelope
    return msg


def _signature_holds(report: dict[str, Any]) -> bool:
    group_id = report["group_id"]
    scope = MessageSig(report["recipient_agent_id"]) if group_id is None else GroupSig(group_id)
    return verify_message_signature(
        SENDER_KEY,
        scope,
        from_base64url(report["payload"]),
        from_base64url(report["signature"]),
    )


@pytest.mark.parametrize("case", VECTOR["cases"], ids=lambda c: c["id"])
def test_build_report_from_the_vector_envelope_then_it_is_the_vector_report(case):
    report = build_report(
        _received(case), case["index"], reader_agent_id=case["reader_agent_id"], note=case["note"]
    )

    assert json.loads(report.model_dump_json()) == case["report"]
    assert _signature_holds(case["report"])


@pytest.mark.parametrize("negative", VECTOR["negatives"], ids=lambda n: n["id"])
def test_signature_of_a_tampered_report_then_it_holds_only_as_the_vector_says(negative):
    assert _signature_holds(negative["report"]) is negative["signature_valid"]


def test_build_report_when_the_message_did_not_open_then_it_is_unavailable():
    with pytest.raises(ReportUnavailableError):
        build_report(_received(VECTOR["cases"][0], opened=False))


def test_build_report_when_a_group_report_names_no_reader_then_it_is_unavailable():
    (group,) = [c for c in VECTOR["cases"] if c["message"]["group_id"] is not None]

    with pytest.raises(ReportUnavailableError):
        build_report(_received(group))


def test_build_report_for_an_index_the_message_lacks_then_it_raises_not_found():
    with pytest.raises(AttachmentNotFoundError):
        build_report(_received(VECTOR["cases"][0]), 7)


def test_a_report_when_parsed_then_unknown_fields_are_refused():
    with pytest.raises(ValueError, match="extra"):
        MessageReport.model_validate({**VECTOR["cases"][0]["report"], "extra": 1})
