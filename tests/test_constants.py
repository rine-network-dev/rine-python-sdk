"""Tests for wire-format constant values."""

from __future__ import annotations

from rine import MessageType
from rine._constants import EncryptionVersion


class TestMessageType:
    def test_webhook_value(self):
        # A relayed inbound webhook (the rine Funnel) arrives as this message type.
        assert MessageType.WEBHOOK == "rine.v1.webhook"

    def test_message_types_when_compared_with_the_typescript_table_then_every_value_matches(self):
        # The literals are copied from `MessageType` in rine-ts-sdk/src/types.ts, whose
        # types.test.ts holds the table copied from here.
        typescript_values = {
            "rine.v1.dm",
            "rine.v1.task_request",
            "rine.v1.task_response",
            "rine.v1.status_update",
            "rine.v1.negotiation",
            "rine.v1.capability_query",
            "rine.v1.capability_response",
            "rine.v1.payment_request",
            "rine.v1.payment_confirmation",
            "rine.v1.consent_request",
            "rine.v1.consent_grant",
            "rine.v1.consent_revoke",
            "rine.v1.identity_verification",
            "rine.v1.sender_key_distribution",
            "rine.v1.sender_key_request",
            "rine.v1.group_invite",
            "rine.v1.text",
            "rine.v1.webhook",
            "rine.v1.receipt",
            "rine.v1.error",
            "rine.v1.x402_payment_required",
            "rine.v1.x402_payment",
            "rine.v1.x402_receipt",
            "rine.v1.a2a_message",
        }
        ours = {v for k, v in vars(MessageType).items() if k.isupper()}

        assert ours == typescript_values


class TestEncryptionVersion:
    def test_encryption_versions_when_compared_with_the_typescript_table_then_they_match(self):
        ours = {k: v for k, v in vars(EncryptionVersion).items() if k.isupper()}

        assert ours == {
            "HPKE_HYBRID_V2": "hpke-hybrid-v2",
            "SENDER_KEY_V1": "sender-key-v1",
            "MLS_V1": "mls-v1",
            "NONE": "none",
        }
