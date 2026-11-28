"""The signed form of a spend policy and what ``payments.json`` can hold.

Mirror of ``x402/policy-store.ts``. The file holds either a plain policy object or
``{"signed": "<compact JWS>"}``, whose claims carry the same policy bound to one
agent. Decoding here checks shape only: :mod:`rine.x402.policy` validates the
values, and :mod:`rine.x402.policy_trust` checks the signature.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from rine._crypto.jws import JwsError, _decode_text, _strict_parse, is_canonical_text
from rine.x402.errors import X402Error, X402ErrorCode
from rine.x402.types import PaymentPolicy

#: The one key of a signed policy file.
SIGNED_POLICY_KEY = "signed"

#: The signed claim names: exactly these, no more and no fewer.
_CLAIM_KEYS = frozenset(
    {"agent", "assets", "auto_below", "auto_pay", "daily", "iat", "networks", "per_tx", "repay"}
)


class StoredPolicyKind(StrEnum):
    """What ``payments.json`` holds, before any signature is checked."""

    MISSING = "missing"
    MALFORMED = "malformed"
    UNSIGNED = "unsigned"
    SIGNED = "signed"


@dataclass(frozen=True)
class StoredPolicy:
    """The policy file as stored; ``agent_id`` and ``compact`` are set only when signed."""

    kind: StoredPolicyKind
    policy: PaymentPolicy | None = None
    agent_id: str | None = None
    compact: str | None = None


def _refuse(message: str) -> X402Error:
    return X402Error(X402ErrorCode.INVALID_POLICY, message)


def unverified_claims(compact: str) -> dict[str, Any]:
    """The canonical claims of a compact JWS, with neither header nor signature checked."""
    parts = compact.split(".")
    if len(parts) != 3:
        raise JwsError("jws: expected 3 parts")
    text = _decode_text(parts[1])
    if not is_canonical_text(text):
        raise JwsError("jws: payload is not canonical")
    claims: dict[str, Any] = _strict_parse(text)
    return claims


def _split_list(text: str) -> list[str]:
    return [] if text == "" else text.split(",")


def _flag(claims: dict[str, Any], name: str) -> bool:
    value = claims[name]
    if value not in (0, 1):
        raise _refuse(f"Policy claim '{name}' must be 0 or 1")
    return bool(value)


def claims_policy(claims: dict[str, Any]) -> tuple[str, PaymentPolicy]:
    """The agent and policy a claim set names; raises on any claim outside the format."""
    if set(claims) != _CLAIM_KEYS:
        raise _refuse("Signed policy carries an unexpected claim set")
    for name in _CLAIM_KEYS - {"auto_pay", "repay", "iat"}:
        if not isinstance(claims[name], str):
            raise _refuse(f"Policy claim '{name}' must be a string")
    if not isinstance(claims["iat"], int):
        raise _refuse("Policy claim 'iat' must be a number")
    policy = PaymentPolicy(
        per_tx_cap=claims["per_tx"],
        daily_cap=claims["daily"],
        allowed_assets=_split_list(claims["assets"]),
        allowed_networks=_split_list(claims["networks"]),
        auto_pay_threshold=claims["auto_below"],
        auto_pay=_flag(claims, "auto_pay"),
        allow_repay=_flag(claims, "repay"),
    )
    return claims["agent"], policy
