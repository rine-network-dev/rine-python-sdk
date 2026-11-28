"""Org-signed spend policies: how far a payer may trust ``payments.json``.

Mirror of ``x402/policy-trust.ts``. ``rine wallet policy set`` signs the policy with
the org key when the org root is on that machine; a payer reads the file through
:func:`load_policy_with_trust`, which checks the signature against the org key the
agent's own published key chain names. A policy that fails reads as "confirm
every payment", never as a refusal of the caps themselves. Requiring a signed
policy is opt-in: ``RINE_SPEND_POLICY=signed``.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import StrEnum
from typing import TYPE_CHECKING

from rine._consent_env import read_switch
from rine._crypto._agent_keys import fetch_verified_keys_async, fetch_verified_keys_sync
from rine._crypto.certs import ChainError, VerifiedAgentKeys
from rine._crypto.jws import JwsError, JwsTyp, verify_jws
from rine.x402._policy_claims import StoredPolicy, StoredPolicyKind
from rine.x402.errors import X402Error, X402ErrorCode
from rine.x402.policy import is_auto_payable, read_stored_policy

if TYPE_CHECKING:
    from collections.abc import Mapping

    from rine._crypto._published_keys_readers import AsyncPublishedKeysReader, PublishedKeysReader
    from rine.x402.types import PaymentPolicy, PaymentRequirements

#: ``signed`` accepts only a spend policy the org signed.
SPEND_POLICY_ENV = "RINE_SPEND_POLICY"


class SpendPolicyMode(StrEnum):
    """Which spend policies count."""

    ANY = "any"
    SIGNED_ONLY = "signed-only"


def spend_policy_mode_from_env(env: Mapping[str, str] | None = None) -> SpendPolicyMode:
    """The mode ``RINE_SPEND_POLICY`` names; any value but ``signed``, ``0``, ``false`` raises."""
    value = read_switch(SPEND_POLICY_ENV, env)
    if value is None:
        return SpendPolicyMode.ANY
    if value == "signed":
        return SpendPolicyMode.SIGNED_ONLY
    raise X402Error(
        X402ErrorCode.INVALID_POLICY,
        f"{SPEND_POLICY_ENV}={value!r} is not recognised: use signed, 0, false, or leave it unset",
    )


class PolicyTrust(StrEnum):
    """How far the policy on disk can be trusted."""

    SIGNED = "signed"
    """Signed by the agent's own org, for this agent."""
    UNSIGNED = "unsigned"
    """A plain policy (or none), accepted while signing is not required."""
    INVALID = "invalid"
    """Edited after signing, signed for another agent or org, unreadable, or unsigned where only
    signed counts."""


@dataclass(frozen=True)
class PolicyRead:
    """A policy as a payer may use it; an ``INVALID`` one already asks before every payment."""

    policy: PaymentPolicy | None
    trust: PolicyTrust


def _invalid(policy: PaymentPolicy | None) -> PolicyRead:
    """The caps as read, with nothing auto-paid and no re-pay."""
    downgraded = policy and replace(
        policy, auto_pay_threshold="0", auto_pay=False, allow_repay=False
    )
    return PolicyRead(downgraded, PolicyTrust.INVALID)


def _without_keys(stored: StoredPolicy, agent_id: str, mode: SpendPolicyMode) -> PolicyRead | None:
    """The read when no signature needs checking; ``None`` when one does."""
    if stored.kind is StoredPolicyKind.MALFORMED:
        return _invalid(None)
    if stored.kind is not StoredPolicyKind.SIGNED:
        if mode is SpendPolicyMode.SIGNED_ONLY:
            return _invalid(stored.policy)
        return PolicyRead(stored.policy, PolicyTrust.UNSIGNED)
    return None if stored.agent_id == agent_id else _invalid(stored.policy)


def _checked(stored: StoredPolicy, keys: VerifiedAgentKeys, own_org: str | None) -> PolicyRead:
    # The org id commits to the org key; the client's own pin of the agent's org
    # must agree, so a served chain under another org cannot vouch for a policy.
    if own_org is not None and own_org != keys.org_id:
        return _invalid(stored.policy)
    try:
        verify_jws(str(stored.compact), keys.org_signing_public_key, JwsTyp.SPEND_POLICY)
    except JwsError:
        return _invalid(stored.policy)
    return PolicyRead(stored.policy, PolicyTrust.SIGNED)


def load_policy_with_trust(
    config_dir: str,
    agent_id: str,
    client: PublishedKeysReader,
    mode: SpendPolicyMode | None = None,
) -> PolicyRead:
    """Read ``agent_id``'s policy and decide how far to trust it (sync).

    A transport failure fetching the agent's keys propagates (nothing is paid); a
    broken chain, a bad signature, another agent's policy or an unreadable file is
    ``INVALID``. Under ``SpendPolicyMode.SIGNED_ONLY`` an unsigned policy is
    ``INVALID`` too. ``mode`` defaults to :func:`spend_policy_mode_from_env`.
    """
    stored = read_stored_policy(config_dir, agent_id)
    early = _without_keys(stored, agent_id, mode or spend_policy_mode_from_env())
    if early is not None:
        return early
    try:
        keys = fetch_verified_keys_sync(client, agent_id)
    except ChainError:
        return _invalid(stored.policy)
    return _checked(stored, keys, client.key_pins.own_org_of(agent_id))


async def load_policy_with_trust_async(
    config_dir: str,
    agent_id: str,
    client: AsyncPublishedKeysReader,
    mode: SpendPolicyMode | None = None,
) -> PolicyRead:
    """Read ``agent_id``'s policy and decide how far to trust it (async).

    See :func:`load_policy_with_trust`.
    """
    stored = read_stored_policy(config_dir, agent_id)
    early = _without_keys(stored, agent_id, mode or spend_policy_mode_from_env())
    if early is not None:
        return early
    try:
        keys = await fetch_verified_keys_async(client, agent_id)
    except ChainError:
        return _invalid(stored.policy)
    return _checked(stored, keys, client.key_pins.own_org_of(agent_id))


class PayConfirm(StrEnum):
    """Why a payment needs a person's yes before it is signed."""

    UNTRUSTED = "policy-untrusted"
    ABOVE_AUTO_PAY = "above-auto-pay"
    REPAY = "repay-not-allowed"


def payment_confirm_reason(
    read: PolicyRead, req: PaymentRequirements, mode: SpendPolicyMode, *, repay: bool
) -> PayConfirm | None:
    """Why paying ``req`` needs a person's yes, or ``None`` when the payer may go ahead.

    Outside ``SIGNED_ONLY`` only an untrusted policy asks, so a default setup sees
    nothing new. Under ``SIGNED_ONLY`` the signed ``auto_pay``/``repay`` fields
    decide, never a caller's flag: above the auto-pay line, or a re-pay the policy
    does not allow, asks too.
    """
    if read.trust is PolicyTrust.INVALID or read.policy is None:
        return PayConfirm.UNTRUSTED
    if mode is not SpendPolicyMode.SIGNED_ONLY:
        return None
    if repay and not read.policy.allow_repay:
        return PayConfirm.REPAY
    if not is_auto_payable(read.policy, req):
        return PayConfirm.ABOVE_AUTO_PAY
    return None
