"""The Python half of the spend-policy parity gate, and what a payer does with the verdict.

The vectors were signed once by ``rine-core`` and are replayed, never regenerated, by
both stacks (``rine-core/test/policy-trust.test.ts`` is the TypeScript half). A mirror
or sdist without the ``rine-core`` checkout skips the replay.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from rine._crypto._key_pins import KeyPins
from rine._crypto.wallet import save_wallet_key
from rine.x402 import (
    SPEND_POLICY_ENV,
    PayConfirm,
    PolicyRead,
    PolicyTrust,
    SpendPolicyMode,
    X402Error,
    X402ErrorCode,
    is_auto_payable,
    load_policy,
    load_policy_with_trust,
    load_policy_with_trust_async,
    payment_confirm_reason,
    prepare_payment,
    spend_policy_mode_from_env,
)
from rine.x402.types import PaymentPolicy
from tests.test_x402.test_flow import KEY, _quote

FIXTURES = Path(__file__).resolve().parents[3] / "rine-core" / "test" / "fixtures"
FIXTURE = FIXTURES / "spend-policy-vectors.json"
MODES = {"any": SpendPolicyMode.ANY, "signed": SpendPolicyMode.SIGNED_ONLY}


def _vectors() -> dict[str, Any]:
    if not FIXTURE.exists():
        if FIXTURES.is_dir():
            pytest.fail(f"fixtures directory present but {FIXTURE.name} is missing")
        pytest.skip(f"spend-policy vectors absent (mirror or sdist?): {FIXTURE}")
    return json.loads(FIXTURE.read_text())  # type: ignore[no-any-return]


def _case_names() -> list[str]:
    return (
        [case["name"] for case in json.loads(FIXTURE.read_text())["cases"]]
        if FIXTURE.exists()
        else []
    )


class _Client:
    """Serves the agent's own published key chain and nothing else, with real pins."""

    def __init__(self, vectors: dict[str, Any], org_id: str | None = None) -> None:
        self._vectors = vectors
        self.key_pins = KeyPins()
        self.key_pins.pin_own_agent(vectors["agent_id"], org_id or vectors["org_id"])

    def get(self, path: str, **_: Any) -> Any:
        assert path == f"/agents/{self._vectors['agent_id']}/keys", path
        return copy.deepcopy(self._vectors["published_keys"])


class _AsyncClient(_Client):
    async def get(self, path: str, **kwargs: Any) -> Any:
        return super().get(path, **kwargs)


def _write(tmp_path: Path, agent_id: str, body: Any) -> None:
    keys = tmp_path / "keys" / agent_id
    keys.mkdir(parents=True, exist_ok=True)
    (keys / "payments.json").write_text(json.dumps(body))


def _expected(case: dict[str, Any]) -> PolicyRead:
    policy = None if case["policy"] is None else PaymentPolicy.from_json(case["policy"])
    return PolicyRead(policy, PolicyTrust(case["trust"]))


@pytest.mark.parametrize("name", _case_names())
def test_vector_reads_as_recorded(tmp_path: Path, name: str) -> None:
    """Vector reads as recorded."""
    vectors = _vectors()
    case = next(c for c in vectors["cases"] if c["name"] == name)
    if case["file"] is not None:
        _write(tmp_path, vectors["agent_id"], case["file"])
    read = load_policy_with_trust(
        str(tmp_path), vectors["agent_id"], _Client(vectors), MODES[case["mode"]]
    )
    assert read == _expected(case)


async def test_async_read_matches_the_sync_one(tmp_path: Path) -> None:
    """Async read matches the sync one."""
    vectors = _vectors()
    _write(tmp_path, vectors["agent_id"], {"signed": vectors["signed_compact"]})
    read = await load_policy_with_trust_async(
        str(tmp_path), vectors["agent_id"], _AsyncClient(vectors), SpendPolicyMode.ANY
    )
    assert read.trust is PolicyTrust.SIGNED


def test_signed_policy_is_invalid_when_the_own_org_pin_names_another_org(tmp_path: Path) -> None:
    """Signed policy is invalid when the own org pin names another org."""
    vectors = _vectors()
    _write(tmp_path, vectors["agent_id"], {"signed": vectors["signed_compact"]})
    client = _Client(vectors, org_id="00000000-0000-4000-8000-000000000000")
    read = load_policy_with_trust(str(tmp_path), vectors["agent_id"], client, SpendPolicyMode.ANY)
    assert read.trust is PolicyTrust.INVALID


def test_key_fetch_failure_propagates_instead_of_deciding_trust(tmp_path: Path) -> None:
    """Key fetch failure propagates instead of deciding trust."""
    vectors = _vectors()
    _write(tmp_path, vectors["agent_id"], {"signed": vectors["signed_compact"]})
    client = _Client(vectors)
    client.get = lambda *_a, **_k: (_ for _ in ()).throw(ConnectionError("offline"))  # type: ignore[method-assign]
    with pytest.raises(ConnectionError, match="offline"):
        load_policy_with_trust(str(tmp_path), vectors["agent_id"], client, SpendPolicyMode.ANY)


def test_invalid_policy_never_auto_pays_even_a_zero_amount_quote(tmp_path: Path) -> None:
    """Invalid policy never auto pays even a zero amount quote."""
    vectors = _vectors()
    tampered = vectors["signed_compact"][:-1] + "A"
    _write(tmp_path, vectors["agent_id"], {"signed": tampered})
    read = load_policy_with_trust(
        str(tmp_path), vectors["agent_id"], _Client(vectors), SpendPolicyMode.ANY
    )
    assert read.trust is PolicyTrust.INVALID and read.policy is not None
    req = {"network": "eip155:8453", "asset": "0x60a3e35cc302bfa44cb288bc5a4f316fdb1adb42"}
    assert not is_auto_payable(read.policy, {**req, "amount": "0", "extra": {"name": "EURC"}})


def test_load_policy_reads_a_signed_file_without_checking_it(tmp_path: Path) -> None:
    """Load policy reads a signed file without checking it."""
    vectors = _vectors()
    _write(tmp_path, vectors["agent_id"], {"signed": vectors["signed_compact"]})
    policy = load_policy(str(tmp_path), vectors["agent_id"])
    assert policy is not None and policy.per_tx_cap == "1.00"


@pytest.mark.parametrize(
    ("value", "mode"),
    [
        (None, SpendPolicyMode.ANY),
        ("", SpendPolicyMode.ANY),
        ("0", SpendPolicyMode.ANY),
        ("false", SpendPolicyMode.ANY),
        ("signed", SpendPolicyMode.SIGNED_ONLY),
    ],
)
def test_spend_policy_mode_from_env_reads_the_accepted_values(
    value: str | None, mode: SpendPolicyMode
) -> None:
    """Spend policy mode from env reads the accepted values."""
    env = {} if value is None else {SPEND_POLICY_ENV: value}
    assert spend_policy_mode_from_env(env) is mode


def test_spend_policy_mode_from_env_refuses_an_unknown_value() -> None:
    """Spend policy mode from env refuses an unknown value."""
    with pytest.raises(X402Error, match="not recognised"):
        spend_policy_mode_from_env({SPEND_POLICY_ENV: "yes"})


SIGNED = PolicyRead(
    PaymentPolicy("1.00", "10.00", ["EURC"], ["eip155:8453"], "0.50"), PolicyTrust.SIGNED
)
REQ = {
    "network": "eip155:8453",
    "asset": "0x60a3e35cc302bfa44cb288bc5a4f316fdb1adb42",
    "extra": {"name": "EURC"},
    "scheme": "exact",
}


def test_payment_confirm_reason_lets_the_signed_fields_decide_under_signed_only() -> None:
    """Payment confirm reason lets the signed fields decide under signed only."""
    mode = SpendPolicyMode.SIGNED_ONLY
    below, above = {**REQ, "amount": "100000"}, {**REQ, "amount": "900000"}
    assert payment_confirm_reason(SIGNED, below, mode, repay=False) is None
    assert payment_confirm_reason(SIGNED, above, mode, repay=False) is PayConfirm.ABOVE_AUTO_PAY
    assert payment_confirm_reason(SIGNED, below, mode, repay=True) is PayConfirm.REPAY
    assert payment_confirm_reason(SIGNED, above, SpendPolicyMode.ANY, repay=True) is None
    invalid = PolicyRead(SIGNED.policy, PolicyTrust.INVALID)
    assert (
        payment_confirm_reason(invalid, below, SpendPolicyMode.ANY, repay=False)
        is PayConfirm.UNTRUSTED
    )


def _payer(tmp_path: Path) -> str:
    agent_id = "5b1c1f9e-0c4e-4b8f-9a51-2f0d3c7e9a10"
    save_wallet_key(str(tmp_path), agent_id, KEY)
    return agent_id


def test_prepare_payment_refuses_an_untrusted_policy_before_signing(tmp_path: Path) -> None:
    """Prepare payment refuses an untrusted policy before signing."""
    agent_id = _payer(tmp_path)
    quote = _quote("100000")
    invalid = PolicyRead(SIGNED.policy, PolicyTrust.INVALID)
    with pytest.raises(X402Error) as err:
        prepare_payment(
            str(tmp_path),
            agent_id,
            json.loads(quote.plaintext or ""),
            quote=quote,
            message_id=str(quote.id),
            policy_read=invalid,
        )
    assert err.value.code == X402ErrorCode.POLICY_UNTRUSTED
    assert err.value.message == (
        "A person must approve this payment and nobody is here to ask: the spend policy on "
        "disk cannot be trusted, because it changed after the org signed it, it was signed "
        "for another agent, or it is unsigned while RINE_SPEND_POLICY=signed asks for a "
        "signed one."
    )
    assert err.value.details == {"reason": "policy-untrusted"}


def test_prepare_payment_refuses_a_forced_repay_the_signed_policy_does_not_allow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Prepare payment refuses a forced repay the signed policy does not allow."""
    monkeypatch.setenv(SPEND_POLICY_ENV, "signed")
    agent_id = _payer(tmp_path)
    quote = _quote("100000")
    with pytest.raises(X402Error) as err:
        prepare_payment(
            str(tmp_path),
            agent_id,
            json.loads(quote.plaintext or ""),
            quote=quote,
            message_id=str(quote.id),
            force=True,
            policy_read=SIGNED,
        )
    assert err.value.code == X402ErrorCode.NEEDS_CONFIRMATION
    assert err.value.message == (
        "A person must approve this payment and nobody is here to ask: the signed spend "
        "policy does not allow paying a quote a second time."
    )
    assert err.value.details == {"reason": "repay-not-allowed"}


def test_prepare_payment_pays_under_a_signed_policy_within_its_lines(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Prepare payment pays under a signed policy within its lines."""
    monkeypatch.setenv(SPEND_POLICY_ENV, "signed")
    agent_id = _payer(tmp_path)
    quote = _quote("100000")
    prepared = prepare_payment(
        str(tmp_path),
        agent_id,
        json.loads(quote.plaintext or ""),
        quote=quote,
        message_id=str(quote.id),
        policy_read=SIGNED,
    )
    assert prepared.auto_payable
