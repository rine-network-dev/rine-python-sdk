"""High-level payer/payee flow helpers.

Ties the wallet, spend policy, signer, and message builders together so a caller
does the minimum:

- **Payer:** :func:`prepare_payment` — load wallet + policy + today's spend from
  disk, select an acceptable requirement, sign, seal the message, and **reserve
  the spend** as the final local act. The reservation is fail-closed: the daily
  budget is debited at signing, before the caller transmits, and the debit is
  permanent (no refund path). A crash or a failed send leaves the budget spent
  until UTC midnight; retrying the same message needs ``force=True``.
- **Payee:** quote with :func:`rine.x402.messages.build_payment_required`, verify
  and settle via :class:`rine.x402.facilitator.FacilitatorClient`, then wrap the
  settlement with :func:`rine.x402.messages.receipt_from_settlement`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from rine._crypto.wallet import load_wallet_key
from rine.x402.assets import requirement_canonical_amount
from rine.x402.errors import X402Error, X402ErrorCode
from rine.x402.journal import read_daily_spent, reserve_spend
from rine.x402.messages import X402Message, parse_x402_payload, payment_message
from rine.x402.pay import build_payment_payload, select_requirement
from rine.x402.policy import is_auto_payable
from rine.x402.policy_trust import (
    SPEND_POLICY_ENV,
    PayConfirm,
    PolicyRead,
    payment_confirm_reason,
    spend_policy_mode_from_env,
)
from rine.x402.sender_guard import require_payable

if TYPE_CHECKING:
    from rine.types import DecryptedMessage
    from rine.x402.types import PaymentRequired, PaymentRequirements


@dataclass
class PreparedPayment:
    """The result of :func:`prepare_payment` — signed message + accounting facts.

    ``auto_payable`` reflects the policy's ``autoPayThreshold``: a caller honouring
    ``--auto-pay`` sends without a human prompt only when this is ``True``.
    """

    message: X402Message
    requirement: PaymentRequirements
    canonical_amount: int
    auto_payable: bool


def _require_bound_to_quote(
    quote: DecryptedMessage, payment_required: PaymentRequired, message_id: str | None
) -> None:
    """Refuse unless ``payment_required`` and ``message_id`` come from ``quote`` itself.

    The sender gate vouches for ``quote``'s body only, so a requirement or a quote
    reference taken from anywhere else would be signed under the authority of a
    quote that never said it.
    """
    if message_id is not None and message_id != str(quote.id):
        raise X402Error(
            X402ErrorCode.REQUIREMENT_MISMATCH,
            f"message_id {message_id} is not the quote {quote.id} being paid",
        )
    if quote.plaintext is None or parse_x402_payload(quote.plaintext) != payment_required:
        raise X402Error(
            X402ErrorCode.REQUIREMENT_MISMATCH,
            f"The payment requirement is not the one carried by quote {quote.id}",
        )


#: Each :class:`PayConfirm` reason as a sentence a person reads. The twin of rine-core's
#: ``PAY_CONFIRM_WHY``, word for word.
PAY_CONFIRM_WHY: dict[PayConfirm, str] = {
    PayConfirm.UNTRUSTED: (
        "the spend policy on disk cannot be trusted, because it changed after the org signed "
        "it, it was signed for another agent, or it is unsigned while "
        f"{SPEND_POLICY_ENV}=signed asks for a signed one"
    ),
    PayConfirm.ABOVE_AUTO_PAY: (
        "the signed spend policy does not let this quote pay without asking"
    ),
    PayConfirm.REPAY: "the signed spend policy does not allow paying a quote a second time",
}


def _require_no_person_needed(
    read: PolicyRead, requirement: PaymentRequirements, *, force: bool
) -> None:
    """Refuse a payment the spend policy says a person must approve: nobody is asked here."""
    reason = payment_confirm_reason(read, requirement, spend_policy_mode_from_env(), repay=force)
    if reason is None:
        return
    raise X402Error(
        X402ErrorCode.POLICY_UNTRUSTED
        if reason is PayConfirm.UNTRUSTED
        else X402ErrorCode.NEEDS_CONFIRMATION,
        "A person must approve this payment and nobody is here to ask: "
        f"{PAY_CONFIRM_WHY[reason]}.",
        {"reason": reason.value},
    )


def prepare_payment(
    config_dir: str,
    agent_id: str,
    payment_required: PaymentRequired,
    *,
    quote: DecryptedMessage,
    message_id: str | None = None,
    force: bool = False,
    now: int | None = None,
    nonce: bytes | None = None,
    add_marker: bool = True,
    policy_read: PolicyRead,
) -> PreparedPayment:
    """Payer: select + sign a payment and reserve its spend (fail-closed).

    Takes the agent's checked spend policy (``policy_read``; a missing policy is
    deny-by-default), loads the wallet key and today's spend from disk, selects an
    acceptable requirement, signs, and seals the ``rine.v1.x402_payment`` message. As its
    FINAL local act it calls :func:`rine.x402.policy.reserve_spend`, which re-enforces
    policy and debits the daily journal atomically under a cross-process lock — so the
    budget is reserved at signing, before transmit, and the debit stands regardless of
    send outcome.

    ``quote`` is the received ``payment_required`` message ``payment_required`` was
    parsed from. It is refused unless its sender is ``verified``
    (:func:`rine.x402.sender_guard.require_payable`), before the wallet or the policy
    is touched, with ``inauthentic-sender`` for a quote its sender did not sign and the
    retryable ``sender-unverifiable`` when the check could not run: a hostile server can
    forge a quote under any agent while that agent's key cannot be read, and the payer
    would sign to its ``payTo``.

    ``message_id`` (the received ``payment_required`` message id) makes the debit
    idempotent per day: a second prepare for the same id raises ``already-paid``
    unless ``force=True``. It is ALSO stamped into the signed payload's
    ``extensions[X402_QUOTE_REF_KEY]`` so the payee can bind this payment to
    the ONE quote it answers; omitting it leaves the payment unbound and the payee
    then requires explicit expected terms to settle (fail closed). Raises
    :class:`rine.x402.errors.X402Error` if no
    requirement satisfies the policy, if the lock is contended (``wallet-busy``),
    or on a replay (``already-paid``).

    ``policy_read`` is the agent's policy as
    :func:`rine.x402.policy_trust.load_policy_with_trust` (or its async twin) judged it, so
    the signature is checked before a cent is spent. An untrusted policy is always refused
    with ``policy-untrusted``; under ``RINE_SPEND_POLICY=signed`` a quote above the signed
    auto-pay line, or a ``force`` re-pay the signed policy does not allow, is refused with
    ``needs-confirmation``: this flow has no one to ask.

    ``add_marker`` threads through to the built message so this high-level flow
    can emit a fully-sealed ``rine.v1.x402_payment`` (no cleartext status marker),
    matching the payer control the TS SDK's ``fulfill``/``sendReceipt`` expose.
    """
    require_payable(quote)
    _require_bound_to_quote(quote, payment_required, message_id)
    policy = policy_read.policy
    daily_spent = read_daily_spent(config_dir, agent_id, now)
    requirement = select_requirement(payment_required, policy, daily_spent)
    _require_no_person_needed(policy_read, requirement, force=force)
    wallet_key = load_wallet_key(config_dir, agent_id)
    payload = build_payment_payload(
        payment_required,
        requirement,
        wallet_key,
        now=now,
        nonce=nonce,
        quote_message_id=message_id,
    )
    message = payment_message(payload, add_marker=add_marker)
    auto_payable = policy is not None and is_auto_payable(policy, requirement)
    # Reserve LAST — the message is already signed and sealed; this is the final
    # local act before the caller transmits (fail-closed: the debit is permanent).
    reserve_spend(
        config_dir,
        agent_id,
        policy,
        requirement,
        message_id=message_id,
        force=force,
        now_seconds=now,
    )
    return PreparedPayment(
        message=message,
        requirement=requirement,
        canonical_amount=requirement_canonical_amount(requirement),
        auto_payable=auto_payable,
    )
