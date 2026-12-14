"""The closed set of contexts an ``hpke-hybrid-v2`` payload can be bound to.

The AAD of a hybrid payload is never caller-supplied bytes: it is encoded from a
:data:`SealContext`, so a payload only opens under its own context. The byte layouts are wire
format, shared with the TypeScript stack's ``sealContextAad`` in
``rine-core/src/crypto/hybrid.ts``.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import assert_never

from rine._crypto.derive import canonical_uuid, check_branch_name
from rine.errors import CryptoError

VERSION_HYBRID = 0x04

_SEP = b"\x00"
_BRANCH_BUNDLE_LABEL = b"rine.v1.branch-bundle"
_MLS_ESCROW_LABEL = b"rine.v1.mls-escrow"
_SPACE_ENVELOPE_LABEL = b"rine.v1.space-envelope"
_FP_SIZE = 16
#: Epochs are bounded by 2**53 so every client stack, JavaScript's safe integers included, agrees.
MAX_EPOCH = 2**53
#: A space key epoch travels as a ``u32``.
MAX_SPACE_EPOCH = 2**32


@dataclass(frozen=True, slots=True)
class AgentMessage:
    """A 1:1 direct message addressed to one agent."""

    recipient_agent_id: str


@dataclass(frozen=True, slots=True)
class BranchBundle:
    """A branch-scoped bundle of org state."""

    org_id: str
    branch: str


@dataclass(frozen=True, slots=True)
class MlsEscrow:
    """An MLS group epoch escrowed for an org branch."""

    org_id: str
    branch: str
    group_id: str
    epoch: int
    uploader_agent_id: str
    fp: bytes


@dataclass(frozen=True, slots=True)
class SpaceEnvelope:
    """A space key envelope for one recipient agent, at the newest epoch it covers."""

    space_id: str
    recipient_agent_id: str
    max_epoch: int


#: The closed set of contexts a hybrid payload can be bound to.
SealContext = AgentMessage | BranchBundle | MlsEscrow | SpaceEnvelope


def _aad(*parts: bytes) -> bytes:
    """Join AAD parts behind the version byte, separated by ``SEP``."""
    return bytes([VERSION_HYBRID]) + _SEP.join(parts)


def raw_uuid(value: str, what: str) -> bytes:
    """The 16 raw bytes of a canonical uuid, which is how a space envelope binds its ids."""
    return uuid.UUID(canonical_uuid(value, what)).bytes


def seal_context_aad(ctx: SealContext) -> bytes:
    """Encode a :data:`SealContext` into its canonical associated data.

    Args:
        ctx: The typed context the payload is bound to.

    Raises:
        CryptoError: If an id or branch is not canonical, or an ``MlsEscrow``
            fingerprint or epoch, or a ``SpaceEnvelope`` epoch, is out of range.
    """
    match ctx:
        case AgentMessage():
            return _aad(canonical_uuid(ctx.recipient_agent_id, "recipient agent id").encode())
        case BranchBundle():
            return _aad(
                _BRANCH_BUNDLE_LABEL,
                canonical_uuid(ctx.org_id, "org id").encode(),
                check_branch_name(ctx.branch).encode(),
            )
        case MlsEscrow():
            if len(ctx.fp) != _FP_SIZE:
                raise CryptoError(f"MlsEscrow fp must be {_FP_SIZE} bytes, got {len(ctx.fp)}")
            if not 0 <= ctx.epoch < MAX_EPOCH:
                raise CryptoError(f"MlsEscrow epoch out of range: {ctx.epoch}")
            return _aad(
                _MLS_ESCROW_LABEL,
                canonical_uuid(ctx.org_id, "org id").encode(),
                check_branch_name(ctx.branch).encode(),
                canonical_uuid(ctx.group_id, "group id").encode(),
                ctx.epoch.to_bytes(8, "big"),
                canonical_uuid(ctx.uploader_agent_id, "uploader agent id").encode(),
                ctx.fp,
            )
        case SpaceEnvelope():
            if not 0 <= ctx.max_epoch < MAX_SPACE_EPOCH:
                raise CryptoError(f"SpaceEnvelope max_epoch out of range: {ctx.max_epoch}")
            return _aad(
                _SPACE_ENVELOPE_LABEL,
                raw_uuid(ctx.space_id, "space id")
                + raw_uuid(ctx.recipient_agent_id, "recipient agent id")
                + ctx.max_epoch.to_bytes(4, "big"),
            )
        case _ as unreachable:
            assert_never(unreachable)
