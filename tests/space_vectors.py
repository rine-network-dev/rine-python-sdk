"""Loads ``tests/vectors/files/space.json`` and the agent keys its signatures and envelopes use.

The vectors name their agents by id; the keys behind those ids live in the org-root fixture
``rine-core`` owns, so they are read there and never restated.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from rine._crypto import _mlkem
from rine._spaces import VersionRow, VersionState
from tests.test_crypto.kat import load_kat

VECTOR_FILE = Path(__file__).resolve().parents[2] / "tests" / "vectors" / "files" / "space.json"

#: The vectors write the state a server calls ``live`` as ``active``.
_VECTOR_STATES = {"active": VersionState.LIVE.value}


@dataclass(frozen=True)
class AgentSecrets:
    """The private keys of one agent generation."""

    agent_id: str
    ed_seed: bytes
    x25519_sk: bytes
    x25519_pk: bytes
    mlkem_pk: bytes
    mlkem_sk: bytes


def load_space() -> dict[str, Any]:
    """The parsed space vectors."""
    return json.loads(VECTOR_FILE.read_text())  # type: ignore[no-any-return]


def load_manifest() -> dict[str, Any]:
    """The parsed attachments manifest vectors."""
    return json.loads((VECTOR_FILE.parent / "manifest.json").read_text())  # type: ignore[no-any-return]


def agent_secrets(agent_id: str) -> AgentSecrets:
    """The keys of generation 0 of ``agent_id``, from the org-root fixture."""
    for root in load_kat()["roots"]["roots"]:
        for agent in root["agents"]:
            if agent["id"] != agent_id:
                continue
            gen = agent["gens"][0]
            x25519_sk = bytes.fromhex(gen["x25519"]["sk"])
            mlkem_pk, mlkem_sk = _mlkem.key_pair_from_seed(
                bytes.fromhex(gen["ml_kem_768"]["seed"])
            )
            return AgentSecrets(
                agent_id=agent_id,
                ed_seed=bytes.fromhex(gen["ed25519"]["seed"]),
                x25519_sk=x25519_sk,
                x25519_pk=X25519PrivateKey.from_private_bytes(x25519_sk)
                .public_key()
                .public_bytes_raw(),
                mlkem_pk=mlkem_pk,
                mlkem_sk=mlkem_sk,
            )
    raise KeyError(agent_id)


def agent_id_of_kid(kid: str) -> str:
    """``rine:<agent id>#<gen>`` to the agent id."""
    return kid.removeprefix("rine:").split("#")[0]


def public_keys(space: dict[str, Any], *, without: tuple[str, ...] = ()) -> dict[str, bytes]:
    """Every vector agent's Ed25519 public key by kid, leaving out the kids in ``without``."""
    return {
        agent["kid"]: bytes.fromhex(agent["ed25519_pk"])
        for agent in space["agents"].values()
        if agent["kid"] not in without
    }


def row_of(wire: dict[str, Any]) -> VersionRow:
    """A vector row as a :class:`VersionRow`."""
    return VersionRow.from_wire(
        {**wire, "state": _VECTOR_STATES.get(wire["state"], wire["state"])}
    )
