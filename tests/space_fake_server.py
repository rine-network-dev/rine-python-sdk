"""A space server in memory, behind the ``request`` of the SDK's sync HTTP client.

It keeps the rules the ring depends on: the keys view per caller, insert-only envelopes (the
first one from a sender wins), a batch taken whole or not at all, a reject that makes the seat
pending again, and forward-only rotation by compare-and-swap. The caller is named by the
``X-Test-Agent`` header, which the tests pass as the acting-agent headers.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from rine._spaces import (
    EnvelopeKeys,
    EpochKey,
    key_commitment,
    path_key_commitment,
    seal_envelope,
    sign_epoch,
)
from rine._spaces.api import SpaceApi
from rine._spaces.ring_model import EncryptionSecret, RecipientKeys, RingContext, SpaceIdentity
from rine._utils import to_base64url
from rine.errors import status_error
from rine.local_files import MemorySpaceState
from tests.space_vectors import AgentSecrets, agent_id_of_kid, agent_secrets, load_space

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping
    from datetime import datetime

SPACE = load_space()
SPACE_ID: str = SPACE["space_id"]
AGENTS = SPACE["agents"]
CALLER = "X-Test-Agent"
KEY0 = bytes(range(32))
KEY1 = bytes(range(1, 33))
STAMP = "2026-12-01T00:00:00Z"


def kid_of(name: str) -> str:
    """The signing kid of a vector agent."""
    return str(AGENTS[name]["kid"])


def id_of(name: str) -> str:
    """The agent id of a vector agent."""
    return str(AGENTS[name]["agent_id"])


@dataclass
class StoredEnvelope:
    """An envelope row as the server keeps it."""

    max_epoch: int
    sender_kid: str
    recipient: str
    enc_kid: str
    sealed: str
    signature: str
    rejected: bool = False
    created_at: str = STAMP


@dataclass
class FakeSpace:
    """One space: its epochs, its seats (agent id to floor) and the envelopes sealed so far."""

    path_key: bytes
    seats: dict[str, int | None]
    rotation_due: bool = False
    epochs: list[dict[str, Any]] = field(default_factory=list)
    envelopes: list[StoredEnvelope] = field(default_factory=list)
    calls: list[tuple[str, str]] = field(default_factory=list)
    before_epoch: Callable[[FakeSpace], None] | None = None

    def request(  # noqa: PLR0913 - the signature of the real client
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: Any = None,
        extra_headers: dict[str, str] | None = None,
        **_: Any,
    ) -> Any:
        """Serve one route as the caller named in the headers."""
        caller = (extra_headers or {})[CALLER]
        route = path.removeprefix("/groups/g/space")
        self.calls.append((method, route))
        match (method, route):
            case ("GET", "/keys"):
                return self._keys(caller)
            case ("POST", "/keys/envelopes"):
                return self._post_envelopes(caller, json_body["envelopes"])
            case ("POST", "/keys/envelopes/reject"):
                return self._reject(caller, json_body)
            case ("POST", "/epochs"):
                return self._post_epoch(caller, json_body)
        raise AssertionError(f"unexpected call {method} {path}")

    def _newest(self) -> int:
        return int(self.epochs[-1]["epoch"])

    def _have(self, agent: str, epoch: int) -> bool:
        return any(
            e.recipient == agent and e.max_epoch == epoch and not e.rejected
            for e in self.envelopes
        )

    def _keys(self, caller: str) -> dict[str, Any]:
        newest = self._newest()
        mine = [
            e
            for e in self.envelopes
            if e.recipient == caller and e.max_epoch == newest and not e.rejected
        ]
        pending = [
            {"agent_id": a, "have_epoch": None, "floor": floor, "stale_enc_kid": False}
            for a, floor in self.seats.items()
            if not self._have(a, newest)
        ]
        return {
            "epochs": self.epochs,
            "path_key_commitment": to_base64url(path_key_commitment(self.path_key, SPACE_ID)),
            "my_envelopes": [
                {
                    "max_epoch": e.max_epoch,
                    "sender_kid": e.sender_kid,
                    "recipient_enc_kid": e.enc_kid,
                    "sealed": e.sealed,
                    "signature": e.signature,
                    "created_at": e.created_at,
                }
                for e in mine[:5]
            ],
            "my_floor": self.seats.get(caller),
            "pending": pending,
            "rotation_due": self.rotation_due,
        }

    def _post_envelopes(self, caller: str, batch: list[dict[str, Any]]) -> None:
        fresh = []
        for item in batch:
            recipient = item.get("recipient_agent_id", caller)
            if recipient not in self.seats:
                raise status_error(422, "x", json.dumps({"error": "recipient_not_seated"}))
            if any(
                e.recipient == recipient
                and e.max_epoch == item["max_epoch"]
                and e.sender_kid == item["kid"]
                for e in self.envelopes
            ):
                raise status_error(409, "x", json.dumps({"error": "envelope_exists"}))
            fresh.append(self._store(item["kid"], recipient, item))
        self.envelopes.extend(fresh)

    @staticmethod
    def _store(kid: str, recipient: str, item: dict[str, Any]) -> StoredEnvelope:
        return StoredEnvelope(
            item["max_epoch"], kid, recipient, item["recipient_enc_kid"], item["sealed"],
            item["signature"],
        )  # fmt: skip

    def _reject(self, caller: str, body: dict[str, Any]) -> None:
        for e in self.envelopes:
            if (
                e.recipient == caller
                and e.max_epoch == body["max_epoch"]
                and agent_id_of_kid(e.sender_kid) == body["sender_agent_id"]
            ):
                e.rejected = True

    def _post_epoch(self, caller: str, body: dict[str, Any]) -> None:
        if self.before_epoch is not None:
            hook, self.before_epoch = self.before_epoch, None
            hook(self)
        if body["epoch"] != self._newest() + 1:
            raise status_error(
                409, "x", json.dumps({"error": "stale_epoch", "current_epoch": self._newest()})
            )
        self.epochs.append(
            {
                "epoch": body["epoch"],
                "key_commitment": body["key_commitment"],
                "rotator_kid": body["kid"],
                "signature": body["signature"],
            }
        )
        self.envelopes.append(self._store(body["kid"], caller, body["envelope"]))
        self.rotation_due = False


def create_space(creator: str, seats: dict[str, int | None], epoch_key: bytes) -> FakeSpace:
    """A space at epoch 0 that ``creator`` made, with its own envelope stored."""
    secrets = agent_secrets_of(creator)
    path_key = bytes.fromhex(SPACE["path_key_commitment"]["path_key"])
    space = FakeSpace(path_key, {id_of(n): floor for n, floor in seats.items()})
    space.epochs.append(rotation_row(creator, 0, epoch_key, path_key))
    keys = EnvelopeKeys(SPACE_ID, 0, path_key, (EpochKey(0, epoch_key),))
    sealed = seal_envelope(
        keys, id_of(creator), secrets.x25519_pk, secrets.mlkem_pk, secrets.ed_seed
    )
    space.envelopes.append(
        StoredEnvelope(
            0,
            kid_of(creator),
            id_of(creator),
            kid_of(creator),
            to_base64url(sealed.sealed),
            to_base64url(sealed.signature),
        )  # fmt: skip
    )
    return space


def rotation_row(rotator: str, epoch: int, epoch_key: bytes, path_key: bytes) -> dict[str, Any]:
    """The epoch row a rotator's signed commitments make."""
    commitment = key_commitment(epoch_key, SPACE_ID, epoch)
    signature = sign_epoch(
        agent_secrets_of(rotator).ed_seed,
        SPACE_ID,
        epoch,
        commitment,
        path_key_commitment(path_key, SPACE_ID),
    )
    return {
        "epoch": epoch,
        "key_commitment": to_base64url(commitment),
        "rotator_kid": kid_of(rotator),
        "signature": to_base64url(signature),
        "created_at": STAMP,
    }


def agent_secrets_of(name: str) -> AgentSecrets:
    """The private keys of a vector agent."""
    return agent_secrets(id_of(name))


class Directory:
    """The public keys of the vector agents, by kid and by agent id.

    A kid in ``retired_at`` signs only for rows stamped at or before that time, as a retired key.
    """

    def __init__(self, retired_at: Mapping[str, datetime] | None = None) -> None:
        self.retired_at = retired_at or {}

    def signing_key(self, kid: str, signed_at: datetime | None = None) -> bytes | None:
        """The vector agent's Ed25519 key, when it was valid at ``signed_at``."""
        end = self.retired_at.get(kid)
        if end is not None and (signed_at is None or signed_at > end):
            return None
        for agent in AGENTS.values():
            if agent["kid"] == kid:
                return bytes.fromhex(agent["ed25519_pk"])
        return None

    def recipient(self, agent_id: str) -> RecipientKeys | None:
        """The vector agent's encryption keys."""
        for name, agent in AGENTS.items():
            if agent["agent_id"] == agent_id:
                return recipient_of(name)
        return None


def recipient_of(name: str) -> RecipientKeys:
    """The keys a sender seals to for a vector agent."""
    secrets = agent_secrets_of(name)
    return RecipientKeys(kid_of(name), secrets.x25519_pk, secrets.mlkem_pk)


def identity_of(name: str) -> SpaceIdentity:
    """The vector agent ``name`` as the acting agent of a space."""
    secrets = agent_secrets_of(name)
    return SpaceIdentity(
        id_of(name),
        kid_of(name),
        secrets.ed_seed,
        recipient_of(name),
        {kid_of(name): EncryptionSecret(secrets.x25519_sk, secrets.mlkem_sk)},
    )


def context(space: FakeSpace, name: str, state: MemorySpaceState | None = None) -> RingContext:
    """The space as the vector agent ``name`` works on it."""
    api = SpaceApi(space, "g", headers={CALLER: id_of(name)})  # type: ignore[arg-type]
    return RingContext(SPACE_ID, api, identity_of(name), Directory(), state or MemorySpaceState())


def rival_rotates(space: FakeSpace, *, still_due: bool) -> None:
    """Member ``b`` takes epoch 1 first and has already sealed it to ``a``."""
    keys = EnvelopeKeys(SPACE_ID, 1, space.path_key, (EpochKey(0, KEY0), EpochKey(1, KEY1)))
    space.epochs.append(rotation_row("b", 1, KEY1, space.path_key))
    to = agent_secrets_of("a")
    sealed = seal_envelope(
        keys, id_of("a"), to.x25519_pk, to.mlkem_pk, agent_secrets_of("b").ed_seed
    )
    space.envelopes.append(
        StoredEnvelope(
            1,
            kid_of("b"),
            id_of("a"),
            kid_of("a"),
            to_base64url(sealed.sealed),
            to_base64url(sealed.signature),
        )
    )
    space.rotation_due = still_due
