"""What a key envelope carries: the keys, and the exact JSON body they are sealed as.

The reader takes the decrypted bytes strictly. Whoever sealed them signed the envelope, so a
body that is not the one shape below is refused whatever its sender claims, with no coercion:
no string or float epoch, no key of another length, no extra or missing member.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from rine._crypto.seal_context import MAX_SPACE_EPOCH
from rine._utils import compact_json, decode_base64url_32, loads_exact, to_base64url

_BODY_MEMBERS = frozenset({"space_id", "max_epoch", "path_key", "epochs"})
_EPOCH_MEMBERS = frozenset({"epoch", "key"})


@dataclass(frozen=True, slots=True)
class EpochKey:
    """One epoch's key as an envelope carries it."""

    epoch: int
    key: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class EnvelopeKeys:
    """What an envelope hands its recipient."""

    space_id: str
    max_epoch: int
    path_key: bytes = field(repr=False)
    epochs: tuple[EpochKey, ...]


def envelope_body(keys: EnvelopeKeys) -> bytes:
    """The compact JSON a sender seals."""
    return compact_json(
        {
            "space_id": keys.space_id,
            "max_epoch": keys.max_epoch,
            "path_key": to_base64url(keys.path_key),
            "epochs": [{"epoch": e.epoch, "key": to_base64url(e.key)} for e in keys.epochs],
        }
    )


def _epoch_number(value: object) -> int:
    if type(value) is not int or not 0 <= value < MAX_SPACE_EPOCH:
        raise ValueError("an epoch is not an integer in 0..2^32-1")
    return value


def _key(value: object) -> bytes:
    raw = decode_base64url_32(value)
    if raw is None:
        raise ValueError("a key is not canonical base64url of 32 bytes")
    return raw


def _members(value: Any, expected: frozenset[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or value.keys() != expected:
        raise ValueError("an envelope object does not have exactly its members")
    return value


def parse_envelope_body(plain: bytes, space_id: str) -> EnvelopeKeys:
    """The keys in a decrypted envelope body, or a refusal.

    Raises:
        ValueError: The bytes are not strict UTF-8 JSON in exactly the shape of
            :func:`envelope_body`, or name a space other than ``space_id``.
    """
    body = _members(loads_exact(plain), _BODY_MEMBERS)
    if body["space_id"] != space_id or not isinstance(body["epochs"], list):
        raise ValueError("the body is for another space, or epochs is not a list")
    if not body["epochs"]:
        raise ValueError("an envelope carries at least one epoch")
    epochs = tuple(
        EpochKey(_epoch_number(e["epoch"]), _key(e["key"]))
        for e in (_members(entry, _EPOCH_MEMBERS) for entry in body["epochs"])
    )
    return EnvelopeKeys(space_id, _epoch_number(body["max_epoch"]), _key(body["path_key"]), epochs)
