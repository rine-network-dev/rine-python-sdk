"""Version signatures, sealed metadata, key wrapping and listing verification, vs the vectors."""

from __future__ import annotations

import json
from typing import Any

import pytest

from rine._spaces import (
    FileMeta,
    ListingAlarm,
    SpaceMetaMismatchError,
    Tombstone,
    VersionRow,
    VersionStatus,
    next_link,
    open_meta,
    seal_meta,
    sign_version,
    unwrap_file_key,
    verify_listing,
    version_signing_input,
    wrap_file_key,
)
from rine._spaces._wire import version_aad
from rine._utils import from_base64url
from rine.local_files.space_state import HighWater
from tests.space_vectors import agent_id_of_kid, agent_secrets, load_space, public_keys, row_of

_SPACE = load_space()
_SPACE_ID = _SPACE["space_id"]
_CHAIN = _SPACE["chain"]
_EPOCHS = {e["epoch"]: e for e in _SPACE["epochs"]}
_VERSIONS = [*_CHAIN["versions"], *_CHAIN["bad_head"]["versions"]]


def _meta_of(version: dict[str, Any]) -> FileMeta | Tombstone:
    body = json.loads(version["meta_json"])
    if body.get("deleted"):
        return Tombstone(path=body["path"], note=body.get("note"))
    return FileMeta(
        path=body["path"],
        name=body["name"],
        media_type=body["media_type"],
        size=body["size"],
        sha256_plain=from_base64url(body["sha256_plain"]),
        note=body.get("note"),
    )


def _ids(version: dict[str, Any]) -> str:
    return f"n{version['n']}_{version['kind']}"


@pytest.mark.parametrize("version", _VERSIONS, ids=_ids)
class TestVersion:
    def test_version_aad_when_built_for_the_slot_matches_the_vector(
        self, version: dict[str, Any]
    ) -> None:
        row = row_of(version["row"])
        aad = version_aad(_SPACE_ID, row.path_tag, row.n, row.key_epoch)
        assert aad.hex() == version["version_aad"]

    def test_seal_meta_when_given_the_vector_nonce_returns_the_vector_enc_meta(
        self, version: dict[str, Any]
    ) -> None:
        row = row_of(version["row"])
        meta_key = bytes.fromhex(_EPOCHS[row.key_epoch]["meta_key"])
        sealed = seal_meta(
            meta_key,
            _meta_of(version),
            _SPACE_ID,
            row.path_tag,
            row.n,
            row.key_epoch,
            nonce=bytes.fromhex(version["meta_nonce"]),
        )
        assert sealed == row.enc_meta
        assert open_meta(meta_key, sealed, _SPACE_ID, row.path_tag, row.n, row.key_epoch) == (
            _meta_of(version)
        )

    def test_wrap_file_key_when_given_the_vector_nonce_returns_the_vector_wrapped_key(
        self, version: dict[str, Any]
    ) -> None:
        row = row_of(version["row"])
        wrap_key = bytes.fromhex(_EPOCHS[row.key_epoch]["wrap_key"])
        if version["file_key"] is None:
            assert row.wrapped_file_key is None
            return
        file_key = bytes.fromhex(version["file_key"])
        wrapped = wrap_file_key(
            wrap_key,
            file_key,
            _SPACE_ID,
            row.path_tag,
            row.n,
            row.key_epoch,
            nonce=bytes.fromhex(version["wrap_nonce"]),
        )
        assert wrapped == row.wrapped_file_key
        assert unwrap_file_key(
            wrap_key, wrapped, _SPACE_ID, row.path_tag, row.n, row.key_epoch
        ) == (file_key)

    def test_sign_version_when_signed_by_the_author_returns_the_vector_signature_and_hash(
        self, version: dict[str, Any]
    ) -> None:
        row = row_of(version["row"])
        assert version_signing_input(_SPACE_ID, row.content).hex() == version["signing_input"]
        author = agent_secrets(agent_id_of_kid(row.author_kid))
        signed = sign_version(author.ed_seed, _SPACE_ID, row.content)
        assert signed.signature == row.signature
        assert signed.version_hash == row.version_hash


def test_open_meta_when_opened_in_another_slot_is_refused() -> None:
    version = _CHAIN["versions"][0]
    row = row_of(version["row"])
    meta_key = bytes.fromhex(_EPOCHS[row.key_epoch]["meta_key"])
    with pytest.raises(SpaceMetaMismatchError):
        open_meta(meta_key, row.enc_meta or b"", _SPACE_ID, row.path_tag, row.n + 1, row.key_epoch)


_READER = _SPACE["meta_reader"]


@pytest.mark.parametrize("case", _READER["cases"], ids=lambda case: case["id"])
def test_open_meta_when_read_gives_the_vector_verdict(case: dict[str, Any]) -> None:
    slot = _READER["slot"]
    meta_key = bytes.fromhex(_EPOCHS[slot["key_epoch"]]["meta_key"])
    enc_meta = bytes.fromhex(case["enc_meta"])
    args = (meta_key, enc_meta, _SPACE_ID, slot["path_tag"], slot["n"], slot["key_epoch"])
    if case["expect"] == "accept":
        assert open_meta(*args).path == json.loads(case["meta_json"])["path"]
        return
    with pytest.raises(SpaceMetaMismatchError):
        open_meta(*args)


def _mark(wire: dict[str, Any] | None) -> HighWater | None:
    return None if wire is None else HighWater(n=wire["n"], version_hash=wire["version_hash"])


@pytest.mark.parametrize("listing", _CHAIN["listings"], ids=lambda listing: listing["id"])
def test_verify_listing_when_checked_gives_the_vector_verdict(listing: dict[str, Any]) -> None:
    keys = public_keys(_SPACE, without=tuple(listing["unknown_kids"]))
    verdict = verify_listing(
        _SPACE_ID,
        _CHAIN["entry"]["path_tag"],
        [row_of(wire) for wire in listing["rows"]],
        lambda kid, _row: keys.get(kid),
        _mark(listing["high_water"]),
        [mark for wire in listing["notices"] if (mark := _mark(wire))],
    )
    expected = listing["expect"]
    assert verdict.alarm == (ListingAlarm(expected["alarm"]) if expected["alarm"] else None)
    assert verdict.current_n == expected["current_n"]
    if expected["statuses"] is None:
        assert verdict.rows is None
    else:
        assert verdict.rows is not None
        assert [(v.n, v.status) for v in verdict.rows] == [
            (s["n"], VersionStatus(s["status"])) for s in expected["statuses"]
        ]


def test_verify_listing_when_a_key_covers_only_early_rows_leaves_the_later_unverified() -> None:
    listing = next(entry for entry in _CHAIN["listings"] if entry["id"] == "all_five_verified")
    keys = public_keys(_SPACE, without=())
    rows = [row_of(wire) for wire in listing["rows"][:2]]
    asked: list[int] = []

    def valid_before_row_two(kid: str, row: VersionRow) -> bytes | None:
        asked.append(row.n)
        return keys.get(kid) if row.n < 2 else None

    verdict = verify_listing(_SPACE_ID, _CHAIN["entry"]["path_tag"], rows, valid_before_row_two)

    assert [(v.n, v.status) for v in verdict.rows or ()] == [
        (1, VersionStatus.VERIFIED),
        (2, VersionStatus.UNVERIFIED),
    ]
    assert verdict.current_n == 1
    assert asked == [1, 2]


def test_next_link_when_the_head_is_forged_chains_from_the_forged_row() -> None:
    listing = next(
        entry for entry in _CHAIN["listings"] if entry["id"] == "signature_by_wrong_key"
    )
    rows = [row_of(wire) for wire in listing["rows"]]
    forged = row_of(_CHAIN["bad_head"]["forged_row"])
    link = next_link(rows)
    assert (link.n, link.prev_version_hash) == (forged.n + 1, forged.version_hash)
    for version in _CHAIN["bad_head"]["versions"]:
        row = row_of(version["row"])
        assert (row.n, row.prev_version_hash) == (link.n, link.prev_version_hash)


def test_next_link_when_the_entry_has_no_versions_starts_the_chain() -> None:
    link = next_link([])
    assert (link.n, link.prev_version_hash) == (1, None)
