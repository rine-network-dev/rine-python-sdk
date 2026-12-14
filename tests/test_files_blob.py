"""Blob format and crypto: the shared vectors (``tests/vectors/files/blob.json``, ``padding.json``)."""

from __future__ import annotations

import hashlib

import pytest

from rine._files.crypto import decrypt_blob, encrypt_blob, seal_blob
from rine._files.errors import BlobIntegrityError, BlobIntegrityStep
from rine._files.format import (
    CHUNK_LOG2,
    CHUNK_SIZE,
    FORMAT_VERSION,
    HEADER_LEN,
    MAGIC,
    TAG_LEN,
    chunk_count,
    cipher_size_for,
    padded_length,
)
from rine._utils import from_base64url
from tests.files_vectors_support import det_bytes, load_vector

BLOB = load_vector("blob.json")
PADDING = load_vector("padding.json")
POSITIVES = {entry["id"]: entry for entry in BLOB["positives"]}


def test_constants_match_the_vectors():
    constants = BLOB["constants"]
    assert constants["magic_hex"] == MAGIC.hex()
    assert constants["format_version"] == FORMAT_VERSION
    assert constants["chunk_log2"] == CHUNK_LOG2
    assert constants["chunk_size"] == CHUNK_SIZE
    assert constants["header_len"] == HEADER_LEN
    assert constants["tag_len"] == TAG_LEN
    assert constants["steps"] == [step.value for step in BlobIntegrityStep]


@pytest.mark.parametrize("case", PADDING["cases"], ids=lambda case: str(case["size"]))
def test_padding_matches_the_vector(case):
    assert padded_length(case["size"]) == case["padded_len"]
    assert cipher_size_for(case["size"]) == case["cipher_size"]


@pytest.mark.parametrize("entry", BLOB["positives"], ids=lambda entry: entry["id"])
def test_sealing_the_seeded_plaintext_regenerates_the_vector(entry):
    spec = entry["plaintext"]
    plain = det_bytes(spec["label"], spec["size"])
    blob = seal_blob(bytes.fromhex(entry["key"]), plain)
    assert blob.key_commit.hex() == entry["key_commit"]
    assert blob.object[:HEADER_LEN].hex() == entry["header"]
    assert padded_length(spec["size"]) == entry["padded_len"]
    assert chunk_count(entry["padded_len"]) == entry["chunk_count"]
    assert len(blob.object) == entry["cipher_size"]
    assert blob.sha256_plain.hex() == entry["sha256_plain"]
    assert blob.sha256_cipher.hex() == entry["sha256_cipher"]
    stride = CHUNK_SIZE + TAG_LEN
    tags = [
        blob.object[HEADER_LEN + (i + 1) * stride - TAG_LEN : HEADER_LEN + (i + 1) * stride].hex()
        for i in range(entry["chunk_count"])
    ]
    assert tags == entry["chunk_tags"]
    if "object" in entry:
        assert blob.object.hex() == entry["object"]


@pytest.mark.parametrize("entry", BLOB["positives"], ids=lambda entry: entry["id"])
def test_the_seeded_blob_opens_to_its_plaintext(entry):
    spec = entry["plaintext"]
    plain = det_bytes(spec["label"], spec["size"])
    blob = seal_blob(bytes.fromhex(entry["key"]), plain)
    opened = decrypt_blob(
        blob.object,
        key=blob.key,
        key_commit=blob.key_commit,
        cipher_size=entry["cipher_size"],
        sha256_cipher=blob.sha256_cipher,
        size=spec["size"],
        sha256_plain=blob.sha256_plain,
    )
    assert opened == plain


def test_every_negative_object_is_keyed_by_its_hash():
    for digest, hex_bytes in BLOB["objects"].items():
        assert hashlib.sha256(bytes.fromhex(hex_bytes)).hexdigest() == digest


@pytest.mark.parametrize("case", BLOB["negatives"], ids=lambda case: case["id"])
def test_a_negative_object_fails_at_the_pinned_step(case):
    manifest = case["manifest"]
    blob = bytes.fromhex(BLOB["objects"][case["object"]])
    with pytest.raises(BlobIntegrityError) as caught:
        decrypt_blob(
            blob,
            key=from_base64url(manifest["key"]),
            key_commit=from_base64url(manifest["key_commit"]),
            cipher_size=manifest["cipher_size"],
            sha256_cipher=from_base64url(manifest["sha256_cipher"]),
            size=manifest["size"],
            sha256_plain=from_base64url(manifest["sha256_plain"]),
        )
    assert caught.value.step == case["expect_step"]
    assert caught.value.code == "blob_integrity"


def test_encrypt_blob_round_trips_under_a_fresh_key():
    plain = b"attached text\n"
    first, second = encrypt_blob(plain), encrypt_blob(plain)
    assert first.key != second.key
    opened = decrypt_blob(
        first.object,
        key=first.key,
        key_commit=first.key_commit,
        cipher_size=len(first.object),
        sha256_cipher=first.sha256_cipher,
        size=len(plain),
        sha256_plain=first.sha256_plain,
    )
    assert opened == plain


def test_a_key_of_the_wrong_length_fails_the_commitment_not_the_cipher():
    sealed = encrypt_blob(b"x")
    with pytest.raises(BlobIntegrityError) as caught:
        decrypt_blob(
            sealed.object,
            key=sealed.key[:16],
            key_commit=sealed.key_commit,
            cipher_size=len(sealed.object),
            sha256_cipher=sealed.sha256_cipher,
            size=1,
            sha256_plain=sealed.sha256_plain,
        )
    assert caught.value.step is BlobIntegrityStep.KEY_COMMIT
