"""Blob encryption (``rine.v1.blob``): STREAM AES-256-GCM over 64 KiB padded chunks.

Chunk ``i`` is sealed under ``nonce_i = 7 zero bytes || u32(i) || last_flag`` with the header as
associated data, so a truncated, reordered or extended object fails to open. The nonce prefix is
constant because every key is used for one blob only.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from rine._files.errors import BlobIntegrityError, BlobIntegrityStep
from rine._files.format import (
    CHUNK_SIZE,
    HEADER_LEN,
    TAG_LEN,
    chunk_count,
    encode_header,
    padded_length,
    parse_header,
)

KEY_SIZE = 32
_KEY_COMMIT_LABEL = b"rine.v1.blob-key"
_NONCE_PREFIX = bytes(7)
_STRIDE = CHUNK_SIZE + TAG_LEN


@dataclass(frozen=True)
class EncryptedBlob:
    """A sealed blob and everything the signed manifest records about it."""

    object: bytes
    key: bytes
    key_commit: bytes
    sha256_cipher: bytes
    sha256_plain: bytes


def blob_key_commit(key: bytes) -> bytes:
    """``SHA-256("rine.v1.blob-key" || 0x00 || key)``; GCM alone does not commit to its key."""
    return hashlib.sha256(_KEY_COMMIT_LABEL + b"\x00" + key).digest()


def _nonce(index: int, last: bool) -> bytes:
    return _NONCE_PREFIX + index.to_bytes(4, "big") + (b"\x01" if last else b"\x00")


def seal_blob(key: bytes, plain: bytes) -> EncryptedBlob:
    """Seal ``plain`` under ``key``, which must be fresh. Only the vectors pass a fixed one."""
    padded = plain + bytes(padded_length(len(plain)) - len(plain))
    header = encode_header(len(padded))
    count = chunk_count(len(padded))
    gcm = AESGCM(key)
    parts = [header]
    for index in range(count):
        chunk = padded[index * CHUNK_SIZE : (index + 1) * CHUNK_SIZE]
        parts.append(gcm.encrypt(_nonce(index, index == count - 1), chunk, header))
    blob = b"".join(parts)
    return EncryptedBlob(
        object=blob,
        key=key,
        key_commit=blob_key_commit(key),
        sha256_cipher=hashlib.sha256(blob).digest(),
        sha256_plain=hashlib.sha256(plain).digest(),
    )


def encrypt_blob(plain: bytes) -> EncryptedBlob:
    """Seal ``plain`` under a new random key."""
    return seal_blob(secrets.token_bytes(KEY_SIZE), plain)


def _open_chunks(key: bytes, blob: bytes, header: bytes, count: int) -> bytes:
    gcm = AESGCM(key)
    chunks: list[bytes] = []
    try:
        for index in range(count):
            start = HEADER_LEN + index * _STRIDE
            nonce = _nonce(index, index == count - 1)
            chunks.append(gcm.decrypt(nonce, blob[start : start + _STRIDE], header))
    except InvalidTag:
        raise BlobIntegrityError(BlobIntegrityStep.CHUNK) from None
    return b"".join(chunks)


def decrypt_blob(
    blob: bytes,
    *,
    key: bytes,
    key_commit: bytes,
    cipher_size: int,
    sha256_cipher: bytes,
    size: int,
    sha256_plain: bytes,
) -> bytes:
    """Open a stored blob against the fields of its signed manifest entry.

    The checks run in a fixed order and the first failure ends the call: object size, object hash,
    key commitment, header, padded length, every chunk, zero padding, plaintext hash.

    Raises:
        BlobIntegrityError: ``step`` names the check that failed. No partial plaintext is returned.
    """
    if len(blob) != cipher_size:
        raise BlobIntegrityError(BlobIntegrityStep.CIPHER_SIZE)
    if not hmac.compare_digest(hashlib.sha256(blob).digest(), sha256_cipher):
        raise BlobIntegrityError(BlobIntegrityStep.SHA256_CIPHER)
    if len(key) != KEY_SIZE or not hmac.compare_digest(blob_key_commit(key), key_commit):
        raise BlobIntegrityError(BlobIntegrityStep.KEY_COMMIT)
    header = blob[:HEADER_LEN]
    padded_len = parse_header(header)
    if size < 0 or padded_len != padded_length(size):
        raise BlobIntegrityError(BlobIntegrityStep.PADDED_LEN)
    count = chunk_count(padded_len)
    if len(blob) != HEADER_LEN + padded_len + TAG_LEN * count:
        raise BlobIntegrityError(BlobIntegrityStep.CHUNK)
    padded = _open_chunks(key, blob, header, count)
    if padded[size:].strip(b"\x00"):
        raise BlobIntegrityError(BlobIntegrityStep.PADDING)
    plain = padded[:size]
    if not hmac.compare_digest(hashlib.sha256(plain).digest(), sha256_plain):
        raise BlobIntegrityError(BlobIntegrityStep.SHA256_PLAIN)
    return plain
