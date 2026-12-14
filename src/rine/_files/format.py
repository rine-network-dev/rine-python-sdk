"""The stored layout of a ``rine.v1.blob`` object: padding and the 32-byte header.

Object = ``header || ct_0 || tag_0 || ... || ct_n-1 || tag_n-1``. The header carries the padded
length only, never the plaintext length, so a reader of the stored object learns no more than that.
"""

from __future__ import annotations

from rine._files.errors import BlobIntegrityError, BlobIntegrityStep

CHUNK_SIZE = 65536
CHUNK_LOG2 = 16
HEADER_LEN = 32
TAG_LEN = 16
MAGIC = b"RNB"
FORMAT_VERSION = 0x01

_SMALL_PAD_LIMIT = 1_048_576
_PADDED_LEN_AT = 8
_RESERVED_AFTER_LOG2 = slice(5, 8)
_RESERVED_TAIL = slice(16, 32)


def padded_length(plain_len: int) -> int:
    """The padded plaintext length for ``plain_len`` bytes.

    Up to 1 MiB the next multiple of 65536 (at least one chunk); above it the next multiple of
    ``2 ** (floor(log2(plain_len)) - 4)``.

    Raises:
        ValueError: ``plain_len`` is negative.
    """
    if plain_len < 0:
        raise ValueError("a plaintext length cannot be negative")
    if plain_len <= _SMALL_PAD_LIMIT:
        return max(1, -(-plain_len // CHUNK_SIZE)) * CHUNK_SIZE
    step = 1 << (plain_len.bit_length() - 1 - 4)
    return -(-plain_len // step) * step


def chunk_count(padded_len: int) -> int:
    """How many chunks a padded plaintext of ``padded_len`` bytes splits into."""
    return padded_len // CHUNK_SIZE


def cipher_size_for(plain_len: int) -> int:
    """The exact size of the stored object for ``plain_len`` bytes of plaintext."""
    padded = padded_length(plain_len)
    return HEADER_LEN + padded + TAG_LEN * chunk_count(padded)


def encode_header(padded_len: int) -> bytes:
    """The 32-byte header: magic, version, ``chunk_log2``, three reserved bytes, ``padded_len``."""
    header = bytearray(HEADER_LEN)
    header[0:3] = MAGIC
    header[3] = FORMAT_VERSION
    header[4] = CHUNK_LOG2
    header[_PADDED_LEN_AT : _PADDED_LEN_AT + 8] = padded_len.to_bytes(8, "big")
    return bytes(header)


def parse_header(header: bytes) -> int:
    """The ``padded_len`` a well-formed header carries.

    Raises:
        BlobIntegrityError: Step ``header``: the header is short, or its magic, version or
            ``chunk_log2`` is not ours, or a reserved byte is set.
    """
    if (
        len(header) != HEADER_LEN
        or header[0:3] != MAGIC
        or header[3] != FORMAT_VERSION
        or header[4] != CHUNK_LOG2
        or any(header[_RESERVED_AFTER_LOG2])
        or any(header[_RESERVED_TAIL])
    ):
        raise BlobIntegrityError(BlobIntegrityStep.HEADER)
    return int.from_bytes(header[_PADDED_LEN_AT : _PADDED_LEN_AT + 8], "big")
