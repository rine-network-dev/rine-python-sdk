"""The manifest refusal vocabulary, in a module with no ``rine.errors`` dependency.

Public types (``MalformedAttachments``) carry it, and ``rine.errors`` is imported before them.
"""

from __future__ import annotations

from enum import StrEnum


class ManifestRefusal(StrEnum):
    """The first failing manifest check, in the order the checks run."""

    BAD_COUNT = "bad_count"
    TOO_MANY_ATTACHMENTS = "too_many_attachments"
    NOT_OBJECT = "not_object"
    BAD_KIND = "bad_kind"
    BAD_NAME = "bad_name"
    BAD_MEDIA_TYPE = "bad_media_type"
    BAD_SIZE = "bad_size"
    BAD_SHA256_PLAIN = "bad_sha256_plain"
    BAD_REPLACES = "bad_replaces"
    INLINE_TEXT_MISSING = "inline_text_missing"
    FORBIDDEN_CHARACTER = "forbidden_character"
    INLINE_SIZE_MISMATCH = "inline_size_mismatch"
    INLINE_HASH_MISMATCH = "inline_hash_mismatch"
    BLOB_HAS_TEXT = "blob_has_text"
    BAD_ALG = "bad_alg"
    BAD_BLOB_ID = "bad_blob_id"
    BAD_KEY = "bad_key"
    BAD_KEY_COMMIT = "bad_key_commit"
    BAD_SHA256_CIPHER = "bad_sha256_cipher"
    CIPHER_SIZE_INCONSISTENT = "cipher_size_inconsistent"
