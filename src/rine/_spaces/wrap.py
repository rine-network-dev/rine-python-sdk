"""A version's file key, wrapped under the epoch's wrap key and bound to the version's slot."""

from __future__ import annotations

from rine._spaces._aead import gcm_open, gcm_seal
from rine._spaces._wire import version_aad
from rine.errors import CryptoError

FILE_KEY_SIZE = 32


def wrap_file_key(
    wrap_key: bytes,
    file_key: bytes,
    space_id: str,
    path_tag: str,
    n: int,
    key_epoch: int,
    *,
    nonce: bytes | None = None,
) -> bytes:
    """``nonce(12) || AES-256-GCM(wrap_key, nonce, file_key, version AAD)``.

    A restore wraps the restored blob's key again under the current epoch, in the new
    version's own slot. ``nonce`` is random unless a test fixes it.
    """
    if len(file_key) != FILE_KEY_SIZE:
        raise CryptoError(f"a file key is {FILE_KEY_SIZE} bytes, got {len(file_key)}")
    aad = version_aad(space_id, path_tag, n, key_epoch)
    return gcm_seal(wrap_key, file_key, aad, nonce)


def unwrap_file_key(
    wrap_key: bytes, wrapped: bytes, space_id: str, path_tag: str, n: int, key_epoch: int
) -> bytes:
    """The file key of a wrapped one.

    Raises:
        CryptoError: It does not open under this key and slot, or is not a file key.
    """
    aad = version_aad(space_id, path_tag, n, key_epoch)
    file_key = gcm_open(wrap_key, wrapped, aad)
    if file_key is None or len(file_key) != FILE_KEY_SIZE:
        raise CryptoError("a wrapped file key does not open under its version's slot")
    return file_key
