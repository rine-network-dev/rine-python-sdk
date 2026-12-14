"""Space paths: normalization, the keyed path tag and the reader's binding check.

A path is NFC-normalised before any other check (not refused when it was not NFC), because the
tag must be the same for every input form of one path. The server only ever sees the tag.
"""

from __future__ import annotations

import unicodedata

from rine._spaces._wire import PATH_LABEL, SEP, hmac_sha256
from rine._spaces.errors import PathRefusal, SpaceMetaMismatchError, SpacePathError
from rine._utils import to_base64url
from rine.local_files.file_names import has_forbidden_character

PATH_MAX_BYTES = 1024
PATH_SEGMENT_MAX_BYTES = 255


def normalize_path(path: object) -> str:
    """The NFC form of a space path, or the typed refusal that names why it is not one.

    Raises:
        SpacePathError: ``path`` is not a string, is empty, holds a backslash or a refused
            character, has a slash at either end, is over 1024 bytes, or has an empty, ``.``
            or ``..`` segment or one over 255 bytes. The first rule that fails is reported.
    """
    if not isinstance(path, str):
        raise SpacePathError(PathRefusal.NOT_STRING)
    normalized = unicodedata.normalize("NFC", path)
    if not normalized:
        raise SpacePathError(PathRefusal.EMPTY)
    if "\\" in normalized:
        raise SpacePathError(PathRefusal.BACKSLASH)
    if has_forbidden_character(normalized):
        raise SpacePathError(PathRefusal.FORBIDDEN_CHARACTER)
    if normalized.startswith("/") or normalized.endswith("/"):
        raise SpacePathError(PathRefusal.EDGE_SLASH)
    if len(normalized.encode()) > PATH_MAX_BYTES:
        raise SpacePathError(PathRefusal.PATH_TOO_LONG)
    for segment in normalized.split("/"):
        if segment in ("", ".", ".."):
            raise SpacePathError(PathRefusal.BAD_SEGMENT)
        if len(segment.encode()) > PATH_SEGMENT_MAX_BYTES:
            raise SpacePathError(PathRefusal.SEGMENT_TOO_LONG)
    return normalized


def path_tag(path_key: bytes, path: str) -> str:
    """The tag the server keys an entry by: ``b64u(HMAC-SHA256(path_key, label || 0x00 || path))``.

    ``path`` must already be normalised (:func:`normalize_path`); ``path_key`` is the 32 random
    bytes the space's creator made and every envelope carries.
    """
    return to_base64url(hmac_sha256(path_key, PATH_LABEL, SEP, path.encode()))


def check_path_binding(path_key: bytes, entry_tag: str, meta_path: str) -> str:
    """The normalised ``meta_path`` when it hashes to ``entry_tag``, else a refusal.

    Every reader runs this on the decrypted path of a version: it stops a member from putting a
    second ``index.md`` under a random tag.

    Raises:
        SpaceMetaMismatchError: ``meta_path`` is not a valid path, or its tag is not ``entry_tag``.
    """
    try:
        normalized = normalize_path(meta_path)
    except SpacePathError as error:
        raise SpaceMetaMismatchError from error
    if path_tag(path_key, normalized) != entry_tag:
        raise SpaceMetaMismatchError
    return normalized
