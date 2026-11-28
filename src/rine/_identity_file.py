"""``<config dir>/identity.json``: where a config dir was made, and the owner-dir hint.

The twin of ``rine-core/src/identity-file.ts``, read-only here. The file holds paths and
a handle, never a key.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

from rine._owned_file import OwnedFileError, SymlinkPolicy, read_owned_json
from rine.errors import ConfigError

IDENTITY_FILE = "identity.json"
#: The longest ``identity.json`` that is read; a larger one is refused unread.
MAX_IDENTITY_BYTES = 64 * 1024


@dataclass(frozen=True, slots=True)
class IdentityFile:
    """What ``identity.json`` records."""

    #: The dir's real path when created or adopted (informational: a copy no longer matches).
    home: str
    created_at: str
    #: The owner dir holding this identity's org root (a path, never a secret).
    owner_dir: str | None = None
    handle: str | None = None


class IdentityFileError(ConfigError):
    """An ``identity.json`` that is present but not one this code wrote.

    ``unreadable`` is true when the OS refused this user access to it, rather than its being
    the wrong shape.
    """

    def __init__(self, path: str, reason: str, *, unreadable: bool = False) -> None:
        super().__init__(f"Unreadable {path}: {reason}")
        self.unreadable = unreadable


def _optional_text(path: str, body: dict[str, Any], key: str, *, absolute: bool) -> str | None:
    """``body[key]`` when present, which must be a string (an absolute path when asked)."""
    if key not in body:
        return None
    value = body[key]
    if not isinstance(value, str):
        raise IdentityFileError(path, f"{key} must be a string")
    if absolute and not os.path.isabs(value):
        raise IdentityFileError(path, f"{key} must be an absolute path")
    return value


def _parse(path: str, body: Any) -> IdentityFile:
    if not isinstance(body, dict):
        raise IdentityFileError(path, "not a JSON object")
    home = body.get("home")
    if not isinstance(home, str) or not os.path.isabs(home):
        raise IdentityFileError(path, "home must be an absolute path")
    created_at = body.get("created_at")
    if not isinstance(created_at, str):
        raise IdentityFileError(path, "created_at must be a string")
    return IdentityFile(
        home=home,
        created_at=created_at,
        owner_dir=_optional_text(path, body, "owner_dir", absolute=True),
        handle=_optional_text(path, body, "handle", absolute=False),
    )


def _read_identity_at(config_dir: str, links: SymlinkPolicy) -> IdentityFile | None:
    path = os.path.join(config_dir, IDENTITY_FILE)
    try:
        body = read_owned_json(path, MAX_IDENTITY_BYTES, links)
    except OwnedFileError as error:
        raise IdentityFileError(path, error.reason, unreadable=error.unreadable) from None
    return None if body is None else _parse(path, body)


def read_identity_file(config_dir: str) -> IdentityFile | None:
    """The dir's ``identity.json``, or ``None`` when it has none.

    It must be a regular file this user owns (a symlink, as dotfile managers write, is
    followed), at most :data:`MAX_IDENTITY_BYTES`, strict UTF-8 JSON in the shape this code
    writes.

    Raises:
        IdentityFileError: Anything else (the message names its path).
    """
    return _read_identity_at(config_dir, SymlinkPolicy.FOLLOW)


def read_project_identity_file(config_dir: str) -> IdentityFile | None:
    """:func:`read_identity_file` for a project ``.rine`` the walk found.

    The file itself must not be a symlink, because the tree that holds it is not the
    user's config.

    Raises:
        IdentityFileError: The file is unsafe or not one this code wrote.
    """
    return _read_identity_at(config_dir, SymlinkPolicy.REFUSE)


def copied_from_of(real_dir: str, identity: IdentityFile) -> str | None:
    """The ``home`` ``identity`` recorded, when it is not where ``real_dir`` (a real path) is."""
    return None if real_dir == identity.home else identity.home
