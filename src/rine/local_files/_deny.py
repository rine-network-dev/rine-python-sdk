"""What a local file may never be attached from or saved into.

The twin of ``rine-core/src/files/attach-deny.ts``: a hard denylist, no flag overrides it, and
where a name is ambiguous it refuses.
"""

from __future__ import annotations

import os
import unicodedata
from typing import TYPE_CHECKING

from rine._config_dir import resolve_config_dir
from rine._config_location import (
    PROJECT_CONFIG_DIR,
    global_config_dir,
    identity_store_dir,
    owner_dir_default,
)
from rine._owner import resolve_owner_dir
from rine.local_files._refusal import AttachPathRefusal, AttachPathRefusedError
from rine.local_files.file_names import has_forbidden_character

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

_CONFIG_DIR_ENV = "RINE_CONFIG_DIR"
_DENIED_SUFFIXES = (
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".ppk",
    ".jks",
    ".keystore",
    ".kdbx",
    ".ovpn",
    ".p8",
    ".gpg",
    ".tfstate",
)
_DENIED_PREFIXES = ("id_", "secring.")
_DENIED_NAMES = ("kubeconfig",)
# `.env*`, `.npmrc`, `.pypirc` and `.netrc` start with a dot, so the dot rule already refuses them.
_DENIED_INFIXES = ("credentials", "secret", "token", "password")


def is_within(path: str, directory: str) -> bool:
    """Whether ``path`` is ``directory`` itself or inside it; both absolute and normalised."""
    prefix = directory if directory.endswith(os.sep) else directory + os.sep
    return path == directory or path.startswith(prefix)


def components_below(path: str, root: str) -> list[str]:
    """The path components of ``path`` below ``root``, which holds it."""
    return [part for part in path[len(root) :].split(os.sep) if part != ""]


def fold_component(part: str) -> str:
    """Fold a path component the way Windows and Unicode read it: NFKC, then lower case."""
    return unicodedata.normalize("NFKC", part).lower()


def has_dot_component(components: Iterable[str]) -> bool:
    """Whether one of ``components`` starts with a dot once folded (a fullwidth dot counts)."""
    return any(fold_component(part).startswith(".") for part in components)


def denied_component_reason(components: Sequence[str]) -> AttachPathRefusal | None:
    """Why one of ``components`` may not be attached, or ``None``.

    Each is folded first (NFKC, lower case, trailing dots and spaces dropped as Windows drops
    them), so a fullwidth ``SECRET``, ``Key.PEM `` and a fullwidth dot are read as what they
    imitate. A dot component wins over a denied name, and a denied name over a forbidden
    character.
    """
    if has_dot_component(components):
        return AttachPathRefusal.DOT_COMPONENT
    for part in (fold_component(part).rstrip(". ") for part in components):
        if (
            part.endswith(_DENIED_SUFFIXES)
            or part.startswith(_DENIED_PREFIXES)
            or part in _DENIED_NAMES
            or any(infix in part for infix in _DENIED_INFIXES)
        ):
            return AttachPathRefusal.DENIED_NAME
    if any(has_forbidden_character(part) for part in components):
        return AttachPathRefusal.FORBIDDEN_CHARACTER
    return None


def config_deny_dirs(cwd: str) -> list[str]:
    """The dirs a local file may never come from or go into.

    The resolved config dir (as found and as stored), ``RINE_CONFIG_DIR``, ``~/.config/rine``,
    ``<cwd>/.rine``, the identity store, and the owner dirs that hold the org root: the default
    one and the one in use (``RINE_OWNER_DIR`` or the ``identity.json`` hint).

    Raises:
        AttachPathRefusedError: ``config_dir_unresolved``, when the config dir or the owner dir
            cannot be worked out, so the denylist cannot be built.
    """
    try:
        resolved = resolve_config_dir()
    except Exception as error:
        raise AttachPathRefusedError(AttachPathRefusal.CONFIG_DIR_UNRESOLVED) from error
    try:
        owner_dir = resolve_owner_dir(resolved)
    except Exception as error:
        raise AttachPathRefusedError(AttachPathRefusal.CONFIG_DIR_UNRESOLVED) from error
    named = [
        resolved.path,
        resolved.shown,
        os.environ.get(_CONFIG_DIR_ENV),
        global_config_dir(),
        os.path.join(cwd, PROJECT_CONFIG_DIR),
        identity_store_dir(),
        owner_dir_default(),
        owner_dir,
    ]
    return [directory for directory in named if directory]


def inside_deny_dir(paths: Sequence[str], deny_dirs: Iterable[str]) -> bool:
    """Whether any of ``paths`` is inside one of ``deny_dirs``, as written or really."""
    dirs = [
        spelling
        for directory in deny_dirs
        for spelling in (os.path.abspath(directory), os.path.realpath(directory))
    ]
    return any(is_within(path, directory) for path in paths for directory in dirs)
