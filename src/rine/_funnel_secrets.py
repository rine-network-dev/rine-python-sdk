"""The local HMAC secret of a rine Funnel hook, byte-compatible with ``rine-core``.

``{config_dir}/funnel/{agent_id}/{name}.secret`` holds 64 lowercase hex characters, no trailing
newline, mode 0600, written atomically; ``funnel/`` and ``funnel/{agent_id}`` are 0700. The secret
is generated here and never sent to rine. ``rine relay`` and the TypeScript SDK read the same file,
so the layout, the bytes and the modes match ``rine-core/src/funnel/hook-key-store.ts``.

Both ids that become a path segment are checked in :func:`hook_secret_path`, the one function every
path goes through, so no caller can skip the check. Creating a hook runs inside
:func:`rine._funnel_create.hook_secret_transaction`, the twin of ``createHook`` in ``rine-core``.
"""

from __future__ import annotations

import os
import re
import secrets
import stat

from rine._config import _ensure_dir, _write_atomic
from rine._resolve import is_uuid
from rine.errors import HookSecretPurgeError

#: The server's ``HOOK_NAME_PATTERN``: lowercase, at most 32 characters, no leading, trailing or
#: doubled hyphen, so the shared edge's ``--`` separator stays unambiguous.
HOOK_NAME_PATTERN = r"^[a-z0-9](-?[a-z0-9]){0,31}$"
_HOOK_NAME_RE = re.compile(HOOK_NAME_PATTERN)

#: A name shorter than this pushes the relay's ``--`` separator into the label positions Let's
#: Encrypt refuses to certify. The server does not enforce it; the clients do, at create only.
HOOK_NAME_MIN_LENGTH = 3

AGENT_ID_SENTENCE = "agent id must be an agent UUID"

_NAME_TOO_SHORT = f"hook name must be at least {HOOK_NAME_MIN_LENGTH} characters (DNS label rule)"
_NAME_BAD_SHAPE = (
    "hook name must use lowercase letters, digits and single hyphens "
    "(no leading, trailing, or consecutive hyphens; max 32)"
)


def hook_name_pattern_error(name: str) -> str | None:
    """Why the server would refuse ``name``, or ``None``. A legacy 2-character name passes."""
    return None if _HOOK_NAME_RE.fullmatch(name) else _NAME_BAD_SHAPE


def hook_name_error(name: str) -> str | None:
    """Why ``name`` cannot be given to a new hook (the create rule), or ``None`` when it can."""
    if len(name) < HOOK_NAME_MIN_LENGTH:
        return _NAME_TOO_SHORT
    return hook_name_pattern_error(name)


def require_hook_name(name: str) -> None:
    """Raise ``ValueError`` with the rule broken when ``name`` cannot be given to a new hook."""
    error = hook_name_error(name)
    if error is not None:
        raise ValueError(error)


def require_hook_name_pattern(name: str) -> None:
    """Raise ``ValueError`` when the server would refuse ``name``: what every other call checks."""
    error = hook_name_pattern_error(name)
    if error is not None:
        raise ValueError(error)


def require_agent_id(agent_id: str) -> str:
    """Return the agent id in its canonical lowercase spelling, or raise ``ValueError``.

    The id is a path segment (on disk and in the URL), so only the hyphenated UUID spelling is
    accepted, never a name or a path.
    """
    if not is_uuid(agent_id):
        raise ValueError(AGENT_ID_SENTENCE)
    return agent_id.lower()


def generate_hook_secret() -> str:
    """A fresh 32-byte HMAC secret as 64 lowercase hex characters."""
    return secrets.token_hex(32)


def hook_secret_path(config_dir: str, agent_id: str, name: str) -> str:
    """Where a hook's secret lives; raises ``ValueError`` for an id or a name that is not valid."""
    require_hook_name_pattern(name)
    return os.path.join(config_dir, "funnel", require_agent_id(agent_id), f"{name}.secret")


def tighten_dirs(path: str) -> None:
    """Make ``funnel/`` and ``funnel/{agent_id}`` above ``path`` exist at 0700, even if older.

    A symlinked ``funnel/`` is followed on purpose: the user-owned config dir is the trust
    boundary.
    """
    agent_dir = os.path.dirname(path)
    _ensure_dir(agent_dir)
    os.chmod(os.path.dirname(agent_dir), 0o700)
    os.chmod(agent_dir, 0o700)


def save_hook_secret(config_dir: str, agent_id: str, name: str, secret: str) -> str:
    """Write a hook secret atomically at mode 0600 and return its path."""
    path = hook_secret_path(config_dir, agent_id, name)
    tighten_dirs(path)
    _write_atomic(path, secret, sync_dir=True)
    return path


def read_existing(path: str) -> str | None:
    """The file's text, or ``None`` when it does not exist.

    Anything else that stops a read raises: an ``OSError`` (a file that is not a regular file
    included, checked after a non-blocking open so a FIFO cannot hang it) or a
    ``UnicodeDecodeError``.
    """
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise OSError("not a regular file")
        return handle.read().decode("utf-8")


def load_hook_secret(config_dir: str, agent_id: str, name: str) -> str | None:
    """A hook's stored secret, or ``None`` when it is not stored (or not readable) here."""
    try:
        text = read_existing(hook_secret_path(config_dir, agent_id, name))
    except (OSError, UnicodeDecodeError):
        return None
    return None if text is None else text.strip()


def delete_hook_secret(config_dir: str, agent_id: str, name: str) -> None:
    """Remove a hook's stored secret; one that is already absent is not an error.

    Raises:
        HookSecretPurgeError: The file exists and cannot be removed. The hook is gone from the
            server by the time this runs, so the error says so.
    """
    path = hook_secret_path(config_dir, agent_id, name)
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise HookSecretPurgeError(path, name, exc) from exc
