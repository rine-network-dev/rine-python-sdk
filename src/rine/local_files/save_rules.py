"""Saving a received attachment to disk.

Saving is always an explicit act, never part of receiving. A file is created private (0600, no
exec bit), never over an existing one, and never through a symlink. The twin of
``rine-core/src/files/save-rules.ts``.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import TYPE_CHECKING

from rine._config import _ensure_dir
from rine.local_files._deny import config_deny_dirs, inside_deny_dir
from rine.local_files._refusal import (
    AttachPathRefusedError,
    SaveRefusal,
    SaveRefusedError,
)
from rine.local_files._save_files import bytes_used, create_exclusive, occupant_of
from rine.local_files.file_names import BadFileName, sanitize_name
from rine.local_files.save_dir import (
    SaveDirPolicy,
    real_spelling,
    save_dir_refusal,
    written_spelling,
)
from rine.local_files.save_names import SaveSlot, safe_save_name, with_suffix

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

#: What one agent's default attachments folder may hold: 1 GB.
LOCAL_CAP_BYTES = 1024**3
#: The numbered variants of a name tried before giving up: ``name``, ``name-2``, ...
MAX_SAVE_ATTEMPTS = 1000


@dataclass(frozen=True, slots=True)
class SavedAttachment:
    """Where an attachment was saved."""

    path: str
    #: ``False`` when the same bytes were already saved under this name and nothing was written.
    created: bool


def default_save_dir(
    agent_handle: str, env: Mapping[str, str] | None = None, home: str | None = None
) -> str:
    """``$XDG_DATA_HOME/rine/attachments/<handle>/``, the default folder for an agent's saves.

    Falls back to ``~/.local/share`` when ``XDG_DATA_HOME`` is unset, empty or not absolute. The
    handle is sanitized into one folder name.

    Raises:
        SaveRefusedError: ``bad_name``, when the handle has no letter or digit.
    """
    data = (os.environ if env is None else env).get("XDG_DATA_HOME", "")
    base = (
        data
        if os.path.isabs(data)
        else os.path.join(os.path.expanduser("~") if home is None else home, ".local", "share")
    )
    try:
        return os.path.join(base, "rine", "attachments", sanitize_name(agent_handle))
    except BadFileName as error:
        raise SaveRefusedError(SaveRefusal.BAD_NAME) from error


def _deny_dirs_or_refuse(deny_dirs: Sequence[str] | None) -> Sequence[str]:
    if deny_dirs is not None:
        return deny_dirs
    try:
        return config_deny_dirs(os.getcwd())
    except AttachPathRefusedError as error:
        raise SaveRefusedError(SaveRefusal.CONFIG_DIR_UNRESOLVED) from error


def _refuse_dir(
    path: str, deny_dirs: Sequence[str], policy: SaveDirPolicy, spell: Callable[[str], str]
) -> None:
    """Refuse ``path``, as ``spell`` spells it, when it is denied or the policy forbids it."""
    if inside_deny_dir([path], deny_dirs):
        raise SaveRefusedError(SaveRefusal.DIR_DENIED)
    refusal = save_dir_refusal(path, policy, spell)
    if refusal is not None:
        raise SaveRefusedError(refusal)


def _ensure_save_dir(directory: str, deny_dirs: Sequence[str], policy: SaveDirPolicy) -> str:
    """The real path of ``directory``, made (private) if missing.

    Refuses a file, a config dir or a place the policy forbids, before creating anything: once as
    written and once with every existing symlink resolved, so a link cannot make the folder
    creation land in a forbidden place. The resolved path is checked again once it exists.
    """
    _refuse_dir(os.path.abspath(directory), deny_dirs, policy, written_spelling)
    _refuse_dir(real_spelling(directory), deny_dirs, policy, real_spelling)
    try:
        _ensure_dir(directory)
        real = os.path.realpath(directory, strict=True)
    except (FileExistsError, NotADirectoryError) as error:
        raise SaveRefusedError(SaveRefusal.DIR_NOT_DIRECTORY) from error
    _refuse_dir(real, deny_dirs, policy, real_spelling)
    if not os.path.isdir(real):
        raise SaveRefusedError(SaveRefusal.DIR_NOT_DIRECTORY)
    return real


def save_attachment_file(
    directory: str,
    slot: SaveSlot,
    name: str,
    data: bytes,
    *,
    local_cap_bytes: int | None = LOCAL_CAP_BYTES,
    deny_dirs: Sequence[str] | None = None,
    policy: SaveDirPolicy | None = None,
) -> SavedAttachment:
    """Save ``data`` into ``directory`` as attachment ``slot``, named ``name`` by its sender.

    The file name comes from :func:`~rine.local_files.save_names.safe_save_name`, so a sender's
    name never reaches the disk as written. The same bytes already saved under that name are
    reported, not saved again; other bytes under it go to ``-2``, ``-3``, ... and never over a
    file, a symlink or a folder already there.

    Args:
        directory: Where to save; made private (0700) when missing.
        slot: Which attachment of which message this is.
        name: The name its sender gave it.
        data: The file's bytes.
        local_cap_bytes: The most the directory may hold once this file is in it. The default
            is right for an agent's own default directory; ``None`` is for a directory the user
            named.
        deny_dirs: Dirs nothing is saved into. Defaults to the rine config dirs.
        policy: Who chose ``directory`` and what confines it. Defaults to an agent's choice with
            the attach roots.

    Raises:
        SaveRefusedError: Before anything is written.
    """
    file_name = safe_save_name(slot, name)
    real = _ensure_save_dir(directory, _deny_dirs_or_refuse(deny_dirs), policy or SaveDirPolicy())
    for attempt in range(1, MAX_SAVE_ATTEMPTS + 1):
        target = os.path.join(real, with_suffix(file_name, attempt))
        occupant = occupant_of(target, data)
        if occupant == "same":
            return SavedAttachment(path=target, created=False)
        if occupant == "taken":
            continue
        if local_cap_bytes is not None and bytes_used(real) + len(data) > local_cap_bytes:
            raise SaveRefusedError(SaveRefusal.LOCAL_CAP_EXCEEDED)
        if create_exclusive(target, data):
            return SavedAttachment(path=target, created=True)
    raise SaveRefusedError(SaveRefusal.NO_FREE_NAME)
