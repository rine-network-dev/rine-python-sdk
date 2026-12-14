"""The file-level steps of a save: what a target holds, and creating it exclusively.

Helpers of ``rine.local_files.save_rules``; the twin of the matching helpers in
``rine-core/src/files/save-rules.ts``.
"""

from __future__ import annotations

import contextlib
import errno
import os
import stat
from typing import Literal

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_OPEN_FOR_READ = os.O_RDONLY | _NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
_CREATE_NEW = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW


def bytes_used(directory: str) -> int:
    """The bytes held by the regular files directly in ``directory``."""
    used = 0
    with os.scandir(directory) as entries:
        for entry in entries:
            with contextlib.suppress(OSError):
                if entry.is_file(follow_symlinks=False):
                    used += entry.stat(follow_symlinks=False).st_size
    return used


def occupant_of(target: str, data: bytes) -> Literal["free", "same", "taken"]:
    """What is at ``target``: nothing, a regular file of exactly ``data``, or something else."""
    try:
        info = os.lstat(target)
    except FileNotFoundError:
        return "free"
    if not stat.S_ISREG(info.st_mode) or info.st_size != len(data):
        return "taken"
    try:
        fd = os.open(target, _OPEN_FOR_READ)
        with os.fdopen(fd, "rb") as handle:
            return "same" if handle.read() == data else "taken"
    except OSError:
        return "taken"


def create_exclusive(target: str, data: bytes) -> bool:
    """Create ``target`` exclusively; ``False`` when something appeared there first."""
    try:
        fd = os.open(target, _CREATE_NEW, 0o600)
    except FileExistsError:
        return False
    except OSError as error:
        if error.errno == errno.ELOOP:
            return False
        raise
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(target)
        raise
    return True
