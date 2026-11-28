"""A small file this user owns, read without trusting what sits at its path.

The twin of ``rine-core/src/owned-file.ts``: a planted directory, FIFO, symlink to ``/dev/zero``
or someone else's file is refused before a byte is read, and the read stops at a cap.
"""

from __future__ import annotations

import errno
import json
import os
import stat
from enum import StrEnum
from typing import Any

#: The errnos of a path that leads nowhere: gone, looping, through a non-folder, or no longer a
#: link. The twin of rine-core's ``leadsNowhere``.
LEADS_NOWHERE = frozenset({errno.ENOENT, errno.ELOOP, errno.ENOTDIR, errno.EINVAL})

_GROUP_OR_WORLD_WRITE = 0o022


def owned_by_us(entry: os.stat_result) -> bool:
    """Whether the current user owns what ``entry`` describes; true where there is no uid."""
    return not hasattr(os, "getuid") or entry.st_uid == os.getuid()


def writable_by_others(entry: os.stat_result) -> bool:
    """Whether the group or others may write what ``entry`` describes."""
    return bool(entry.st_mode & _GROUP_OR_WORLD_WRITE)


class OwnedFileError(Exception):
    """A file that is not a regular file this user owns, is too large, or cannot be read.

    ``unreadable`` is true when the OS refused this user access (``EACCES``/``EPERM``), the one
    failure a caller may not treat as "not the shape rine writes".
    """

    def __init__(self, path: str, reason: str, *, unreadable: bool = False) -> None:
        super().__init__(f"{path}: {reason}")
        self.path = path
        self.reason = reason
        self.unreadable = unreadable

    @classmethod
    def failed(cls, path: str, error: OSError) -> OwnedFileError:
        """The error for an OS failure on ``path``."""
        return cls(
            path, error.strerror or str(error), unreadable=isinstance(error, PermissionError)
        )


class SymlinkPolicy(StrEnum):
    """Whether a symlink at the path is refused (a file in a project tree) or followed."""

    REFUSE = "refuse"
    FOLLOW = "follow"


def read_owned_file(
    path: str, max_bytes: int, links: SymlinkPolicy = SymlinkPolicy.REFUSE
) -> bytes | None:
    """The bytes of ``path``, or ``None`` when nothing is there.

    It must be a regular file this user owns, at most ``max_bytes`` long. With
    :attr:`SymlinkPolicy.FOLLOW` a symlink is judged by what it points at.

    Raises:
        OwnedFileError: Anything else, and any read error.
    """
    follow = links == SymlinkPolicy.FOLLOW
    try:
        entry = os.stat(path) if follow else os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as error:
        raise OwnedFileError.failed(path, error) from None
    if not stat.S_ISREG(entry.st_mode):
        raise OwnedFileError(path, "not a regular file")
    if not owned_by_us(entry):
        raise OwnedFileError(path, "owned by another user")
    if entry.st_size > max_bytes:
        raise OwnedFileError(path, f"larger than {max_bytes} bytes")
    no_follow = 0 if follow else getattr(os, "O_NOFOLLOW", 0)
    flags = os.O_RDONLY | no_follow | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as error:
        raise OwnedFileError.failed(path, error) from None
    try:
        data = os.read(fd, max_bytes + 1)
    except OSError as error:
        raise OwnedFileError.failed(path, error) from None
    finally:
        os.close(fd)
    if len(data) > max_bytes:
        raise OwnedFileError(path, f"larger than {max_bytes} bytes")
    return data


def read_owned_json(path: str, max_bytes: int, links: SymlinkPolicy = SymlinkPolicy.REFUSE) -> Any:
    """:func:`read_owned_file` parsed as strict UTF-8 JSON; ``None`` when nothing is there.

    Raises:
        OwnedFileError: The file is unsafe, unreadable, not UTF-8 or not JSON (deeply
            nested JSON, which exhausts the parser's recursion, included).
    """
    data = read_owned_file(path, max_bytes, links)
    if data is None:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise OwnedFileError(path, "not UTF-8") from None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        raise OwnedFileError(path, "not JSON") from None
