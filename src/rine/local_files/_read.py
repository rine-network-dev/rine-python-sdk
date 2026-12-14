"""Reading the file a path check approved, without trusting the path a second time.

The twin of ``rine-core/src/files/attach-read.ts``.
"""

from __future__ import annotations

import os
import stat
from typing import TYPE_CHECKING

from rine.local_files._refusal import AttachPathRefusal, AttachPathRefusedError

if TYPE_CHECKING:
    from rine.local_files.attach_path import ResolvedAttachPath

_READ_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)


def _changed() -> AttachPathRefusedError:
    return AttachPathRefusedError(AttachPathRefusal.CHANGED_AFTER_CHECK)


def read_attach_file(resolved: ResolvedAttachPath) -> bytes:
    """The bytes of the file ``resolved`` approved.

    A path can be swapped between the check and the read, so this opens the real path without
    following a link in its last part (and without blocking on a fifo put there), then requires
    that the open file is the one the check saw (same device and inode, a regular file, same
    size, no longer reachable through a different real path) before reading from that
    descriptor.

    Raises:
        AttachPathRefusedError: ``changed_after_check`` for anything else.
    """
    try:
        fd = os.open(resolved.path, _READ_FLAGS)
    except OSError as error:
        raise _changed() from error
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_dev != resolved.dev
            or info.st_ino != resolved.ino
            or info.st_size != resolved.size
        ):
            raise _changed()
        try:
            still_real = os.path.realpath(resolved.path, strict=True) == resolved.path
        except OSError as error:
            raise _changed() from error
        if not still_real:
            raise _changed()
        with os.fdopen(fd, "rb", closefd=False) as handle:
            data = handle.read()
    finally:
        os.close(fd)
    if len(data) != resolved.size:
        raise _changed()
    return data
