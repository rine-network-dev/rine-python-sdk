"""Which local file a send may attach.

The twin of ``rine-core/src/files/attach-path.ts``: inside the working directory or a configured
root after every symlink is resolved, a regular file, and nothing on the hard denylist.
"""

from __future__ import annotations

import errno
import os
import stat
from dataclasses import dataclass
from typing import TYPE_CHECKING, TypeVar

from rine.local_files._deny import config_deny_dirs, denied_component_reason, inside_deny_dir
from rine.local_files._refusal import AttachPathRefusal, AttachPathRefusedError
from rine.local_files._scope import (
    explicit_attach_roots,
    holding_root,
    is_broad_root,
    judged_components,
    real_roots,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

_NOT_FOUND_ERRNOS = (errno.ENOENT, errno.ENOTDIR, errno.ELOOP, errno.ENAMETOOLONG)

_T = TypeVar("_T")


@dataclass(frozen=True, slots=True)
class ResolvedAttachPath:
    """The file a path resolved to, as the check saw it; read it with ``read_attach_file``."""

    #: The real path: no symlink left in it.
    path: str
    size: int
    dev: int
    ino: int


def _looked(look: Callable[[], _T]) -> _T:
    """Run a file call, turning its failure into the refusal that says why the path is unusable."""
    try:
        return look()
    except OSError as error:
        unusable = error.errno in _NOT_FOUND_ERRNOS
        raise AttachPathRefusedError(
            AttachPathRefusal.NOT_FOUND if unusable else AttachPathRefusal.UNREADABLE
        ) from error


def resolve_attach_path(
    path: str,
    roots: Sequence[str],
    *,
    cwd: str | None = None,
    deny_dirs: Sequence[str] | None = None,
    explicit_roots: Sequence[str] | None = None,
    home: str | None = None,
) -> ResolvedAttachPath:
    """The file ``path`` names, if it may be attached.

    The real path is what is judged: every symlink is resolved (a ``..`` after a symlink is read
    the way the kernel reads it) before containment, the denylist and the file type are checked.
    The denylist is applied to the real path and to the spelling the caller used, so a link
    cannot launder a name either way. Nothing is opened.

    Args:
        path: What the caller wrote; relative to ``cwd``.
        roots: The directories an attachment may come from; see ``attach_roots``.
        cwd: What a relative path is relative to. Defaults to the process cwd.
        deny_dirs: Dirs a file may never come from. Defaults to the rine config dirs.
        explicit_roots: The roots the user named in ``RINE_ATTACH_ROOTS``; always honoured.
            Defaults to that variable.
        home: The home folder the dot and name rules count from. Defaults to the user's.

    Raises:
        AttachPathRefusedError: In this order: ``empty_path`` or ``nul_byte``, ``not_found`` or
            ``unreadable``, ``outside_roots`` or ``symlink_escape``, ``cwd_too_broad``,
            ``config_dir`` (or ``config_dir_unresolved``), ``dot_component``, ``denied_name``,
            ``forbidden_character``, ``not_regular_file``, ``hard_linked``.
    """
    if path == "":
        raise AttachPathRefusedError(AttachPathRefusal.EMPTY_PATH)
    if "\0" in path:
        raise AttachPathRefusedError(AttachPathRefusal.NUL_BYTE)
    base = os.path.abspath(cwd or os.getcwd())
    written = path if os.path.isabs(path) else base + os.sep + path
    real = _looked(lambda: os.path.realpath(written, strict=True))
    lexical = os.path.abspath(os.path.join(base, path))
    home_dir = os.path.abspath(home or os.path.expanduser("~"))
    real_home = os.path.realpath(home_dir)
    explicit = [
        os.path.abspath(root)
        for root in (explicit_attach_roots() if explicit_roots is None else explicit_roots)
    ]
    real_root = holding_root(real, real_roots(roots))
    lexical_root = holding_root(lexical, [os.path.abspath(root) for root in roots])
    if real_root is None:
        raise AttachPathRefusedError(
            AttachPathRefusal.OUTSIDE_ROOTS
            if lexical_root is None
            else AttachPathRefusal.SYMLINK_ESCAPE
        )
    real_explicit = real_roots(explicit)
    if holding_root(real, real_explicit) is None and is_broad_root(real_root, real_home):
        raise AttachPathRefusedError(AttachPathRefusal.CWD_TOO_BROAD)
    if inside_deny_dir(
        [real, lexical], config_deny_dirs(base) if deny_dirs is None else deny_dirs
    ):
        raise AttachPathRefusedError(AttachPathRefusal.CONFIG_DIR)
    reason = denied_component_reason(
        [
            *judged_components(real, real_root, real_explicit, real_home),
            *(
                [os.path.basename(lexical)]
                if lexical_root is None
                else judged_components(lexical, lexical_root, explicit, home_dir)
            ),
        ]
    )
    if reason is not None:
        raise AttachPathRefusedError(reason)
    info = _looked(lambda: os.stat(real))
    if not stat.S_ISREG(info.st_mode):
        raise AttachPathRefusedError(AttachPathRefusal.NOT_REGULAR_FILE)
    if info.st_nlink > 1:
        raise AttachPathRefusedError(AttachPathRefusal.HARD_LINKED)
    return ResolvedAttachPath(path=real, size=info.st_size, dev=info.st_dev, ino=info.st_ino)
