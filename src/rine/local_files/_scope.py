"""Where local files may come from or go to: the roots, and which part of a path the rules judge.

Shared by attaching a file and saving one; the twin of ``rine-core/src/files/attach-scope.ts``.
"""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

from rine.local_files._deny import components_below, is_within

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

#: The env var naming extra workspace roots, joined with the platform path delimiter.
ATTACH_ROOTS_ENV = "RINE_ATTACH_ROOTS"


def explicit_attach_roots(env: Mapping[str, str] | None = None) -> list[str]:
    """The roots the user named in ``RINE_ATTACH_ROOTS``; always honoured.

    Every absolute entry counts; a relative or empty entry is ignored, since it names no one
    place. No root repeats.
    """
    values = os.environ if env is None else env
    named = [
        os.path.abspath(entry)
        for entry in values.get(ATTACH_ROOTS_ENV, "").split(os.pathsep)
        if entry and os.path.isabs(entry)
    ]
    return list(dict.fromkeys(named))


def attach_roots(cwd: str | None = None, env: Mapping[str, str] | None = None) -> list[str]:
    """The roots an attachment may come from: ``cwd``, then the explicit roots, without repeats."""
    return list(dict.fromkeys([os.path.abspath(cwd or os.getcwd()), *explicit_attach_roots(env)]))


def holding_root(path: str, roots: Sequence[str]) -> str | None:
    """The root of ``roots`` that holds ``path``, preferring the longest, or ``None``."""
    holding = [root for root in roots if is_within(path, root)]
    return max(holding, key=len, default=None)


def real_roots(roots: Sequence[str]) -> list[str]:
    """The real paths of the roots that exist."""
    real: list[str] = []
    for root in roots:
        try:
            real.append(os.path.realpath(root, strict=True))
        except OSError:
            continue
    return real


def is_broad_root(root: str, home: str) -> bool:
    """Whether ``root`` holds the whole home folder: ``/``, a parent of home, or home itself."""
    return is_within(home, root)


def judged_components(path: str, root: str, explicit_roots: Sequence[str], home: str) -> list[str]:
    """The components of ``path`` that the dot and name rules judge; ``root`` holds it.

    Inside an explicit root only what is below that root counts: the user chose the root.
    Otherwise every component below the home folder counts, so a working directory of ``~/.ssh``
    or ``~/.config`` gives no free pass; a root outside home is judged below itself.
    """
    explicit = holding_root(path, explicit_roots)
    if explicit is not None:
        return components_below(path, explicit)
    return components_below(path, home if is_within(root, home) else root)
