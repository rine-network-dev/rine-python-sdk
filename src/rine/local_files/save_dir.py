"""Which directory a received attachment may be saved into, beyond the config dirs.

A user names a directory knowingly; an agent can be talked into one, so its choice is confined.
The twin of ``rine-core/src/files/save-dir.ts``.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING

from rine.local_files._deny import components_below, fold_component, has_dot_component, is_within
from rine.local_files._refusal import SaveRefusal
from rine.local_files._scope import (
    attach_roots,
    explicit_attach_roots,
    holding_root,
    is_broad_root,
    judged_components,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

# Directories whose every file is loaded or run by a tool or the system, whatever its name.
_AUTOLOAD_DIRS = (
    (".claude", "commands"),
    (".claude", "agents"),
    (".claude", "skills"),
    (".cursor",),
    (".clinerules",),
    (".github",),
    (".bashrc.d",),
    (".config", "autostart"),
    ("library", "launchagents"),
)

# Directories a service manager, shell or language runtime starts code from (a ``.pth`` file in
# ``site-packages`` runs on every interpreter start). A person naming one knows what it does; an
# agent a message talked into one must not write there, even inside a root it names.
_AGENT_AUTOLOAD_DIRS = (
    (".config", "systemd"),
    (".local", "share", "systemd"),
    (".zshrc.d",),
    (".config", "fish", "conf.d"),
    ("site-packages",),
    ("dist-packages",),
    ("node_modules",),
)


class SaveDirChooser(StrEnum):
    """Who picked the directory a file is saved into."""

    AGENT = "agent"
    USER = "user"


@dataclass(frozen=True, slots=True)
class SaveDirPolicy:
    """What decides whether a directory may take a saved file."""

    #: Who picked the directory. Defaults to the agent, the stricter.
    chosen_by: SaveDirChooser = SaveDirChooser.AGENT
    #: The agent's default save directory; anything inside it is always allowed.
    default_dir: str | None = None
    #: The attach roots an agent may save into. Defaults to ``attach_roots()``.
    roots: Sequence[str] | None = None
    #: The roots named in ``RINE_ATTACH_ROOTS``. Defaults to that variable.
    explicit_roots: Sequence[str] | None = None
    #: The home folder the dot rule counts from. Defaults to the user's.
    home: str | None = None


def written_spelling(path: str) -> str:
    """``path`` as written, made absolute."""
    return os.path.abspath(path)


def real_spelling(path: str) -> str:
    """``path`` as the disk has it, every symlink resolved (as far as it exists)."""
    return os.path.realpath(path)


def _in_autoload_dir(components: Sequence[str], dirs: Sequence[tuple[str, ...]]) -> bool:
    folded = [fold_component(part).rstrip(". ") for part in components]
    return any(
        folded[start : start + len(autoload)] == list(autoload)
        for autoload in dirs
        for start in range(len(folded))
    )


def save_dir_refusal(
    directory: str, policy: SaveDirPolicy, spell: Callable[[str], str]
) -> SaveRefusal | None:
    """Why ``directory`` (absolute, spelled as ``spell`` spells it) may not take a saved file.

    Never allowed: an autoload directory. Inside the default save directory: allowed. A directory
    the user named may have no dot component below the home folder. One an agent chose must lie
    inside an attach root: an explicit root is honoured, the working directory only when it does
    not hold the whole home folder, and the dot rule runs on the part of the path that root does
    not vouch for.
    """
    components = [part for part in directory.split(os.sep) if part]
    if _in_autoload_dir(components, _AUTOLOAD_DIRS):
        return SaveRefusal.DIR_AUTOLOAD
    if policy.chosen_by is not SaveDirChooser.USER and _in_autoload_dir(
        components, _AGENT_AUTOLOAD_DIRS
    ):
        return SaveRefusal.DIR_AUTOLOAD
    if policy.default_dir is not None and is_within(directory, spell(policy.default_dir)):
        return None
    home = spell(policy.home or os.path.expanduser("~"))
    if policy.chosen_by is SaveDirChooser.USER:
        below = components_below(directory, home) if is_within(directory, home) else []
        return SaveRefusal.DIR_DOT_COMPONENT if has_dot_component(below) else None
    explicit = [
        spell(root)
        for root in (
            explicit_attach_roots() if policy.explicit_roots is None else policy.explicit_roots
        )
    ]
    roots = [spell(root) for root in (attach_roots() if policy.roots is None else policy.roots)]
    root = holding_root(directory, roots)
    if root is None or (holding_root(directory, explicit) is None and is_broad_root(root, home)):
        return SaveRefusal.DIR_OUTSIDE_ROOTS
    if has_dot_component(judged_components(directory, root, explicit, home)):
        return SaveRefusal.DIR_DOT_COMPONENT
    return None
