"""Where a config dir is, and the one object that carries both of its paths.

The twin of ``rine-core/src/config-location.ts``. This is a leaf: it imports nothing that
authenticates or talks HTTP, so the walk, the key stores and the owner dir can all import it.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from rine._project_dir_refusal import RefusedProjectDir

#: The file a config dir keeps its profiles in; the walk looks for it.
PROFILES_FILE = "profiles.json"
#: The per-project config dir's name.
PROJECT_CONFIG_DIR = ".rine"


def global_config_dir() -> str:
    """``~/.config/rine``: the fallback dir, and where the bound-dirs registry lives."""
    return os.path.join(os.path.expanduser("~"), ".config", "rine")


def identity_store_dir() -> str:
    """Where ``rine identity new <name>`` keeps a named identity; ``bind`` links to it."""
    return os.path.join(os.path.expanduser("~"), ".config", "rine-ids")


def owner_dir_default() -> str:
    """Where the org root lives with neither ``RINE_OWNER_DIR`` nor an ``identity.json`` hint."""
    return os.path.join(os.path.expanduser("~"), ".config", "rine-owner")


class ConfigDirSource(StrEnum):
    """Which rung of the resolution order answered."""

    ENV = "env"
    PROJECT = "project"
    GLOBAL = "global"
    #: A caller named the dir (``config_dir=``); no rung of the walk ran.
    EXPLICIT = "explicit"


@dataclass(frozen=True, slots=True)
class ConfigDir:
    """A resolved config dir: where its files are, and how to show it.

    ``path`` is the only path to read or write under. For an accepted project link it is the
    store entry the link pointed at when the walk accepted it, so a link swapped later is not
    followed. ``shown`` is the dir as found (the project's ``.rine`` link): for display only.
    """

    path: str
    shown: str
    source: ConfigDirSource
    #: Project ``.rine`` dirs the walk skipped and why; empty when it skipped none.
    refused: tuple[RefusedProjectDir, ...] = ()

    def file(self, *parts: str) -> str:
        """``parts`` joined under :attr:`path`."""
        return os.path.join(self.path, *parts)

    def show(self, path: str) -> str:
        """``path``, which sits under :attr:`path`, as it reads under :attr:`shown`."""
        if path == self.path or path.startswith(self.path + os.sep):
            return self.shown + path[len(self.path) :]
        return path


def config_dir_at(path: str) -> ConfigDir:
    """The config dir a caller named: its files and its display are the same path."""
    return ConfigDir(path=path, shown=path, source=ConfigDirSource.EXPLICIT)
