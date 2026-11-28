"""Which runtime config dir this process acts from, and why that one.

The twin of ``rine-core/src/config-dir.ts``: the same order, the same walk, the same refusal of
a dir that holds only the retired sign-in file. The answer is a :class:`ConfigDir`.
"""

from __future__ import annotations

import os
from typing import TYPE_CHECKING, NamedTuple

from rine._config_location import (
    PROFILES_FILE,
    PROJECT_CONFIG_DIR,
    ConfigDir,
    ConfigDirSource,
    config_dir_at,
    global_config_dir,
)
from rine._crypto.upgrade_detail import UPGRADE_DETAIL
from rine._owned_file import LEADS_NOWHERE
from rine._project_dir_check import check_project_dir, is_bound_entry
from rine._project_dir_notice import notice_refused_project_dir
from rine.errors import ConfigError

if TYPE_CHECKING:
    from rine._project_dir_refusal import RefusedProjectDir

#: The retired sign-in file. Discovery refuses a dir that holds only this one.
RETIRED_SIGN_IN_FILE = "credentials.json"

CONFIG_DIR_ENV = "RINE_CONFIG_DIR"
#: The project root a harness (Claude Code) names; the walk starts there instead of the cwd.
PROJECT_DIR_ENV = "CLAUDE_PROJECT_DIR"


class _ProjectDir(NamedTuple):
    """A project ``.rine`` the walk accepted and the store entry it was accepted as."""

    link: str
    store_entry: str


def refuse_retired_sign_in(config_dir: str) -> None:
    """Stop at a dir that holds only the retired sign-in file, with the upgrade text.

    Raises:
        ConfigError: ``config_dir`` has ``credentials.json`` and no ``profiles.json``.
    """
    if os.path.isfile(os.path.join(config_dir, RETIRED_SIGN_IN_FILE)) and not os.path.isfile(
        os.path.join(config_dir, PROFILES_FILE)
    ):
        raise ConfigError(UPGRADE_DETAIL)


def _is_candidate(candidate: str) -> bool:
    """Whether ``candidate`` is one to check.

    It holds ``profiles.json``, or it is a ``.rine`` this user's registry binds (one whose store
    entry went missing is still the user's, and the check refuses it), or it is one this user may
    not look into (the check then says it cannot be read).
    """
    try:
        os.stat(os.path.join(candidate, PROFILES_FILE))
    except PermissionError:
        return True
    except OSError:
        return is_bound_entry(candidate)
    return True


def _check_if_still_there(candidate: str) -> RefusedProjectDir | str | None:
    """:func:`check_project_dir`, or ``None`` when an unbound ``candidate`` led nowhere.

    A bind, unbind or checkout in another shell that removes it, or swaps in a looping link or a
    file while it is checked, leaves no candidate here. A bound one that does so is refused by
    :func:`check_project_dir` itself.
    """
    try:
        return check_project_dir(candidate)
    except OSError as error:
        if error.errno in LEADS_NOWHERE:
            return None
        raise


def _find_project_dir(
    start: str, home: str, refused: list[RefusedProjectDir]
) -> _ProjectDir | None:
    """The nearest adoptable ``<d>/.rine`` (:func:`_is_candidate`) and its verified store entry.

    Walks up from ``start``. A candidate :func:`check_project_dir` refuses and the registry does
    not bind is recorded in ``refused``, noticed once and walked past.

    Raises:
        ProjectDirRefusedError: A bound candidate fails a check, or one cannot be read.

    ``$HOME`` itself is never visited (in either its written or its resolved spelling),
    so ``$HOME/.rine`` is never a project dir; a start outside ``$HOME`` walks to the root.
    """
    homes = {os.path.abspath(home), os.path.realpath(home)}
    at = os.path.abspath(start)
    while at not in homes:
        candidate = os.path.join(at, PROJECT_CONFIG_DIR)
        refuse_retired_sign_in(candidate)
        if _is_candidate(candidate):
            checked = _check_if_still_there(candidate)
            if isinstance(checked, str):
                return _ProjectDir(link=candidate, store_entry=checked)
            if checked is not None:
                refused.append(checked)
                notice_refused_project_dir(checked)
        parent = os.path.dirname(at)
        if parent == at:
            return None
        at = parent
    return None


def _walk_start() -> str:
    """Where the walk starts: an absolute ``CLAUDE_PROJECT_DIR``, else the cwd."""
    named = os.environ.get(PROJECT_DIR_ENV)
    return named if named and os.path.isabs(named) else os.getcwd()


def resolve_config_dir(explicit: str | None = None) -> ConfigDir:
    """The runtime config dir a caller named, else the one the walk finds, and the rung.

    ``explicit`` wins when given (source ``explicit``). Otherwise the first match of:

    1. ``RINE_CONFIG_DIR``;
    2. the nearest ``.rine`` holding ``profiles.json``, walking up from
       ``CLAUDE_PROJECT_DIR`` (when absolute) or the cwd, stopping before ``$HOME``;
    3. ``~/.config/rine``, which is also where a fresh onboarding writes.

    A project ``.rine`` that :func:`check_project_dir` refuses and this user's
    ``bound-dirs.json`` does not list (owned by another user, writable by others, without a sound
    ``identity.json``, a link outside the identity store, or simply not bound) is skipped with a
    notice naming who it would make this agent and ``rine identity adopt`` (the walk continues,
    so the global dir answers when nothing else does). One the registry does list that fails a
    check (its store entry gone included), and any one this user cannot read, stops discovery
    with a :class:`~rine._project_dir_refusal.ProjectDirRefusedError`. So does any ``.rine`` entry
    on the walk when ``bound-dirs.json`` cannot be read or parsed (code ``registry_unreadable``):
    without the registry nothing can be told as bound. An explicit dir, ``RINE_CONFIG_DIR`` and a
    tree with no ``.rine`` never read it. A candidate holding only the retired sign-in file stops
    discovery with the upgrade text; it is never silently skipped.

    Read and write files under ``.path``; show ``.shown``: for a project link they differ.

    Raises:
        ConfigError: A candidate holds only the retired sign-in file, or a bound or unreadable
            candidate (or any candidate, when the registry is unreadable) is refused (:class:`~rine._project_dir_refusal.ProjectDirRefusedError`).
    """
    if explicit:
        return config_dir_at(explicit)
    env_dir = os.environ.get(CONFIG_DIR_ENV)
    if env_dir:
        refuse_retired_sign_in(env_dir)
        env_abs = os.path.abspath(env_dir)
        return ConfigDir(path=env_abs, shown=env_abs, source=ConfigDirSource.ENV)
    refused: list[RefusedProjectDir] = []
    project = _find_project_dir(_walk_start(), os.path.expanduser("~"), refused)
    if project is not None:
        return ConfigDir(
            path=project.store_entry,
            shown=project.link,
            source=ConfigDirSource.PROJECT,
            refused=tuple(refused),
        )
    global_dir = global_config_dir()
    refuse_retired_sign_in(global_dir)
    return ConfigDir(
        path=global_dir, shown=global_dir, source=ConfigDirSource.GLOBAL, refused=tuple(refused)
    )
