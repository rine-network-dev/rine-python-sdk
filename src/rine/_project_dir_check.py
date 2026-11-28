"""Whether a project ``.rine/`` found by the config-dir walk may be adopted.

The twin of ``rine-core/src/project-dir-check.ts``. A cloned or unpacked repository can ship a
``.rine/``, ``identity.json`` and all; adopting it would make the agent act as whoever it names.
A project's identity lives in the store, which no tree writes, so a ``.rine`` is adopted only as a
link into the store that this user's ``bound-dirs.json`` says they made, bound or adopted.
"""

from __future__ import annotations

import os
import stat

from rine._bound_dirs import (
    BoundDir,
    BoundDirsError,
    LinkSnapshot,
    bound_dir_key,
    bound_elsewhere,
    in_identity_store,
    pin_of,
    read_bound_dirs,
    snapshot_link,
)
from rine._config_location import PROFILES_FILE
from rine._identity_file import (
    IdentityFileError,
    copied_from_of,
    read_project_identity_file,
)
from rine._owned_file import LEADS_NOWHERE, owned_by_us, writable_by_others
from rine._project_dir_refusal import (
    PinDetails,
    ProjectDirRefusalCode,
    ProjectDirRefusedError,
    RefusedProjectDir,
    refusal_text,
)
from rine._terminal_text import strip_control

_Code = ProjectDirRefusalCode


def _registry_or_refuse(candidate: str) -> dict[str, BoundDir]:
    """The registry, or a refusal of ``candidate`` when it cannot be read: no ``.rine`` is then bound."""
    try:
        return read_bound_dirs()
    except BoundDirsError:
        raise ProjectDirRefusedError(_refusal(candidate, _Code.REGISTRY_UNREADABLE)) from None


def is_bound_entry(candidate: str) -> bool:
    """Whether the registry binds ``candidate``, a ``.rine`` that is there as an entry.

    A bound link whose store entry is gone, or that loops, still counts: the user made it.

    Raises:
        ProjectDirRefusedError: The registry cannot be read.
    """
    try:
        os.lstat(candidate)
    except OSError as error:
        if error.errno in LEADS_NOWHERE:
            return False
        raise
    return bound_dir_key(candidate) in _registry_or_refuse(candidate)


def _refusal(
    candidate: str,
    code: ProjectDirRefusalCode,
    copied_from: str | None = None,
    also_bound_at: str | None = None,
) -> RefusedProjectDir:
    return RefusedProjectDir(
        candidate,
        code,
        refusal_text(code),
        None if copied_from is None else strip_control(copied_from),
        None if also_bound_at is None else strip_control(also_bound_at),
    )


def check_project_dir(candidate: str) -> RefusedProjectDir | str:
    """Why ``candidate`` must not be adopted, or the store entry (a real path) it is accepted as.

    ``candidate`` is a ``.rine`` that holds ``profiles.json``; the path returned is where its
    files are read and written. One snapshot of the candidate is taken
    (:func:`rine._bound_dirs.snapshot_link`) and every step reads it, files included, which are
    read under its real path and never through the link. The checks, first failure wins: it and
    what it points at must be owned by the current user and not writable by its group or others;
    it must hold an ``identity.json`` :func:`read_project_identity_file` accepts; it must be a
    link (a real folder is refused) to a direct child of the identity store; and the registry must
    list it, as the same link to the same store entry.

    Raises:
        ProjectDirRefusedError: ``candidate`` is bound and fails a check, this user cannot read
            it, or the registry cannot be read: walking past it would swap who the process acts
            as. Any other refusal is returned.
        OSError: ``candidate`` is gone, looping or turned into a file mid-check, with an errno
            in :data:`rine._owned_file.LEADS_NOWHERE`, and the registry does not bind it. One it
            binds that is still there but leads nowhere, or whose store entry lost
            ``profiles.json``, is refused as having no identity.
    """
    try:
        return _judge(candidate)
    except PermissionError:
        raise ProjectDirRefusedError(_refusal(candidate, _Code.UNREADABLE)) from None
    except IdentityFileError as error:
        if error.unreadable:
            raise ProjectDirRefusedError(_refusal(candidate, _Code.UNREADABLE)) from None
        raise


def _look_at(candidate: str) -> LinkSnapshot:
    """:func:`snapshot_link`, except that a bound link that leads nowhere is refused.

    Its store entry is gone or it loops: no identity is left there.
    """
    try:
        return snapshot_link(candidate)
    except OSError as error:
        if error.errno in LEADS_NOWHERE and is_bound_entry(candidate):
            raise ProjectDirRefusedError(_refusal(candidate, _Code.NO_IDENTITY)) from None
        raise


def _holds_profiles_at(real: str) -> bool:
    """Whether ``real``, a resolved ``.rine``, still holds ``profiles.json``."""
    try:
        os.stat(os.path.join(real, PROFILES_FILE))
    except OSError as error:
        if error.errno in LEADS_NOWHERE:
            return False
        raise
    return True


def _judge(candidate: str) -> RefusedProjectDir | str:
    snapshot = _look_at(candidate)
    dirs = _registry_or_refuse(candidate)
    bound = dirs.get(snapshot.key)

    def settle(refused: RefusedProjectDir) -> RefusedProjectDir:
        if bound is not None:
            raise ProjectDirRefusedError(refused)
        return refused

    def refuse(
        code: ProjectDirRefusalCode, copied: str | None = None, also_bound_at: str | None = None
    ) -> RefusedProjectDir:
        return settle(_refusal(candidate, code, copied, also_bound_at))

    if not owned_by_us(snapshot.entry) or not owned_by_us(snapshot.target):
        return refuse(_Code.FOREIGN_OWNER)
    if writable_by_others(snapshot.target):
        return refuse(_Code.WRITABLE)
    try:
        identity = read_project_identity_file(snapshot.real)
    except IdentityFileError as error:
        if error.unreadable:
            raise
        return refuse(_Code.BAD_IDENTITY)
    if identity is None:
        return refuse(_Code.NO_IDENTITY)
    copied = copied_from_of(snapshot.real, identity)
    if not _holds_profiles_at(snapshot.real):
        return refuse(_Code.NO_IDENTITY, copied)
    if not stat.S_ISLNK(snapshot.entry.st_mode):
        return refuse(_Code.NOT_LINKED, copied)
    if not in_identity_store(snapshot.real):
        return refuse(_Code.NOT_IN_STORE, copied)
    if bound is None:
        return refuse(_Code.NOT_BOUND, copied, bound_elsewhere(dirs, snapshot))
    now = pin_of(snapshot)
    if bound != now:
        pins = PinDetails(bound_to=bound.store_entry, links_to=now.store_entry)
        return settle(
            RefusedProjectDir(
                candidate,
                _Code.PIN_MISMATCH,
                refusal_text(_Code.PIN_MISMATCH, pins),
                None if copied is None else strip_control(copied),
                bound_to=strip_control(pins.bound_to),
            )
        )
    return snapshot.real
