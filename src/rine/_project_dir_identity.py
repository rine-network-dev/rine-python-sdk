"""Who a project ``.rine/`` would make this process: the handle, agent and org it records.

The twin of ``rine-core/src/project-dir-identity.ts``. A notice that names a refused folder says
this, so the reader can tell whether it is theirs.
"""

from __future__ import annotations

import os

from rine._config_location import PROFILES_FILE
from rine._identity_file import MAX_IDENTITY_BYTES, IdentityFileError, read_project_identity_file
from rine._owned_file import OwnedFileError, read_owned_json
from rine._terminal_text import strip_control


def _text(value: object) -> str | None:
    stripped = strip_control(value) if isinstance(value, str) else ""
    return stripped or None


def project_dir_identity(directory: str) -> tuple[str | None, str | None, str | None]:
    """The handle, agent id and org id ``directory`` names; ``None`` where it does not say."""
    try:
        identity = read_project_identity_file(directory)
    except IdentityFileError:
        identity = None
    try:
        profiles = read_owned_json(os.path.join(directory, PROFILES_FILE), MAX_IDENTITY_BYTES)
    except OwnedFileError:
        profiles = None
    default = profiles.get("default") if isinstance(profiles, dict) else None
    profile = default if isinstance(default, dict) else {}
    return (
        _text(identity.handle if identity else None),
        _text(profile.get("agent_id")),
        _text(profile.get("org_id")),
    )


def describe_project_dir_identity(directory: str) -> str:
    """``handle h, agent a, org o``, saying which of them the dir does not record."""
    labels = ("handle", "agent", "org")
    named = project_dir_identity(directory)
    return ", ".join(
        f"{label} {value or '(none recorded)'}" for label, value in zip(labels, named, strict=True)
    )
