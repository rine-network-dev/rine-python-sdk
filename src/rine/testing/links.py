"""A project ``.rine`` link the SDK accepts, for tests of anything that resolves a config dir.

The Python SDK only reads ``bound-dirs.json``; this writes the same literal format that
rine-core's ``test/bound-dirs.test.ts`` pins for its writer. Everything lands under ``$HOME``
(the registry in ``~/.config/rine``, the store in ``~/.config/rine-ids``), so a test points
``HOME`` at a temporary directory first. For tests only.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from rine._bound_dirs import bound_dir_key, bound_dirs_path, pin_of, snapshot_link
from rine._config_location import PROFILES_FILE, identity_store_dir
from rine._identity_file import IDENTITY_FILE


def write_registry(body: dict[str, Any]) -> None:
    """Write ``body`` as the registry under ``$HOME``, 0600."""
    path = Path(bound_dirs_path())
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_text(json.dumps(body))
    os.chmod(path, 0o600)


def read_registry() -> dict[str, Any]:
    """The raw registry under ``$HOME``; an empty one when there is none."""
    path = Path(bound_dirs_path())
    body: dict[str, Any] = json.loads(path.read_text()) if path.exists() else {"dirs": {}}
    return body


def bind_link(dot_rine: Path | str) -> None:
    """Add the link ``dot_rine`` as it is now to the registry under ``$HOME``."""
    body = read_registry()
    entry = pin_of(snapshot_link(str(dot_rine)))
    record = {"dev": entry.dev, "ino": entry.ino, "store_entry": entry.store_entry}
    body["dirs"][bound_dir_key(str(dot_rine))] = record
    write_registry(body)


def linked_project(home: Path) -> tuple[Path, str]:
    """Bind ``<home>/work/.rine`` to a fresh store entry; return the link and the entry's path."""
    store = Path(identity_store_dir()) / "entry"
    store.mkdir(parents=True, mode=0o700)
    (store / PROFILES_FILE).write_text("{}")
    identity = {"home": os.path.realpath(store), "created_at": "2026-11-22T00:00:00Z"}
    (store / IDENTITY_FILE).write_text(json.dumps(identity))
    link = home / "work" / ".rine"
    link.parent.mkdir()
    link.symlink_to(store)
    bind_link(link)
    return link, os.path.realpath(store)


def repoint_link(link: Path) -> None:
    """Re-point ``link`` at an empty store entry, as a swap after the walk would."""
    other = Path(identity_store_dir()) / "other"
    other.mkdir(mode=0o700)
    link.unlink()
    link.symlink_to(other)
