"""Creating and deleting a funnel hook under its per-name lock, twin of ``rine-core``'s hooks.ts.

The allocation of a hook is not idempotent, so its secret is on disk before the POST and put back
when the POST fails. Both that transaction and a delete take the same lock, without waiting: the
second caller fails at once instead of overwriting, or purging, what the first one just wrote.
"""

from __future__ import annotations

import contextlib
import os
import re
from contextlib import contextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING

from rine._config import _write_atomic
from rine._file_lock import FileLockTiming, file_lock
from rine._funnel_secrets import (
    generate_hook_secret,
    hook_secret_path,
    read_existing,
    require_agent_id,
    save_hook_secret,
    tighten_dirs,
)
from rine.errors import HOOK_CREATE_LOCK_STALE_MS, HookCreateInProgressError, HookSecretStoreError

if TYPE_CHECKING:
    from collections.abc import Iterator

#: Nobody waits: the lock is held across the network call.
_CREATE_LOCK = FileLockTiming(stale_ms=HOOK_CREATE_LOCK_STALE_MS, timeout_ms=0, poll_ms=0)


@dataclass(frozen=True)
class StoredHookSecret:
    """A new secret as saved: the value to hand to the caller once, and where it lives."""

    secret: str
    stored_at: str


@contextmanager
def hook_lock(config_dir: str, agent_id: str, name: str) -> Iterator[None]:
    """Hold the create lock of ``name`` for the block; a holder already there fails it at once.

    A lock whose holder died on this host is taken over at once; any other is a crashed create's
    once it is older than ``HOOK_CREATE_LOCK_STALE_MS``.

    Raises:
        HookCreateInProgressError: A create or a delete of this name holds the lock.
    """
    lock = f"{hook_secret_path(config_dir, agent_id, name)}.lock"

    def busy() -> HookCreateInProgressError:
        return HookCreateInProgressError(lock, name, require_agent_id(agent_id))

    with file_lock(lock, _CREATE_LOCK, busy):
        yield


def _read_prior(path: str) -> str | None:
    """The secret a create is about to replace; any read failure aborts the create."""
    try:
        return read_existing(path)
    except UnicodeDecodeError as exc:
        raise HookSecretStoreError.unreadable(path, "it is not valid UTF-8") from exc
    except OSError as exc:
        raise HookSecretStoreError.unreadable(path, exc.strerror or str(exc)) from exc


def _sweep_temp_files(path: str) -> None:
    """Remove the ``{name}.secret.<16hex>.tmp`` files that crashed writers left beside ``path``."""
    directory, base = os.path.split(path)
    leftover = re.compile(rf"{re.escape(base)}\.[0-9a-f]{{16}}\.tmp")
    for entry in os.scandir(directory):
        if leftover.fullmatch(entry.name):
            with contextlib.suppress(OSError):
                os.unlink(entry.path)


def _put_back(path: str, prior: str | None) -> None:
    """Restore what a failed create replaced; a file that cannot be put back is a leftover."""
    with contextlib.suppress(OSError):
        if prior is None:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)
        else:
            _write_atomic(path, prior, sync_dir=True)


@contextmanager
def hook_secret_transaction(
    config_dir: str, agent_id: str, name: str
) -> Iterator[StoredHookSecret]:
    """Save a new secret for ``name`` before the hook is allocated; restore the old on failure.

    The allocation is not idempotent, so the secret is on disk before the POST: a crash between
    the two never leaves a hook whose secret was lost. The block runs under the hook lock, so a
    second create of the name fails at once instead of overwriting the first one's secret.
    Whatever the block raises restores the prior secret of an existing name, or removes the new
    file of a new name.

    Raises:
        HookCreateInProgressError: Another create or delete of this name holds the lock.
        HookSecretStoreError: The secret already stored for the name cannot be read; nothing was
            written.
    """
    path = hook_secret_path(config_dir, agent_id, name)
    tighten_dirs(path)
    with hook_lock(config_dir, agent_id, name):
        prior = _read_prior(path)
        _sweep_temp_files(path)
        secret = generate_hook_secret()
        stored_at = save_hook_secret(config_dir, agent_id, name, secret)
        try:
            yield StoredHookSecret(secret, stored_at)
        except BaseException:
            _put_back(path, prior)
            raise
