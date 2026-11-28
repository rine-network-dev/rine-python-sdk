"""The funnel secret store: paths, modes, the create transaction and its refusals."""

from __future__ import annotations

import json
import os
import socket
import stat
import subprocess
import sys
import time

import pytest

from rine._atomic_file import write_via_temp
from rine._config import _ensure_dir
from rine._funnel_create import hook_secret_transaction
from rine._funnel_secrets import hook_secret_path, load_hook_secret, save_hook_secret
from rine.errors import HookCreateInProgressError, HookSecretStoreError

from .funnel_world import AGENT_ID, mode, secret_file, store


@pytest.fixture
def umask():
    """Run a test under a chosen umask, restoring the process's own."""
    previous = os.umask(0o022)
    yield os.umask
    os.umask(previous)


def test_ensure_dir_when_several_levels_are_missing_then_each_is_0700(tmp_path, umask):
    umask(0)

    _ensure_dir(str(tmp_path / "a" / "b" / "c"))

    assert [mode(str(tmp_path / p)) for p in ("a", "a/b", "a/b/c")] == [0o700] * 3


@pytest.mark.parametrize("bits", [0o000, 0o077])
def test_save_when_umask_is_odd_then_modes_are_still_0600_and_0700(tmp_config_dir, umask, bits):
    umask(bits)

    path = save_hook_secret(tmp_config_dir, AGENT_ID, "orders", "a" * 64)

    assert mode(path) == 0o600
    assert mode(os.path.dirname(path)) == 0o700
    assert mode(os.path.join(tmp_config_dir, "funnel")) == 0o700


def test_save_when_the_dirs_already_exist_loose_then_they_are_tightened(tmp_config_dir):
    path = store(tmp_config_dir, "orders", "old")
    os.chmod(os.path.dirname(path), 0o755)
    os.chmod(os.path.join(tmp_config_dir, "funnel"), 0o755)

    save_hook_secret(tmp_config_dir, AGENT_ID, "orders", "a" * 64)

    assert mode(os.path.dirname(path)) == 0o700
    assert mode(os.path.join(tmp_config_dir, "funnel")) == 0o700


def test_hook_secret_path_when_the_agent_id_is_upper_case_then_it_is_lowered():
    upper = "ABCDEF01-1111-2222-3333-444444444444"

    assert hook_secret_path("cfg", upper, "orders") == os.path.join(
        "cfg", "funnel", upper.lower(), "orders.secret"
    )


@pytest.mark.parametrize(
    ("agent", "name"), [("..", "orders"), (AGENT_ID, "../x"), (AGENT_ID, "A")]
)
def test_hook_secret_path_when_an_id_is_not_valid_then_it_raises(agent, name):
    with pytest.raises(ValueError, match=r"agent id must|hook name must"):
        hook_secret_path("cfg", agent, name)


def test_load_when_the_secret_is_a_fifo_then_it_is_absent_not_a_hang(tmp_config_dir):
    path = secret_file(tmp_config_dir, "orders")
    os.makedirs(os.path.dirname(path))
    os.mkfifo(path)

    assert load_hook_secret(tmp_config_dir, AGENT_ID, "orders") is None


def test_transaction_when_the_block_raises_then_a_whitespace_prior_is_restored_exactly(
    tmp_config_dir,
):
    path = store(tmp_config_dir, "orders", " abc \r\n")

    with pytest.raises(RuntimeError), hook_secret_transaction(tmp_config_dir, AGENT_ID, "orders"):
        raise RuntimeError("post failed")

    with open(path, "rb") as handle:
        assert handle.read() == b" abc \r\n"
    assert mode(path) == 0o600


def test_transaction_when_a_second_create_overlaps_then_it_fails_and_the_first_is_intact(
    tmp_config_dir,
):
    with hook_secret_transaction(tmp_config_dir, AGENT_ID, "orders") as first:
        with pytest.raises(HookCreateInProgressError) as busy:
            with hook_secret_transaction(tmp_config_dir, AGENT_ID, "orders"):
                pytest.fail("the second create must not start")

        lock = f"{first.stored_at}.lock"
        assert busy.value.path == lock
        assert str(busy.value).startswith(
            f"Another create of hook 'orders' for agent {AGENT_ID} is in progress; "
            "retry when it finishes."
        )
        assert lock in str(busy.value)
        assert "10 minutes" in str(busy.value)
        assert load_hook_secret(tmp_config_dir, AGENT_ID, "orders") == first.secret

    assert not os.path.exists(f"{first.stored_at}.lock")


def _plant_lock(config_dir: str, *, host: str, pid: int) -> str:
    """A create lock written a second ago by ``pid`` on ``host``, as a create that died leaves it."""
    lock = f"{secret_file(config_dir, 'orders')}.lock"
    os.makedirs(os.path.dirname(lock), exist_ok=True)
    body = {"pid": pid, "host": host, "acquired_at": int(time.time() * 1000), "token": "t"}
    with open(lock, "w") as handle:
        json.dump(body, handle)
    return lock


def _dead_pid() -> int:
    child = subprocess.Popen([sys.executable, "-c", "pass"])
    child.wait()
    return child.pid


def test_transaction_when_the_holder_died_on_this_host_then_the_lock_is_taken_over_at_once(
    tmp_config_dir,
):
    _plant_lock(tmp_config_dir, host=socket.gethostname(), pid=_dead_pid())

    with hook_secret_transaction(tmp_config_dir, AGENT_ID, "orders") as stored:
        assert load_hook_secret(tmp_config_dir, AGENT_ID, "orders") == stored.secret


@pytest.mark.parametrize(
    ("host", "pid"),
    [(socket.gethostname(), os.getpid()), ("another-host", 0x7FFFFFFE)],
    ids=["holder-alive-here", "holder-on-another-host"],
)
def test_transaction_when_the_holder_may_be_alive_then_a_young_lock_is_kept(
    tmp_config_dir, host, pid
):
    lock = _plant_lock(tmp_config_dir, host=host, pid=pid)

    with pytest.raises(HookCreateInProgressError):
        with hook_secret_transaction(tmp_config_dir, AGENT_ID, "orders"):
            pytest.fail("a live holder's lock must not be taken")

    assert os.path.exists(lock)


def test_transaction_when_the_prior_is_not_utf8_then_it_aborts_and_the_prior_is_untouched(
    tmp_config_dir,
):
    path = store(tmp_config_dir, "orders", "")
    with open(path, "wb") as handle:
        handle.write(b"\xff\xfe\x00")

    with pytest.raises(HookSecretStoreError) as refused:
        with hook_secret_transaction(tmp_config_dir, AGENT_ID, "orders"):
            pytest.fail("the create must not start")

    assert str(refused.value).startswith(f"Cannot read the existing hook secret at {path}: ")
    assert str(refused.value).endswith("; the create was not attempted.")
    with open(path, "rb") as handle:
        assert handle.read() == b"\xff\xfe\x00"
    assert not os.path.exists(f"{path}.lock")


def test_transaction_when_the_prior_is_a_fifo_then_it_aborts_instead_of_hanging(tmp_config_dir):
    path = secret_file(tmp_config_dir, "orders")
    os.makedirs(os.path.dirname(path))
    os.mkfifo(path)

    with pytest.raises(HookSecretStoreError, match="not a regular file"):
        with hook_secret_transaction(tmp_config_dir, AGENT_ID, "orders"):
            pytest.fail("the create must not start")


def test_transaction_when_a_crashed_writer_left_temp_files_then_they_are_swept(tmp_config_dir):
    path = store(tmp_config_dir, "orders", "old")
    mine = f"{path}.0123456789abcdef.tmp"
    other = f"{os.path.dirname(path)}/other.secret.0123456789abcdef.tmp"
    for leftover in (mine, other):
        with open(leftover, "w") as handle:
            handle.write("partial")

    with hook_secret_transaction(tmp_config_dir, AGENT_ID, "orders"):
        pass

    assert not os.path.exists(mine)
    assert os.path.exists(other)


def _dirs_fsynced(monkeypatch, tmp_path, **kwargs):
    synced = []
    real = os.fsync
    monkeypatch.setattr(os, "fsync", lambda fd: (synced.append(os.fstat(fd).st_mode), real(fd)))
    write_via_temp(str(tmp_path / "f"), lambda handle: handle.write(b"x"), **kwargs)
    return any(stat.S_ISDIR(m) for m in synced)


def test_write_via_temp_when_sync_dir_is_set_then_the_directory_is_fsynced(tmp_path, monkeypatch):
    assert _dirs_fsynced(monkeypatch, tmp_path, sync_dir=True)


def test_write_via_temp_when_sync_dir_is_not_set_then_only_the_file_is_fsynced(
    tmp_path, monkeypatch
):
    assert not _dirs_fsynced(monkeypatch, tmp_path)
