"""A new process-wide table keyed by config dir or agent must say how it is evicted.

A host that makes a fresh config dir per call (the pocket fleet does) grows every
module-level dict or set keyed by that dir by one entry per call, for the life of the
process. This gate lists every such table in ``rine-sdk/src`` (an empty dict, set or list
filled at run time, or a module-level instance of a class in the same module that
starts one) and fails until each one has an entry below saying how it stays bounded.

An entry is a promise a test or a named function keeps:

* ``SELF_DROPPING``: the table drops an entry when its last holder leaves; the lock
  tests assert it is empty afterwards (``test_sender_key_state_race``,
  ``test_sender_key_send_race``).
* ``BOUNDED``: capped in size however many dirs or agents reach it.
* ``EVICTED``: ``evictor`` names the function that drops an agent's entries, and this
  gate resolves it.
* ``PROCESS_SCOPED``: not keyed by a dir or an agent.
* ``PENDING_G2``: the entries still waiting on the seam that evicts them. Each is evicted by
  ``evict_config_dir`` once it covers them; the change that adds that coverage deletes
  the entry and gives it a real one. Until then they are the known, listed leaks.
"""

from __future__ import annotations

import ast
import importlib
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src" / "rine"

_EMPTY_CONSTRUCTORS = frozenset(
    {"dict", "set", "list", "deque", "defaultdict", "OrderedDict", "Counter"}
    | {"WeakKeyDictionary", "WeakValueDictionary", "WeakSet"}
)


class Disposition(StrEnum):
    SELF_DROPPING = "self-dropping"
    BOUNDED = "bounded"
    EVICTED = "evicted"
    PROCESS_SCOPED = "process-scoped"
    PENDING_G2 = "pending-g2"


@dataclass(frozen=True)
class Entry:
    disposition: Disposition
    why: str
    evictor: str | None = None


def _pending(why: str) -> Entry:
    return Entry(Disposition.PENDING_G2, why)


REGISTRY: dict[tuple[str, str], Entry] = {
    ("_crypto/sender_keys_store.py", "_locks"): Entry(
        Disposition.SELF_DROPPING, "dropped by _leave when the last holder leaves"
    ),
    ("_crypto/sender_keys_thread_lock.py", "_thread_locks"): Entry(
        Disposition.SELF_DROPPING, "dropped by _release when the last holder leaves"
    ),
    ("_sk_negative_cache.py", "SENDER_KEY_NEGATIVE_CACHE"): Entry(
        Disposition.EVICTED,
        "bounded by NEGATIVE_MAX_ENTRIES and expiring; clear_agent drops one agent's misses",
        evictor="rine._sk_negative_cache:SenderKeyNegativeCache.clear_agent",
    ),
    ("_sk_negative_cache.py", "SENDER_KEY_ROW_FAILURES"): Entry(
        Disposition.BOUNDED, "capped at NEGATIVE_MAX_ENTRIES streaks, oldest first"
    ),
    ("_project_dir_notice.py", "_noticed"): Entry(
        Disposition.PROCESS_SCOPED,
        "one line per refused project dir the walk meets, not per call",
    ),
    ("_mls/heartbeat.py", "_last_heartbeat"): _pending("keyed (config dir, agent)"),
    ("_mls/catchup.py", "_last_attempt"): _pending("keyed (config dir, agent, group)"),
    ("_mls/topup.py", "_rescued_this_process"): _pending("keyed (config dir, agent)"),
    ("_mls/binding.py", "_allowed_by_actor"): _pending("keyed (config dir, actor)"),
    ("_mls/group_access.py", "_HELD"): _pending("keyed (config dir, agent, group)"),
    ("_mls/escrow_leaves.py", "_attempted"): _pending("keyed (config dir, agent, group, epoch)"),
    ("_mls/escrow_handoff.py", "_unreported"): _pending("keyed (config dir, agent, group)"),
    ("_mls/escrow_keys.py", "_cache"): _pending("keyed (config dir, agent)"),
    ("_mls/escrow_sweep.py", "_last_sweep"): _pending("keyed (config dir, agent)"),
    ("_mls/seat_sweep_backoff.py", "_stuck"): _pending("keyed (config dir, agent)"),
    ("_mls/settle_guard.py", "_settling"): _pending("keyed (config dir, agent)"),
}


def _call_name(call: ast.Call) -> str | None:
    func = call.func
    return func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)


def _is_empty_container(value: ast.expr) -> bool:
    """A literal or constructor that starts empty, to be filled at run time."""
    if isinstance(value, ast.Dict):
        return not value.keys
    if isinstance(value, ast.List | ast.Set):
        return not value.elts
    if isinstance(value, ast.Call):
        name = _call_name(value)
        return name == "defaultdict" or (
            name in _EMPTY_CONSTRUCTORS and not value.args and not value.keywords
        )
    return False


def _assignments(body: list[ast.stmt]) -> list[tuple[list[ast.expr], ast.expr]]:
    """``(targets, value)`` of every plain and annotated assignment with a value."""
    found: list[tuple[list[ast.expr], ast.expr]] = []
    for node in body:
        if isinstance(node, ast.Assign):
            found.append((node.targets, node.value))
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            found.append(([node.target], node.value))
    return found


def _classes_that_start_a_table(tree: ast.Module) -> set[str]:
    """Classes in this module whose ``__init__`` assigns an empty container to ``self``."""
    found: set[str] = set()
    for node in tree.body:
        if not isinstance(node, ast.ClassDef):
            continue
        for method in node.body:
            if not (isinstance(method, ast.FunctionDef) and method.name == "__init__"):
                continue
            for targets, value in _assignments(list(ast.walk(method))):
                on_self = any(
                    isinstance(t, ast.Attribute)
                    and isinstance(t.value, ast.Name)
                    and t.value.id == "self"
                    for t in targets
                )
                if on_self and _is_empty_container(value):
                    found.add(node.name)
    return found


def _module_level_tables() -> set[tuple[str, str]]:
    tables: set[tuple[str, str]] = set()
    for path in sorted(SRC.rglob("*.py")):
        tree = ast.parse(path.read_text())
        starters = _classes_that_start_a_table(tree)
        for targets, value in _assignments(tree.body):
            makes_one = _is_empty_container(value) or (
                isinstance(value, ast.Call)
                and isinstance(value.func, ast.Name)
                and value.func.id in starters
            )
            if makes_one:
                tables.update(
                    (path.relative_to(SRC).as_posix(), t.id)
                    for t in targets
                    if isinstance(t, ast.Name)
                )
    return tables


def test_every_module_level_table_when_listed_then_it_has_an_eviction_entry() -> None:
    unlisted = sorted(_module_level_tables() - REGISTRY.keys())

    assert not unlisted, (
        "a process-wide table keyed by config dir or agent grows by one entry per call on a"
        " host that makes a fresh dir per call. Add it to REGISTRY with how it is bounded or"
        f" evicted, or evict it: {unlisted}"
    )


def test_every_registry_entry_when_checked_then_it_names_a_table_that_still_exists() -> None:
    gone = sorted(REGISTRY.keys() - _module_level_tables())

    assert not gone, f"entries for tables that no longer exist, delete them: {gone}"


@pytest.mark.parametrize(
    "key", [k for k, e in REGISTRY.items() if e.disposition is Disposition.EVICTED], ids=str
)
def test_every_evicted_entry_when_resolved_then_its_evictor_is_callable(
    key: tuple[str, str],
) -> None:
    module_name, _, qualified = (REGISTRY[key].evictor or "").partition(":")
    target = importlib.import_module(module_name)
    for part in qualified.split("."):
        target = getattr(target, part)
    assert callable(target)


def test_the_pending_g2_entries_when_counted_then_they_are_the_eleven_of_seam_4b() -> None:
    pending = {
        key[0].removesuffix(".py")
        for key, e in REGISTRY.items()
        if e.disposition is Disposition.PENDING_G2
    }

    assert pending == {
        "_mls/heartbeat",
        "_mls/catchup",
        "_mls/topup",
        "_mls/binding",
        "_mls/group_access",
        "_mls/escrow_leaves",
        "_mls/escrow_handoff",
        "_mls/escrow_keys",
        "_mls/escrow_sweep",
        "_mls/seat_sweep_backoff",
        "_mls/settle_guard",
    }
