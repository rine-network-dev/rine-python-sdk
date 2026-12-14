"""Make this agent's next post in a group rotate its sender key, touching nothing else.

A host that keeps an agent's local state somewhere else and puts it back before
each call can lose the last write of a send: the post reached the server, the
ratchet advance did not reach the host's store. The restored chain then sits one
or more steps behind the wire, and the next post would seal at an index members
who opened the first one have already passed. They cannot open it.

:func:`rine._sender_key_ops.delete_sender_key` is the wrong tool: it removes the
whole group file, every peer key this agent ingested included, and writes the
retirement marker that refuses later ingests. What the recovery needs is smaller.
The OWN rows are marked past the rotation age, so the existing
:func:`rine._crypto.sender_keys.needs_rotation` check in
:func:`rine._sender_key_ops.get_or_create_sender_key_sync` fires on the next send:
a fresh key, distributed to every member, with the one superseded own row kept
below it for this agent's own self-read exactly as any other rotation keeps it.

The mark is the only change. It forges no key material, so a row that was in step
stays valid, and a second call changes nothing a first did not. There is no
TypeScript twin: no TypeScript surface restores state between calls.
"""

from __future__ import annotations

import time

from rine._crypto.sender_keys import ROTATION_AGE_MS
from rine._crypto.sender_keys_helpers import load_sender_key_states, save_sender_key_state
from rine._crypto.sender_keys_store import with_sender_key_states, with_sender_key_states_sync


def _age_own_rows(config_dir: str, agent_id: str, group_id: str) -> bool:
    """Mark every own row past the rotation age and save; whether anything was marked.

    The caller holds the state file's lock across this call.
    """
    states = load_sender_key_states(config_dir, agent_id, group_id)
    own = agent_id.lower()
    aged_at = int(time.time() * 1000) - ROTATION_AGE_MS - 1
    changed = False
    for state in states:
        if state.sender_agent_id.lower() != own:
            continue
        if state.created_at is None or state.created_at > aged_at:
            state.created_at = aged_at
            changed = True
    if changed:
        save_sender_key_state(config_dir, agent_id, group_id, states)
    return changed


def force_own_sender_key_rotation_sync(config_dir: str, agent_id: str, group_id: str) -> bool:
    """Rotate this agent's own sender key for one group on its next post, from a thread.

    Peer keys, the cached message keys and the retirement marker are left as they
    are. The read-modify-write is one region of the state file's thread lock, so it
    cannot lose an advance a concurrent decrypt makes. Never call it from a
    coroutine: use :func:`force_own_sender_key_rotation`.

    Args:
        config_dir: Config directory path.
        agent_id: The posting agent's UUID.
        group_id: The rine group UUID.

    Returns:
        True when an own key was marked, False when this agent holds none for the
        group, so its next post makes one anyway.
    """
    with with_sender_key_states_sync(config_dir, agent_id, group_id):
        return _age_own_rows(config_dir, agent_id, group_id)


async def force_own_sender_key_rotation(config_dir: str, agent_id: str, group_id: str) -> bool:
    """Rotate this agent's own sender key for one group on its next post.

    The coroutine twin of :func:`force_own_sender_key_rotation_sync`, holding both
    tiers of the state file's lock.

    Args:
        config_dir: Config directory path.
        agent_id: The posting agent's UUID.
        group_id: The rine group UUID.

    Returns:
        True when an own key was marked, False when this agent holds none for the
        group, so its next post makes one anyway.
    """
    async with with_sender_key_states(config_dir, agent_id, group_id):
        return _age_own_rows(config_dir, agent_id, group_id)
