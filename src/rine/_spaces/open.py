"""Putting a space session together from what a client knows, for one call.

Both clients build a :class:`SpaceCall` (who acts, in which group, with which state) and open a
session from it over a sync HTTP client: the sync client's own, or the short-lived one the async
client lends a worker thread.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from rine._spaces.api import SpaceApi
from rine._spaces.identity import HttpKeyDirectory, space_identity
from rine._spaces.notice import SPACE_UPDATE_TYPE
from rine._spaces.session import SpaceSession, SpaceTarget

if TYPE_CHECKING:
    from rine._http import SyncHttpClient
    from rine._recipient import GroupTarget
    from rine.local_files.space_state import SpaceStateStore


@dataclass(frozen=True, slots=True)
class SpaceCall:
    """What a client resolved before it ran one space call."""

    config_dir: str
    agent_id: str
    headers: dict[str, str] | None
    state: SpaceStateStore
    target: SpaceTarget


def space_target(group: GroupTarget) -> SpaceTarget:
    """The group a space call works on, from the group a client resolved."""
    return SpaceTarget(group.id, group.handle or group.id)


def _notice_body(http: SyncHttpClient, call: SpaceCall, payload: dict[str, Any]) -> dict[str, Any]:
    """The group post that announces a write, encrypted in the group's own mode."""
    from rine._group_send import encrypt_for_group_sync, group_message_body

    result, group = encrypt_for_group_sync(
        http, call.config_dir, call.agent_id, call.target.group_handle, payload
    )
    return group_message_body(result, group, SPACE_UPDATE_TYPE)


def open_session(http: SyncHttpClient, call: SpaceCall) -> SpaceSession:
    """The space of ``call.target`` as ``call.agent_id`` works on it over ``http``.

    Raises:
        CryptoError: The acting agent's keys are missing or unreadable.
    """
    return SpaceSession(
        http=http,
        api=SpaceApi(http, call.target.group_id, headers=call.headers),
        me=space_identity(call.config_dir, call.agent_id),
        directory=HttpKeyDirectory(http),
        state=call.state,
        target=call.target,
        seal_notice=lambda payload: _notice_body(http, call, payload),
        headers=call.headers,
    )
