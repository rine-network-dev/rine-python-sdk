"""The space operations of :class:`rine.RineClient`: ``client.space(group)`` and its verbs.

The protocol is the sync one in :mod:`rine._spaces`, run on a worker thread so the async and
sync clients share one implementation.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Literal, TypeVar

from rine._mls.bridge import with_sync_http
from rine._spaces.create import create_space
from rine._spaces.manage import prune_versions, space_changes, space_usage
from rine._spaces.open import SpaceCall, open_session, space_target
from rine._spaces.read import get_file, list_entries, version_log
from rine._spaces.remove import remove_file
from rine._spaces.restore import restore_version
from rine._spaces.write import put_file
from rine.local_files.space_state import MemorySpaceState

if TYPE_CHECKING:
    from collections.abc import Callable

    from rine._spaces.public import (
        PruneResult,
        RmResult,
        SpaceChanges,
        SpaceEntry,
        SpaceFile,
        SpaceInfo,
        SpaceUsage,
        SpaceVersion,
    )
    from rine._spaces.session import SpaceSession, SpaceTarget
    from rine.local_files.space_state import SpaceStateStore

T = TypeVar("T")


class AsyncSpace:
    """The shared space of one group, as one agent works on it. Nothing is read until a call."""

    def __init__(self, client: Any, group: str, state: SpaceStateStore, agent: str | None) -> None:
        """Work on the space of ``group``; see :meth:`AsyncSpaceMixin.space`."""
        self._client = client
        self._group = group
        self._state = state
        self._agent = agent
        self._target: SpaceTarget | None = None

    async def _run(self, work: Callable[[SpaceSession], T]) -> T:
        agent_id = await self._client._resolve_agent_id(self._agent)
        if self._target is None:
            self._target = space_target(await self._client.resolve_group(self._group, self._agent))
        call = SpaceCall(
            self._client._config_dir.path,
            agent_id,
            self._client._actor_header_dict(agent_id),
            self._state,
            self._target,
        )
        return await with_sync_http(self._client, lambda http: work(open_session(http, call)))

    async def create(self, history: Literal["full", "from_join"] = "full") -> SpaceInfo:
        """Make the group's space (a group admin; the group must be closed)."""
        return await self._run(lambda s: create_space(s, history))

    async def ls(self) -> list[SpaceEntry]:
        """The files of the space: path, name, size, author and verification, decrypted here."""
        return await self._run(list_entries)

    async def get(self, path: str, *, version: int | None = None) -> SpaceFile:
        """The bytes of ``path`` (its newest verified version, or ``version``), opened here."""
        return await self._run(lambda s: get_file(s, path, version))

    async def put(
        self,
        path: str,
        data: bytes,
        *,
        media_type: str | None = None,
        note: str | None = None,
        if_version: int | None = None,
    ) -> SpaceEntry:
        """Write ``data`` as the next version of ``path``.

        With ``if_version`` the write succeeds only if that is the newest version; without it,
        a write that loses a race is rebuilt and tried once more.
        """
        return await self._run(lambda s: put_file(s, path, data, media_type, note, if_version))

    async def rm(self, path: str, *, purge: bool = False, note: str | None = None) -> RmResult:
        """Delete ``path`` (its history stays), or with ``purge`` remove every version of it."""
        return await self._run(lambda s: remove_file(s, path, purge=purge, note=note))

    async def log(self, path: str | None = None) -> list[SpaceVersion]:
        """The versions of ``path``, oldest first; with no path, of every entry."""
        return await self._run(lambda s: version_log(s, path))

    async def restore(self, path: str, version: int) -> SpaceEntry:
        """Write version ``version`` of ``path`` again as its newest version."""
        return await self._run(lambda s: restore_version(s, path, version))

    async def prune(
        self,
        path: str | None = None,
        *,
        keep: int,
        older_than_days: int | None = None,
        dry_run: bool = False,
    ) -> PruneResult:
        """Remove old versions of ``path`` (or of every entry), keeping the newest ``keep``."""
        return await self._run(
            lambda s: prune_versions(s, path, keep, older_than_days, dry_run=dry_run)
        )

    async def usage(self) -> SpaceUsage:
        """The space's bytes by org and by entry."""
        return await self._run(space_usage)

    async def changes(self, since: int | None = None, limit: int | None = None) -> SpaceChanges:
        """The change feed after sequence ``since``."""
        return await self._run(lambda s: space_changes(s, since, limit))


class AsyncSpaceMixin:
    """``client.space(group)`` for the async client."""

    _space_state: SpaceStateStore | None = None

    def _default_space_state(self) -> SpaceStateStore:
        """The state every space of this client shares unless a call passes its own."""
        if self._space_state is None:
            self._space_state = MemorySpaceState()
        return self._space_state

    def space(
        self,
        group: str,
        *,
        state: SpaceStateStore | None = None,
        agent: str | None = None,
    ) -> AsyncSpace:
        """The shared space of a group; no request is made until a verb is called.

        Args:
            group: Group id, handle or bare name.
            state: Where high-water marks and the key ring are kept between calls. Defaults to
                memory shared by this client; pass ``rine.local_files.ConfigDirSpaceState`` to
                keep them across runs.
            agent: Agent to act as; it must hold a seat in the group.
        """
        return AsyncSpace(
            self, group, state if state is not None else self._default_space_state(), agent
        )
