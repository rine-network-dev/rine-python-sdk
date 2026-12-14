"""One agent working on one group's space for the length of a call.

The session holds what every verb needs: the routes, who is acting, the key directory, the state
store, and the sealer that turns a write's notice into a group post. A session is cheap and made
per call, because the async client gives each call its own short-lived HTTP client; what must
outlive a call (the space id, the high-water marks, the ring cache) lives in the target and the
state store.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, TypeVar

from rine._spaces.ring import current_ring
from rine._spaces.ring_model import RingContext
from rine._spaces.server_errors import (
    RotationRequiredError,
    StaleEpochError,
    VersionConflictError,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from rine._http import SyncHttpClient
    from rine._spaces.api import SpaceApi
    from rine._spaces.envelope_body import EnvelopeKeys
    from rine._spaces.notice import NoticeSealer
    from rine._spaces.ring_model import KeyDirectory, SpaceIdentity
    from rine.local_files.space_state import SpaceStateStore

T = TypeVar("T")

#: A write the server refuses because the keys or the entry moved on since they were read.
_MOVED_ON = (StaleEpochError, RotationRequiredError, VersionConflictError)


@dataclass(slots=True)
class SpaceTarget:
    """The group whose space is worked on; ``space_id`` is read from the server once."""

    group_id: str
    group_handle: str
    space_id: str | None = None


@dataclass(frozen=True, slots=True)
class SpaceSession:
    """The space of one group as one agent works on it, over one sync HTTP client."""

    http: SyncHttpClient
    api: SpaceApi
    me: SpaceIdentity
    directory: KeyDirectory
    state: SpaceStateStore
    target: SpaceTarget
    seal_notice: NoticeSealer
    headers: dict[str, str] | None = None

    @property
    def space_id(self) -> str:
        """The space's id; one read of the space the first time it is needed."""
        if self.target.space_id is None:
            self.target.space_id = self.api.get().space_id
        return self.target.space_id

    def ring(self) -> EnvelopeKeys:
        """The caller's keys at the newest epoch, after any rotation and fill the server is due."""
        ctx = RingContext(self.space_id, self.api, self.me, self.directory, self.state)
        return current_ring(ctx)[1]


def with_retry(attempt: Callable[[], T], *, if_version: int | None) -> T:
    """Run a write, and once more when the keys or the entry moved on under it.

    A caller who named the version it writes after (``if_version``) asked for exactly that
    precondition, so a conflict is theirs to handle and nothing is retried. Without one, the
    write is rebuilt from fresh keys and a fresh log.
    """
    try:
        return attempt()
    except _MOVED_ON:
        if if_version is not None:
            raise
    return attempt()
