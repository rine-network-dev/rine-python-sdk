"""One typed call per space route, on the SDK's sync HTTP client.

The async client runs these same calls on a worker thread
(:func:`rine._mls.bridge.with_sync_http`), so there is one implementation of the protocol. A
refusal arrives as the typed error its code names (:mod:`rine._spaces.server_errors`).
"""

from __future__ import annotations

from enum import StrEnum
from typing import TYPE_CHECKING, Any, Literal

from rine._spaces.wire import SpaceKeys, SpaceRead
from rine._spaces.wire_entries import (
    ChangesPage,
    EntriesPage,
    EntryLog,
    PruneResult,
    PurgeResult,
    UsageRead,
    VersionRead,
)
from rine._utils import to_base64url

if TYPE_CHECKING:
    from collections.abc import Sequence

    from rine._http import SyncHttpClient
    from rine._spaces.wire_requests import EnvelopeUpload, EpochClaim, WriteVersion

MAX_ENVELOPES_PER_POST = 50


class Versions(StrEnum):
    """Which versions an entry log lists.

    A verifier always asks for ``ALL``: tombstones carry the chain links, so a listing without
    them reads as a broken chain.
    """

    ALL = "all"
    LIVE = "live"


class SpaceApi:
    """The space of one group, as one agent sees it."""

    def __init__(
        self, http: SyncHttpClient, group_id: str, *, headers: dict[str, str] | None = None
    ) -> None:
        """Call the routes under ``/groups/{group_id}/space`` with ``headers`` on each."""
        self._http = http
        self._base = f"/groups/{group_id}/space"
        self._headers = headers

    def create(
        self,
        history: Literal["full", "from_join"],
        epoch: EpochClaim,
        path_key_commitment: bytes,
        envelope: EnvelopeUpload,
    ) -> SpaceRead:
        """Make the group's space at epoch 0, with the creator's own envelope."""
        body = {
            "history": history,
            "epoch": epoch.to_wire(),
            "path_key_commitment": to_base64url(path_key_commitment),
            "envelope": envelope.to_wire(),
        }
        return SpaceRead.model_validate(self._call("POST", "", json_body=body))

    def get(self) -> SpaceRead:
        """The space's state."""
        return SpaceRead.model_validate(self._call("GET", ""))

    def keys(self) -> SpaceKeys:
        """The epochs, the caller's envelope candidates and the seats still without keys."""
        return SpaceKeys.model_validate(self._call("GET", "/keys"))

    def post_envelopes(self, envelopes: Sequence[EnvelopeUpload]) -> None:
        """Store up to :data:`MAX_ENVELOPES_PER_POST` envelopes; all of them or none."""
        if not 0 < len(envelopes) <= MAX_ENVELOPES_PER_POST:
            raise ValueError(f"an envelope batch holds 1 to {MAX_ENVELOPES_PER_POST} envelopes")
        body = {"envelopes": [item.to_wire() for item in envelopes]}
        self._call("POST", "/keys/envelopes", json_body=body)

    def reject_envelope(self, max_epoch: int, sender_agent_id: str) -> None:
        """Report that every envelope of ``sender_agent_id`` at ``max_epoch`` failed to open."""
        body = {"max_epoch": max_epoch, "sender_agent_id": sender_agent_id}
        self._call("POST", "/keys/envelopes/reject", json_body=body)

    def post_epoch(self, epoch: int, claim: EpochClaim, envelope: EnvelopeUpload) -> None:
        """Rotate to ``epoch``, with the rotator's own envelope."""
        body = {"epoch": epoch, **claim.to_wire(), "envelope": envelope.to_wire()}
        self._call("POST", "/epochs", json_body=body)

    def entries(self, cursor: str | None = None, limit: int | None = None) -> EntriesPage:
        """One page of entries, each with its current version."""
        params = {"cursor": cursor, "limit": limit}
        return EntriesPage.model_validate(self._call("GET", "/entries", params=_set(params)))

    def entry(self, path_tag: str, versions: Versions = Versions.ALL) -> EntryLog:
        """The log of one entry."""
        params = {"versions": versions.value}
        return EntryLog.model_validate(self._call("GET", f"/entries/{path_tag}", params=params))

    def put(
        self,
        path_tag: str,
        write: WriteVersion,
        *,
        if_match: int | None = None,
        if_none_match: bool = False,
    ) -> VersionRead:
        """Write a version: after version ``if_match``, or as the first of a new entry."""
        if (if_match is not None) == if_none_match:
            raise ValueError("a write names exactly one of if_match and if_none_match")
        precondition = {"If-None-Match": "*"} if if_none_match else {"If-Match": f'"{if_match}"'}
        reply = self._call(
            "PUT", f"/entries/{path_tag}", json_body=write.to_wire(), extra=precondition
        )
        return VersionRead.model_validate(reply)

    def purge(self, path_tag: str, tombstone: WriteVersion) -> PurgeResult:
        """Purge an entry's versions with a signed tombstone."""
        reply = self._call("POST", f"/entries/{path_tag}/purge", json_body=tombstone.to_wire())
        return PurgeResult.model_validate(reply)

    def purge_dry_run(self, path_tag: str) -> PurgeResult:
        """What a purge would free; it takes no body and changes nothing."""
        reply = self._call("POST", f"/entries/{path_tag}/purge", params={"dry_run": "true"})
        return PurgeResult.model_validate(reply)

    def prune(
        self,
        *,
        keep: int,
        path_tag: str | None = None,
        older_than_days: int | None = None,
        dry_run: bool = False,
    ) -> PruneResult:
        """Remove old versions of one entry, or of every entry, keeping the newest ``keep``."""
        body = _set(
            {
                "path_tag": path_tag,
                "keep": keep,
                "older_than_days": older_than_days,
                "dry_run": dry_run or None,
            }
        )
        return PruneResult.model_validate(self._call("POST", "/prune", json_body=body))

    def changes(self, since: int | None = None, limit: int | None = None) -> ChangesPage:
        """The change feed after sequence ``since``."""
        params = {"since": since, "limit": limit}
        return ChangesPage.model_validate(self._call("GET", "/changes", params=_set(params)))

    def usage(self) -> UsageRead:
        """The space's bytes by org and by entry."""
        return UsageRead.model_validate(self._call("GET", "/usage"))

    def _call(  # noqa: PLR0913 - one place that adds the group's path and headers
        self,
        method: Literal["GET", "POST", "PUT"],
        suffix: str,
        *,
        json_body: Any = None,
        params: dict[str, Any] | None = None,
        extra: dict[str, str] | None = None,
    ) -> Any:
        headers = {**(self._headers or {}), **(extra or {})} or None
        return self._http.request(
            method,
            f"{self._base}{suffix}",
            params=params,
            json_body=json_body,
            extra_headers=headers,
        )


def _set(values: dict[str, Any]) -> dict[str, Any]:
    """``values`` without the members that are ``None``."""
    return {key: value for key, value in values.items() if value is not None}
