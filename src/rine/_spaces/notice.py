"""The group post that announces a space write.

The server forces the post's type and target; the client encrypts it in the group's own mode and
hands it over inside the write, so the write and its notice commit together or not at all. The
payload names no path and no file name: a member who is not looking at the space learns only that
something changed, and a reader acts on the verified listing, never on a notice. A notice a client
receives is a pending claim of the same kind: it names a version without proof that any row carries
it, so it is held apart from the high-water marks until a read of the log can judge it.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from rine._spaces.errors import VersionStatus
from rine._utils import to_base64url
from rine.local_files.space_state import HighWater, NoticeMark

if TYPE_CHECKING:
    from collections.abc import Sequence

    from rine._spaces.chain import RowVerdict
    from rine._spaces.rows import VersionRow
    from rine.local_files.space_state import SpaceStateStore
    from rine.types import DecryptedMessage

#: The type of the group post a write announces itself with.
SPACE_UPDATE_TYPE = "rine.v1.space_update"


class NoticeKind(StrEnum):
    """What a notice says happened to the entry."""

    WRITE = "write"
    DELETE = "delete"
    RESTORE = "restore"
    PURGE = "purge"


#: Seals a notice payload into the body of a group post, in the group's own encryption mode.
NoticeSealer = Callable[[dict[str, Any]], Mapping[str, Any]]


def ingest_space_notice(state: SpaceStateStore, msg: DecryptedMessage) -> bool:
    """Hold the notice a received space post announces as pending; ``True`` when one was.

    Only a verified, decrypted post of the notice type counts, and its ``space_id`` must be the
    group it arrived in (the space id is the group id), so a member of one group cannot reach
    another's space. The notice is attributed to the key id its signature verified under, never
    to the id the sender posted, and one at or below the entry's high-water mark is not kept: the
    verified chain already pins it. Anything else is ignored without a word.
    """
    if msg.type != SPACE_UPDATE_TYPE or not msg.verified or msg.plaintext is None:
        return False
    if msg.group_id is None or msg.envelope is None:
        return False
    try:
        body = json.loads(msg.plaintext)
    except (ValueError, RecursionError):
        return False
    if not isinstance(body, dict):
        return False
    space_id, path_tag = body.get("space_id"), body.get("path_tag")
    n, version_hash = body.get("n"), body.get("version_hash")
    if not (isinstance(space_id, str) and isinstance(path_tag, str)):
        return False
    if not (type(n) is int and n >= 1 and isinstance(version_hash, str)):
        return False
    group_id = str(msg.group_id).lower()
    if space_id.lower() != group_id:
        return False
    held = state.high_water(group_id, path_tag)
    if held is not None and n <= held.n:
        return False
    state.record_notice(group_id, path_tag, NoticeMark(n, version_hash, msg.envelope.kid))
    return True


def settle_notices(
    rows: Sequence[VersionRow], statuses: Sequence[RowVerdict], notices: Sequence[NoticeMark]
) -> tuple[list[HighWater], list[NoticeMark]]:
    """Sort pending notices against a listing: which it can check, and which are settled.

    A notice above the listing's head stays pending, because the listing cannot show it yet. One
    whose row is present is settled, and also checked unless that row is verified and signed by
    another member: a member cannot speak for a version another member signed. A notice whose row
    is absent from a listing that reaches past it is checked and stays pending, so it alarms on
    every read until the server serves that row.

    Returns:
        The marks to check the listing against (a rollback if one is missing or differs), and the
        notices to drop from the store.
    """
    by_n = {row.n: row for row in rows}
    status_of = {verdict.n: verdict.status for verdict in statuses}
    head = max(by_n, default=0)
    checked: list[HighWater] = []
    settled: list[NoticeMark] = []
    for notice in notices:
        if notice.n > head:
            continue
        row = by_n.get(notice.n)
        if row is not None:
            settled.append(notice)
        speaks_for_another = (
            row is not None
            and status_of[notice.n] is VersionStatus.VERIFIED
            and row.author_kid != notice.author_kid
        )
        if not speaks_for_another:
            checked.append(HighWater(notice.n, notice.version_hash))
    return checked, settled


def notice_payload(  # noqa: PLR0913 - the notice is these six facts and nothing else
    space_id: str,
    path_tag: str,
    n: int,
    version_hash: bytes,
    kind: NoticeKind,
    note: str | None,
) -> dict[str, Any]:
    """The cleartext of a notice, before it is sealed."""
    payload: dict[str, Any] = {
        "space_id": space_id,
        "path_tag": path_tag,
        "n": n,
        "version_hash": to_base64url(version_hash),
        "kind": kind.value,
    }
    if note is not None:
        payload["note"] = note
    return payload
