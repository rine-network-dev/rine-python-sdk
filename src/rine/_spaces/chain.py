"""Verifying one entry's version listing: the hash chain, rollback, and each author's signature.

A verifier checks the chain over every row, a forged one included, because a signature attests
the link and not the previous row's content. A row that is not verified stays in the chain and
is skipped only as content: never current, never restored from, and the high-water mark never
advances onto it. A client alarms loudly on the first alarm that applies, in rank order, and
never trusts a listing that broke the chain.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from rine._spaces.enc_meta import enc_meta_digest
from rine._spaces.errors import ListingAlarm, VersionStatus
from rine._spaces.rows import VersionRow
from rine._spaces.signatures import recompute_row, row_status
from rine._utils import to_base64url

if TYPE_CHECKING:
    from collections.abc import Sequence

    from rine.local_files.space_state import HighWater

#: Looks up the public key behind an ``author_kid`` for one row, valid when that row was stamped;
#: ``None`` when no key is left or known.
AuthorKeys = Callable[[str, VersionRow], bytes | None]


@dataclass(frozen=True, slots=True)
class RowVerdict:
    """The status of one version."""

    n: int
    status: VersionStatus


@dataclass(frozen=True, slots=True)
class ListingVerdict:
    """What a client concludes from a listing.

    ``rows`` and ``current_n`` are ``None`` after a broken chain: nothing in such a listing can
    be told apart from a forgery.
    """

    alarm: ListingAlarm | None
    rows: tuple[RowVerdict, ...] | None
    current_n: int | None


@dataclass(frozen=True, slots=True)
class ChainLink:
    """The ``n`` and ``prev_version_hash`` a new version of an entry takes."""

    n: int
    prev_version_hash: bytes | None


def next_link(rows: Sequence[VersionRow]) -> ChainLink:
    """Where a write or restore chains from: the highest ``n``, even when that row is forged."""
    if not rows:
        return ChainLink(n=1, prev_version_hash=None)
    head = max(rows, key=lambda row: row.n)
    return ChainLink(n=head.n + 1, prev_version_hash=head.version_hash)


def _row_breaks_chain(
    space_id: str, path_tag: str, row: VersionRow, before: VersionRow | None
) -> bool:
    """Whether one row is not a link of this entry's chain, in whatever state it is."""
    if row.path_tag != path_tag or recompute_row(space_id, row)[1] != row.version_hash:
        return True
    if row.enc_meta is None and row.state.holds_content:
        return True
    if row.enc_meta is not None and enc_meta_digest(row.enc_meta) != row.enc_meta_sha256:
        return True
    return before is not None and (
        row.n != before.n + 1 or row.prev_version_hash != before.version_hash
    )


def _chain_broken(space_id: str, path_tag: str, rows: Sequence[VersionRow]) -> bool:
    return any(
        _row_breaks_chain(space_id, path_tag, row, rows[i - 1] if i else None)
        for i, row in enumerate(rows)
    )


def rolled_back(rows: Sequence[VersionRow], marks: Sequence[HighWater]) -> bool:
    """Whether a mark is above the listing, missing from it or names another hash.

    A mark needs its own row: a listing that starts above it could hide a fork below.
    """
    by_n = {row.n: row for row in rows}
    return any(
        (row := by_n.get(mark.n)) is None or to_base64url(row.version_hash) != mark.version_hash
        for mark in marks
    )


def verify_listing(  # noqa: PLR0913 - a listing is only checkable against all of these
    space_id: str,
    path_tag: str,
    rows: Sequence[VersionRow],
    author_keys: AuthorKeys,
    high_water: HighWater | None = None,
    notices: Sequence[HighWater] = (),
) -> ListingVerdict:
    """Check a listing of one entry, oldest version first.

    Args:
        space_id: The space the listing was served for.
        path_tag: The tag of the entry that was asked for; a row under another tag breaks the
            chain.
        rows: Every version row of the entry, in ascending ``n``.
        author_keys: Public key by ``author_kid`` for a row, valid at that row's own stamp;
            ``None`` for an erased or unknown author.
        high_water: The highest version this client has seen of the entry.
        notices: Versions the server said exist, which a listing may not leave out or change.

    Returns:
        The alarm that applies (chain, then rollback, then bad signature), each row's status
        and ``current_n``: the newest row that is ``verified`` and whose state holds content
        (``live`` or ``superseded``). The high-water mark advances only onto it.
    """
    if _chain_broken(space_id, path_tag, rows):
        return ListingVerdict(ListingAlarm.SPACE_CHAIN_BROKEN, None, None)
    verdicts = tuple(
        RowVerdict(row.n, row_status(space_id, row, author_keys(row.author_kid, row)))
        for row in rows
    )
    current = [
        v.n
        for row, v in zip(rows, verdicts, strict=True)
        if v.status is VersionStatus.VERIFIED and row.state.holds_content
    ]
    alarm = None
    if rolled_back(rows, [*([high_water] if high_water else []), *notices]):
        alarm = ListingAlarm.SPACE_ROLLBACK
    elif any(v.status is VersionStatus.BAD_SIGNATURE for v in verdicts):
        alarm = ListingAlarm.SPACE_BAD_SIGNATURE
    return ListingVerdict(alarm, verdicts, current[-1] if current else None)
