"""Reading what the server lists, and trusting none of it until it checks out.

Two reads exist. An entry's log carries every version, so the whole chain is verified: the hash
links, the author signatures and the rollback check against the high-water mark. The entries
page carries only each entry's current version, so each one is checked on its own (its hash, its
signature, its mark) and its chain is left to the next read of its log.

Both stop at a broken chain or a rollback with a typed alarm; neither shows what it refused. A
bad signature is not an alarm here: it stays on the version as its ``verification``, the version
is never current, and reading or restoring it is refused. The high-water mark moves up only onto
a verified version that holds content, and the store never lowers it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from rine._spaces.api import Versions
from rine._spaces.chain import ChainLink, next_link, rolled_back, verify_listing
from rine._spaces.errors import ListingAlarm, SpaceAlarmError, VersionStatus
from rine._spaces.notice import settle_notices
from rine._spaces.server_errors import SpaceNotFoundError
from rine._utils import to_base64url
from rine.errors import NotFoundError
from rine.local_files.space_state import HighWater

if TYPE_CHECKING:
    from collections.abc import Sequence

    from rine._spaces.chain import AuthorKeys, ListingVerdict
    from rine._spaces.rows import VersionRow
    from rine._spaces.session import SpaceSession
    from rine._spaces.wire_entries import VersionRead

#: What stops a read: a listing that cannot be told apart from a forgery.
_REFUSED = (ListingAlarm.SPACE_CHAIN_BROKEN, ListingAlarm.SPACE_ROLLBACK)


@dataclass(frozen=True, slots=True)
class CheckedLog:
    """One entry's versions as the server served them, with what verification made of them."""

    entry_id: str
    path_tag: str
    reads: tuple[VersionRead, ...]
    rows: tuple[VersionRow, ...]
    verdict: ListingVerdict

    @property
    def link(self) -> ChainLink:
        """Where the next write chains from."""
        return next_link(self.rows)

    @property
    def current_n(self) -> int | None:
        """The newest version that is verified and holds content."""
        return self.verdict.current_n

    def status(self, n: int) -> VersionStatus:
        """How far version ``n``'s author can be trusted."""
        assert self.verdict.rows is not None  # a refused listing never becomes a CheckedLog
        return next(v.status for v in self.verdict.rows if v.n == n)

    def version(self, n: int) -> VersionRead | None:
        """The version numbered ``n``, or ``None`` when the log has none."""
        return next((read for read in self.reads if read.n == n), None)


def _raise_if_refused(alarm: ListingAlarm | None) -> None:
    if alarm in _REFUSED:
        raise SpaceAlarmError(alarm)


def author_keys(session: SpaceSession, reads: Sequence[VersionRead]) -> AuthorKeys:
    """The lookup of the keys that signed ``reads``, each asked for at its own row's stamp.

    A key must have been valid when it signed that row, so a key retired between two rows of one
    author leaves only the later ones unverified. A kid the directory cannot vouch for is absent,
    which leaves its rows unverified.
    """
    stamped = {read.row.version_hash: read.created_at for read in reads}

    def lookup(kid: str, row: VersionRow) -> bytes | None:
        return session.directory.signing_key(kid, stamped[row.version_hash])

    return lookup


def advance_mark(session: SpaceSession, row: VersionRow) -> None:
    """Raise the entry's high-water mark onto ``row``; the store keeps a higher one."""
    session.state.record_high_water(
        session.space_id, row.path_tag, HighWater(row.n, to_base64url(row.version_hash))
    )


def _settle_pending_notices(
    session: SpaceSession, path_tag: str, rows: Sequence[VersionRow], verdict: ListingVerdict
) -> None:
    """Judge the entry's pending notices against a listing that passed the chain check.

    The settled ones are dropped before the alarm is raised, so a lying notice costs one alarm on
    one read and never pins the entry.
    """
    assert verdict.rows is not None  # a broken chain was refused before this
    pending = session.state.notices(session.space_id, path_tag)
    marks, settled = settle_notices(rows, verdict.rows, pending)
    session.state.drop_notices(session.space_id, path_tag, settled)
    if rolled_back(rows, marks):
        raise SpaceAlarmError(ListingAlarm.SPACE_ROLLBACK)


def read_log(session: SpaceSession, path_tag: str) -> CheckedLog:
    """The verified log of an entry, and its high-water mark moved up onto its current version.

    Raises:
        NotFoundError: The space has no such entry.
        SpaceAlarmError: The chain is broken, or the log is behind what this client has seen.
    """
    space_id = session.space_id
    log = session.api.entry(path_tag, Versions.ALL)
    rows = tuple(read.row for read in log.versions)
    verdict = verify_listing(
        space_id,
        path_tag,
        rows,
        author_keys(session, log.versions),
        session.state.high_water(space_id, path_tag),
    )
    _raise_if_refused(verdict.alarm)
    _settle_pending_notices(session, path_tag, rows, verdict)
    checked = CheckedLog(log.entry_id, path_tag, tuple(log.versions), rows, verdict)
    if checked.current_n is not None:
        advance_mark(session, next(row for row in rows if row.n == checked.current_n))
    return checked


def read_log_or_none(session: SpaceSession, path_tag: str) -> CheckedLog | None:
    """:func:`read_log`, or ``None`` when the space has no entry under ``path_tag``."""
    try:
        return read_log(session, path_tag)
    except SpaceNotFoundError:
        raise
    except NotFoundError:
        return None


def check_current(session: SpaceSession, current: VersionRead) -> VersionStatus:
    """The status of an entry's current version, checked alone and against its mark.

    Raises:
        SpaceAlarmError: The row is not a link of its own entry, or is behind the mark (a lower
            ``n``, or another hash at the same ``n``).
    """
    space_id = session.space_id
    row = current.row
    verdict = verify_listing(space_id, row.path_tag, [row], author_keys(session, [current]))
    _raise_if_refused(verdict.alarm)
    mark = session.state.high_water(space_id, row.path_tag)
    if mark is not None and (
        row.n < mark.n or (row.n == mark.n and to_base64url(row.version_hash) != mark.version_hash)
    ):
        raise SpaceAlarmError(ListingAlarm.SPACE_ROLLBACK)
    assert verdict.rows is not None
    status = verdict.rows[0].status
    if status is VersionStatus.VERIFIED and row.state.holds_content:
        advance_mark(session, row)
    return status
