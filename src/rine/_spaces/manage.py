"""The calls that read no version: prune, usage and the change feed.

None of them opens a file or a version's metadata. A prune names its entry by tag, which needs
the path key; usage and the feed show tags only, because the server has nothing else to show.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from rine._spaces.errors import ListingAlarm, SpaceAlarmError
from rine._spaces.paths import normalize_path, path_tag

if TYPE_CHECKING:
    from rine._spaces.public import PruneResult, SpaceChanges, SpaceUsage
    from rine._spaces.session import SpaceSession


def prune_versions(
    session: SpaceSession,
    path: str | None,
    keep: int,
    older_than_days: int | None,
    *,
    dry_run: bool,
) -> PruneResult:
    """Remove old versions of one entry or of every entry, keeping the newest ``keep``.

    The current version and any younger than seven days stay whatever ``keep`` says.

    Raises:
        ValueError: ``keep`` is below 1.
    """
    if keep < 1:
        raise ValueError("a prune keeps at least one version")
    tag = None if path is None else path_tag(session.ring().path_key, normalize_path(path))
    return session.api.prune(
        keep=keep, path_tag=tag, older_than_days=older_than_days, dry_run=dry_run
    )


def space_usage(session: SpaceSession) -> SpaceUsage:
    """The space's bytes by org and by entry. Reads work while the owner org is over quota."""
    return session.api.usage()


def space_changes(session: SpaceSession, since: int | None, limit: int | None) -> SpaceChanges:
    """The change feed after sequence ``since``, each line checked against the high-water marks.

    A line that names the version a mark holds under another hash is a rollback. The feed shows
    no signature, so it never raises a mark.

    Raises:
        SpaceAlarmError: A line contradicts a version this client has seen.
    """
    page = session.api.changes(since, limit)
    space_id = session.space_id
    for line in page.items:
        if line.path_tag is None or line.n is None or line.version_hash is None:
            continue
        mark = session.state.high_water(space_id, line.path_tag)
        if mark and mark.n == line.n and mark.version_hash != line.version_hash:
            raise SpaceAlarmError(ListingAlarm.SPACE_ROLLBACK)
    return page
