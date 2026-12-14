"""Opening a version's sealed metadata with the caller's ring, and the public view it makes.

A version whose epoch is below the caller's floor (a ``from_join`` space), or whose metadata the
server dropped (pruned, purged, erased, expired), has nothing to open: its view carries ``None``
for the fields that came from the metadata. A version whose metadata opens but does not belong
to its slot is never shown (:class:`~rine._spaces.errors.SpaceMetaMismatchError`).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from rine._spaces.enc_meta import FileMeta, Tombstone, open_meta
from rine._spaces.paths import check_path_binding
from rine._spaces.public import SpaceEntry, SpaceVersion
from rine._spaces.subkeys import EpochSubkeys, derive_subkeys

if TYPE_CHECKING:
    from rine._spaces.enc_meta import SpaceMeta
    from rine._spaces.envelope_body import EnvelopeKeys
    from rine._spaces.errors import VersionStatus
    from rine._spaces.rows import VersionRow
    from rine._spaces.wire_entries import VersionRead


def epoch_subkeys(ring: EnvelopeKeys, space_id: str, epoch: int) -> EpochSubkeys | None:
    """The subkeys of one epoch, or ``None`` when the ring holds no key for it."""
    for held in ring.epochs:
        if held.epoch == epoch:
            return derive_subkeys(held.key, space_id)
    return None


def open_row_meta(ring: EnvelopeKeys, space_id: str, row: VersionRow) -> SpaceMeta | None:
    """The metadata of a version, or ``None`` when the row holds none or the ring cannot open it.

    Raises:
        SpaceMetaMismatchError: The metadata does not open in this slot, is malformed, or names
            a path that does not hash to the entry's tag.
    """
    subkeys = epoch_subkeys(ring, space_id, row.key_epoch)
    if row.enc_meta is None or subkeys is None:
        return None
    meta = open_meta(subkeys.meta_key, row.enc_meta, space_id, row.path_tag, row.n, row.key_epoch)
    check_path_binding(ring.path_key, row.path_tag, meta.path)
    return meta


def _fields(read: VersionRead, status: VersionStatus, meta: SpaceMeta | None) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "n": read.n,
        "state": read.row.state,
        "verification": status,
        "version_hash": read.row.version_hash,
        "author_agent_id": read.author_agent_id,
        "author_org_id": read.author_org_id,
        "created_at": read.created_at,
        "expires_at": read.expires_at,
    }
    if meta is not None:
        fields.update(path=meta.path, note=meta.note, deleted=isinstance(meta, Tombstone))
    if isinstance(meta, FileMeta):
        fields.update(name=meta.name, media_type=meta.media_type, size=meta.size)
    return fields


def space_version(
    read: VersionRead, status: VersionStatus, meta: SpaceMeta | None
) -> SpaceVersion:
    """One version as the log shows it."""
    return SpaceVersion(**_fields(read, status, meta))


def space_entry(
    entry_id: str | None, read: VersionRead, status: VersionStatus, meta: SpaceMeta | None
) -> SpaceEntry:
    """An entry's current version, with the entry's id."""
    return SpaceEntry(**_fields(read, status, meta), entry_id=entry_id)
