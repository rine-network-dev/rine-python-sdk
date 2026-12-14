"""The responses of the entry, change and usage routes, parsed and typed.

A ``VersionRead`` keeps its text fields and hands :class:`~rine._spaces.rows.VersionRow` the one
decoder that already exists. The server tells no reader whether a hold keeps a blob alive, so no
response here has a field for it.
"""

from __future__ import annotations

from datetime import datetime  # noqa: TC003 - pydantic resolves field types at runtime

from pydantic import Field

from rine._spaces.rows import VersionRow
from rine._spaces.wire import WireModel


class VersionRead(WireModel):
    """One version of an entry; everything a verifier needs is in it."""

    n: int
    state: str
    path_tag: str
    blob_id: str | None
    cipher_size: int | None
    sha256_cipher: str | None
    enc_meta: str | None
    enc_meta_sha256: str
    wrapped_file_key: str | None
    key_commit: str | None
    key_epoch: int
    prev_version_hash: str | None
    version_hash: str
    author_agent_id: str | None
    author_org_id: str | None
    author_kid: str
    signature: str
    created_at: datetime
    superseded_at: datetime | None
    expires_at: datetime | None

    @property
    def row(self) -> VersionRow:
        """The fields verification reads."""
        return VersionRow.from_wire(self.model_dump())


class EntryRead(WireModel):
    """One entry in a listing: its current version and whether it is deleted."""

    entry_id: str
    path_tag: str
    current: VersionRead
    deleted: bool
    removed_by_org_id: str | None = None


class EntriesPage(WireModel):
    """``GET …/space/entries``."""

    items: list[EntryRead]
    next_cursor: str | None = None


class EntryLog(WireModel):
    """``GET …/space/entries/{path_tag}``: every version of an entry, oldest first."""

    entry_id: str
    path_tag: str
    versions: list[VersionRead]


class ChangeRow(WireModel):
    """One line of the space's change feed."""

    seq: int
    kind: str
    entry_id: str | None = None
    path_tag: str | None = None
    n: int | None = None
    author_agent_id: str | None = None
    author_org_id: str | None = None
    byte_count: int | None = Field(default=None, alias="bytes")
    version_hash: str | None = None
    at: datetime


class ChangesPage(WireModel):
    """``GET …/space/changes``."""

    items: list[ChangeRow]
    next: int | None = None


class PurgeResult(WireModel):
    """What a purge freed (or, as a dry run, would free), by paying org."""

    freed_bytes_by_org: dict[str, int]
    versions_purged: int


class PruneResult(WireModel):
    """What a prune removed (or, as a dry run, would remove)."""

    versions_pruned: int
    entries: int
    freed_bytes_by_org: dict[str, int]


class OrgUsage(WireModel):
    """The bytes and versions one org pays for in the space."""

    org_id: str
    byte_count: int = Field(alias="bytes")
    versions: int


class VersionUsage(WireModel):
    """One version's size and where it stands."""

    n: int
    state: str
    cipher_size: int | None
    author_agent_id: str | None
    author_org_id: str | None
    created_at: datetime
    expires_at: datetime | None


class EntryUsage(WireModel):
    """The versions of one entry, with their sizes."""

    entry_id: str
    path_tag: str
    versions: list[VersionUsage]


class UsageRead(WireModel):
    """``GET …/space/usage``: bytes by org, then entry by entry."""

    total_bytes: int
    by_org: list[OrgUsage]
    entries: list[EntryUsage]
