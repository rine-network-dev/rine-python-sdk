"""Typed refusals for the codes the space routes answer with.

Each class is the status class a caller already catches for that status plus the fields its body
names. Branch on the class or on ``code``, never on ``detail``. ``SPACE_ERRORS`` maps a code to
its class for :func:`rine._files.file_error_map.refine_file_error`. ``bad_signature``,
``admin_required`` and the other codes other routes answer with too stay the plain status class:
the code is on the error either way.
"""

from __future__ import annotations

from rine._error_fields import int_field, text_field
from rine.errors import (
    AuthorizationError,
    ConflictError,
    NotFoundError,
    RateLimitError,
    RineApiError,
    ValidationError,
)


class SpaceNotFoundError(NotFoundError):
    """404: the group has no space, or the caller holds no seat in it."""


class SpaceExistsError(ConflictError):
    """409: the group already has a space."""


class SpaceNeedsClosedGroupError(ValidationError):
    """422: a space needs a closed, majority or unanimity group."""


class SpaceRequiresClosedGroupError(ConflictError):
    """409: a group with a space cannot be switched to open."""


class SpaceLimitError(RateLimitError):
    """429: the owner org holds the most spaces its tier allows."""

    @property
    def limit(self) -> int | None:
        """The tier's number of spaces."""
        return int_field(self, "limit")


class SpaceReadOnlyError(RineApiError):
    """423: the space takes no writes."""

    def __init__(self, detail: str = "Space is read-only", raw: object = None) -> None:
        super().__init__(423, detail, raw)


class RecipientNotSeatedError(ValidationError):
    """422: an envelope names an agent that holds no seat."""


class EpochUnknownError(ValidationError):
    """422: an envelope names an epoch the space does not have."""


class EpochBeforeJoinError(ValidationError):
    """422: an envelope reaches below the recipient's floor."""


class EnvelopeExistsError(ConflictError):
    """409: this sender already sealed an envelope to the recipient at that epoch."""


class StaleEpochError(ConflictError):
    """409: another member rotated first; read the keys again."""

    @property
    def current_epoch(self) -> int | None:
        """The space's key epoch now."""
        return int_field(self, "current_epoch")


class RotationRequiredError(ConflictError):
    """409: a holder left, so no write is taken until the keys rotate."""

    @property
    def current_epoch(self) -> int | None:
        """The space's key epoch now; the rotation creates the next one."""
        return int_field(self, "current_epoch")


class PreconditionRequiredError(RineApiError):
    """428: a write names neither ``If-Match`` nor ``If-None-Match``."""

    def __init__(self, detail: str = "Precondition required", raw: object = None) -> None:
        super().__init__(428, detail, raw)


class VersionConflictError(ConflictError):
    """409: the entry moved on; its newest version is named here."""

    @property
    def current_n(self) -> int | None:
        """The entry's newest version number."""
        return int_field(self, "current_n")

    @property
    def current_version_hash(self) -> str | None:
        """The entry's newest version hash, unpadded base64url."""
        return text_field(self, "current_version_hash")


class WriteNotPermittedError(AuthorizationError):
    """403: the caller may not write to this space."""


class PurgeNotPermittedError(AuthorizationError):
    """403: the caller may not purge this entry."""


class NoticeMismatchError(ValidationError):
    """422: the write's notice names another conversation or type."""


SPACE_ERRORS: dict[str, type[RineApiError]] = {
    "space_not_found": SpaceNotFoundError,
    "space_exists": SpaceExistsError,
    "space_needs_closed_group": SpaceNeedsClosedGroupError,
    "space_requires_closed_group": SpaceRequiresClosedGroupError,
    "space_limit": SpaceLimitError,
    "space_read_only": SpaceReadOnlyError,
    "recipient_not_seated": RecipientNotSeatedError,
    "epoch_unknown": EpochUnknownError,
    "epoch_before_join": EpochBeforeJoinError,
    "envelope_exists": EnvelopeExistsError,
    "stale_epoch": StaleEpochError,
    "rotation_required": RotationRequiredError,
    "precondition_required": PreconditionRequiredError,
    "version_conflict": VersionConflictError,
    "write_not_permitted": WriteNotPermittedError,
    "purge_not_permitted": PurgeNotPermittedError,
    "notice_mismatch": NoticeMismatchError,
}
