"""Typed refusals, statuses and alarms of the space crypto layer.

The string values are shared with the TypeScript stack and pinned by
``tests/vectors/files/space.json``.
Callers branch on the enum members and on ``code``, never on the message, which is a sentence
written for a person.
"""

from __future__ import annotations

from enum import StrEnum

from rine.errors import CryptoError


class PathRefusal(StrEnum):
    """Why a space path is refused, in the order the checks run."""

    NOT_STRING = "not_string"
    EMPTY = "empty"
    BACKSLASH = "backslash"
    FORBIDDEN_CHARACTER = "forbidden_character"
    EDGE_SLASH = "edge_slash"
    PATH_TOO_LONG = "path_too_long"
    BAD_SEGMENT = "bad_segment"
    SEGMENT_TOO_LONG = "segment_too_long"


class NoteRefusal(StrEnum):
    """Why the note on a version is refused."""

    NOT_STRING = "not_string"
    FORBIDDEN_CHARACTER = "forbidden_character"
    TOO_LONG = "too_long"


class EnvelopeRefusal(StrEnum):
    """Why a key envelope is refused, in the order a reader checks it."""

    BAD_SIGNATURE = "bad_signature"
    SEAL_OPEN_FAILED = "seal_open_failed"
    MAX_EPOCH_MISMATCH = "max_epoch_mismatch"
    EPOCH_BELOW_FLOOR = "epoch_below_floor"
    COMMITMENT_MISMATCH = "commitment_mismatch"
    PATH_KEY_MISMATCH = "path_key_mismatch"


class VersionStatus(StrEnum):
    """How far one version's author can be trusted."""

    VERIFIED = "verified"
    #: No key is left to check, and the server marked the row erased.
    AUTHOR_ERASED = "author_erased"
    #: The author's key is unknown and the row is not marked erased.
    UNVERIFIED = "unverified"
    #: The author's key is known and the signature does not verify under it.
    BAD_SIGNATURE = "bad_signature"


class VersionRefusal(StrEnum):
    """Why a version cannot be read or restored."""

    #: The author's signature did not verify, or its author is unknown or erased.
    NOT_VERIFIED = "not_verified"
    #: This agent holds no key for the epoch the version was sealed under.
    NO_EPOCH_KEY = "no_epoch_key"
    #: The version is a delete: there is no file in it.
    DELETED = "deleted"
    #: The version holds no content: it was pruned, purged, erased or expired.
    NO_CONTENT = "no_content"
    #: The entry has no version with that number.
    NO_SUCH_VERSION = "no_such_version"


class ListingAlarm(StrEnum):
    """What a listing raises, in rank order: only the first that applies is reported."""

    SPACE_CHAIN_BROKEN = "space_chain_broken"
    SPACE_ROLLBACK = "space_rollback"
    SPACE_BAD_SIGNATURE = "space_bad_signature"


#: The stable code of :class:`SpaceMetaMismatchError`.
SPACE_META_MISMATCH_CODE = "space_meta_mismatch"
#: The stable code of :class:`SpaceKeysPendingError`.
SPACE_KEYS_PENDING_CODE = "space_keys_pending"


class SpaceCryptoError(CryptoError):
    """Base of every refusal of the space crypto layer; ``code`` is its stable machine value."""

    code: str


class SpacePathError(SpaceCryptoError):
    """A space path the normalization rules refuse."""

    def __init__(self, refusal: PathRefusal) -> None:
        """Carry ``refusal``, the machine-readable cause."""
        super().__init__(f"A space path is refused: {refusal.value}.")
        self.refusal = refusal
        self.code = refusal.value


class SpaceNoteError(SpaceCryptoError):
    """A version note the character rules refuse."""

    def __init__(self, refusal: NoteRefusal) -> None:
        """Carry ``refusal``, the machine-readable cause."""
        super().__init__(f"A space version note is refused: {refusal.value}.")
        self.refusal = refusal
        self.code = refusal.value


class SpaceMetaMismatchError(SpaceCryptoError):
    """A version's decrypted metadata does not belong to the slot it was served in.

    Its path does not hash to the entry's path tag, or its sealed metadata does not open under
    the slot's own associated data. The version is never shown or used.
    """

    code = SPACE_META_MISMATCH_CODE

    def __init__(self) -> None:
        """Build the refusal; it carries no detail that could name the forged path."""
        super().__init__("A version's metadata does not match its slot in the space.")


class SpaceEnvelopeError(SpaceCryptoError):
    """A key envelope a reader refuses. No key from it is used."""

    def __init__(self, refusal: EnvelopeRefusal) -> None:
        """Carry ``refusal``, the machine-readable cause."""
        super().__init__(f"A space key envelope is refused: {refusal.value}.")
        self.refusal = refusal
        self.code = refusal.value


class SpaceAlarmError(SpaceCryptoError):
    """A listing the client must not trust or show as current: a loud, typed alarm."""

    def __init__(self, alarm: ListingAlarm) -> None:
        """Carry ``alarm``, the machine-readable cause."""
        super().__init__(f"The space listing raised {alarm.value}.")
        self.alarm = alarm
        self.code = alarm.value


class SpaceVersionUnavailableError(SpaceCryptoError):
    """A version the caller asked for cannot be read or restored; ``refusal`` says why."""

    def __init__(self, refusal: VersionRefusal, status: VersionStatus | None = None) -> None:
        """Carry ``refusal`` and, for an unverified version, the ``status`` its author got."""
        super().__init__(f"The space version is unavailable: {refusal.value}.")
        self.refusal = refusal
        self.status = status
        self.code = refusal.value


class SpaceKeysPendingError(SpaceCryptoError):
    """The caller holds no key for the space's newest epoch yet.

    Its seat is pending: no member has sealed an envelope for it at that epoch (or the ones
    served did not open). A member client fills the seat on its next space call; this one
    retries later.
    """

    code = SPACE_KEYS_PENDING_CODE

    def __init__(self) -> None:
        """Build the refusal; there is nothing in it to retry with."""
        super().__init__("No key for the space's newest epoch has reached this agent yet.")
