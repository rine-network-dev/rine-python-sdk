"""Spaces: path tags, epoch keys, sealed metadata, key envelopes and the version chain.

The modules re-exported here are crypto only: they hold no state, make no request and know no
client. ``api`` and the ``ring`` modules are the part that talks to the server, and import
these.
"""

from rine._spaces.chain import (
    AuthorKeys,
    ChainLink,
    ListingVerdict,
    RowVerdict,
    next_link,
    verify_listing,
)
from rine._spaces.commitments import (
    PathKeyCommitment,
    epoch_key_matches,
    epoch_signing_input,
    key_commitment,
    path_key_commitment,
    path_key_matches,
    sign_epoch,
    verify_epoch_signature,
)
from rine._spaces.enc_meta import (
    ENC_META_MAX_BYTES,
    FileMeta,
    SpaceMeta,
    Tombstone,
    check_note,
    enc_meta_digest,
    open_meta,
    seal_meta,
)
from rine._spaces.envelope_body import EnvelopeKeys, EpochKey
from rine._spaces.envelopes import (
    SealedEnvelope,
    envelope_signing_input,
    open_envelope,
    seal_envelope,
)
from rine._spaces.errors import (
    EnvelopeRefusal,
    ListingAlarm,
    NoteRefusal,
    PathRefusal,
    SpaceAlarmError,
    SpaceCryptoError,
    SpaceEnvelopeError,
    SpaceKeysPendingError,
    SpaceMetaMismatchError,
    SpaceNoteError,
    SpacePathError,
    SpaceVersionUnavailableError,
    VersionRefusal,
    VersionStatus,
)
from rine._spaces.paths import check_path_binding, normalize_path, path_tag
from rine._spaces.rows import VersionContent, VersionRow, VersionState
from rine._spaces.signatures import (
    SignedVersion,
    row_status,
    sign_version,
    version_hash,
    version_signing_input,
)
from rine._spaces.subkeys import EpochSubkeys, derive_subkeys
from rine._spaces.wrap import unwrap_file_key, wrap_file_key

__all__ = [
    "ENC_META_MAX_BYTES",
    "AuthorKeys",
    "ChainLink",
    "EnvelopeKeys",
    "EnvelopeRefusal",
    "EpochKey",
    "EpochSubkeys",
    "FileMeta",
    "ListingAlarm",
    "ListingVerdict",
    "NoteRefusal",
    "PathKeyCommitment",
    "PathRefusal",
    "RowVerdict",
    "SealedEnvelope",
    "SignedVersion",
    "SpaceAlarmError",
    "SpaceCryptoError",
    "SpaceEnvelopeError",
    "SpaceKeysPendingError",
    "SpaceMeta",
    "SpaceMetaMismatchError",
    "SpaceNoteError",
    "SpacePathError",
    "SpaceVersionUnavailableError",
    "Tombstone",
    "VersionContent",
    "VersionRefusal",
    "VersionRow",
    "VersionState",
    "VersionStatus",
    "check_note",
    "check_path_binding",
    "derive_subkeys",
    "enc_meta_digest",
    "envelope_signing_input",
    "epoch_key_matches",
    "epoch_signing_input",
    "key_commitment",
    "next_link",
    "normalize_path",
    "open_envelope",
    "open_meta",
    "path_key_commitment",
    "path_key_matches",
    "path_tag",
    "row_status",
    "seal_envelope",
    "seal_meta",
    "sign_epoch",
    "sign_version",
    "unwrap_file_key",
    "verify_epoch_signature",
    "verify_listing",
    "version_hash",
    "version_signing_input",
    "wrap_file_key",
]
