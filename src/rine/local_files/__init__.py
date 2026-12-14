"""Local-file rules for attachments.

Which paths may be attached, how received files are named and saved, and the config-dir-backed
space state. The twin of ``rine-core/src/files``; both stacks pass the shared vectors in
``tests/vectors/files-local``.
"""

from __future__ import annotations

from rine.local_files._read import read_attach_file
from rine.local_files._refusal import (
    ATTACH_PATH_REFUSED_CODE,
    ATTACH_SAVE_REFUSED_CODE,
    AttachPathRefusal,
    AttachPathRefusedError,
    SaveRefusal,
    SaveRefusedError,
)
from rine.local_files._scope import ATTACH_ROOTS_ENV, attach_roots, explicit_attach_roots
from rine.local_files.attach_path import ResolvedAttachPath, resolve_attach_path
from rine.local_files.file_names import MAX_NAME_BYTES, MAX_NAME_CHARS, BadFileName, sanitize_name
from rine.local_files.save_dir import SaveDirChooser, SaveDirPolicy
from rine.local_files.save_names import SaveSlot, message_short, safe_save_name
from rine.local_files.save_rules import (
    LOCAL_CAP_BYTES,
    MAX_SAVE_ATTEMPTS,
    SavedAttachment,
    default_save_dir,
    save_attachment_file,
)
from rine.local_files.space_state import (
    HighWater,
    MemorySpaceState,
    NoticeMark,
    SpaceStateStore,
)
from rine.local_files.space_state_dir import ConfigDirSpaceState

__all__ = [
    "ATTACH_PATH_REFUSED_CODE",
    "ATTACH_ROOTS_ENV",
    "ATTACH_SAVE_REFUSED_CODE",
    "LOCAL_CAP_BYTES",
    "MAX_NAME_BYTES",
    "MAX_NAME_CHARS",
    "MAX_SAVE_ATTEMPTS",
    "AttachPathRefusal",
    "AttachPathRefusedError",
    "BadFileName",
    "ConfigDirSpaceState",
    "HighWater",
    "MemorySpaceState",
    "NoticeMark",
    "ResolvedAttachPath",
    "SaveDirChooser",
    "SaveDirPolicy",
    "SavedAttachment",
    "SaveRefusal",
    "SaveRefusedError",
    "SaveSlot",
    "SpaceStateStore",
    "attach_roots",
    "default_save_dir",
    "explicit_attach_roots",
    "message_short",
    "read_attach_file",
    "resolve_attach_path",
    "safe_save_name",
    "sanitize_name",
    "save_attachment_file",
]
