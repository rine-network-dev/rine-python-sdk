"""Why a local file may not be attached or saved.

The twin of ``rine-core/src/files/attach-refusal.ts`` and ``save-refusal.ts``; the reason values
are shared and pinned by the vectors in ``tests/vectors/files-local``.
"""

from __future__ import annotations

from enum import StrEnum

from rine.errors import RineError

#: The stable code of :class:`AttachPathRefusedError`.
ATTACH_PATH_REFUSED_CODE = "attach_path_refused"
#: The stable code of :class:`SaveRefusedError`.
ATTACH_SAVE_REFUSED_CODE = "attach_save_refused"


class AttachPathRefusal(StrEnum):
    """Why a path may not be attached, or a file read."""

    EMPTY_PATH = "empty_path"
    NUL_BYTE = "nul_byte"
    #: Nothing is there, or a part of the path is not a folder, loops or is too long.
    NOT_FOUND = "not_found"
    #: The path exists but cannot be looked at (permissions, I/O).
    UNREADABLE = "unreadable"
    #: The real file is outside the working directory and every configured root.
    OUTSIDE_ROOTS = "outside_roots"
    #: The path is spelled inside a root, but a symlink leads out of it.
    SYMLINK_ESCAPE = "symlink_escape"
    #: The file is inside a rine config dir, identity store or owner dir.
    CONFIG_DIR = "config_dir"
    #: A component starts with a dot.
    DOT_COMPONENT = "dot_component"
    #: A component looks like a key, certificate, credential or secret.
    DENIED_NAME = "denied_name"
    #: A component holds a control, format, surrogate or unassigned code point.
    FORBIDDEN_CHARACTER = "forbidden_character"
    NOT_REGULAR_FILE = "not_regular_file"
    #: The file has more than one hard link, so another name could be a denied one.
    HARD_LINKED = "hard_linked"
    #: The working directory is ``/`` or holds the whole home folder, and no explicit root helps.
    CWD_TOO_BROAD = "cwd_too_broad"
    #: The config dir could not be worked out, so the denylist cannot be built: refuse.
    CONFIG_DIR_UNRESOLVED = "config_dir_unresolved"
    #: The file is not the one the check approved any more (swapped, grown, removed).
    CHANGED_AFTER_CHECK = "changed_after_check"


class SaveRefusal(StrEnum):
    """Why a received attachment was not saved to disk."""

    #: The message short or index that names the attachment is malformed.
    BAD_SLOT = "bad_slot"
    #: The sender's name is empty once made safe.
    BAD_NAME = "bad_name"
    #: The directory is inside a rine config dir, identity store or owner dir.
    DIR_DENIED = "dir_denied"
    DIR_NOT_DIRECTORY = "dir_not_directory"
    #: An agent chose a directory outside the default save folder and the attach roots.
    DIR_OUTSIDE_ROOTS = "dir_outside_roots"
    #: The directory has a dot component below the home folder.
    DIR_DOT_COMPONENT = "dir_dot_component"
    #: A tool or the system loads every file of the directory (``.claude/commands``, LaunchAgents).
    DIR_AUTOLOAD = "dir_autoload"
    #: Saving would take the agent's attachments folder past the local cap.
    LOCAL_CAP_EXCEEDED = "local_cap_exceeded"
    #: Every numbered variant of the name is taken.
    NO_FREE_NAME = "no_free_name"
    #: The config dir could not be worked out, so the denied dirs are unknown: refuse.
    CONFIG_DIR_UNRESOLVED = "config_dir_unresolved"


_ATTACH_MESSAGES: dict[AttachPathRefusal, str] = {
    AttachPathRefusal.EMPTY_PATH: "The attachment path is empty.",
    AttachPathRefusal.NUL_BYTE: "The attachment path contains a NUL byte.",
    AttachPathRefusal.NOT_FOUND: "No file is at that path.",
    AttachPathRefusal.UNREADABLE: "That path cannot be read.",
    AttachPathRefusal.OUTSIDE_ROOTS: (
        "That file is outside the working directory and RINE_ATTACH_ROOTS. "
        "Copy it into the working directory to attach it."
    ),
    AttachPathRefusal.SYMLINK_ESCAPE: (
        "A symlink on that path leads outside the working directory and RINE_ATTACH_ROOTS."
    ),
    AttachPathRefusal.CONFIG_DIR: (
        "That file is inside a rine config directory and is never attached."
    ),
    AttachPathRefusal.DOT_COMPONENT: (
        "A part of that path starts with a dot; such files and folders are never attached."
    ),
    AttachPathRefusal.DENIED_NAME: (
        "That file looks like a key, certificate or credential and is never attached."
    ),
    AttachPathRefusal.FORBIDDEN_CHARACTER: (
        "A part of that path holds a control, invisible or unassigned character; "
        "such files are never attached."
    ),
    AttachPathRefusal.NOT_REGULAR_FILE: "Only regular files can be attached.",
    AttachPathRefusal.HARD_LINKED: (
        "That file has more than one hard link, so it may be a denied file under another name "
        "and is never attached."
    ),
    AttachPathRefusal.CWD_TOO_BROAD: (
        "The working directory is the filesystem root or holds your whole home folder, so it is "
        "not used as a place to attach from. Name the folders to attach from in RINE_ATTACH_ROOTS."
    ),
    AttachPathRefusal.CONFIG_DIR_UNRESOLVED: (
        "The rine config directory could not be resolved, so the attachment was refused."
    ),
    AttachPathRefusal.CHANGED_AFTER_CHECK: (
        "The file changed after it was checked and was not read."
    ),
}

_SAVE_MESSAGES: dict[SaveRefusal, str] = {
    SaveRefusal.BAD_SLOT: "The attachment is not identified by a valid message id and index.",
    SaveRefusal.BAD_NAME: "The attachment's name has no letter or digit to save it under.",
    SaveRefusal.DIR_DENIED: "Attachments are never saved into a rine config directory.",
    SaveRefusal.DIR_NOT_DIRECTORY: "The save location is not a directory.",
    SaveRefusal.DIR_OUTSIDE_ROOTS: (
        "An agent may save only into the default attachments folder or a folder named in "
        "RINE_ATTACH_ROOTS. A working directory that is / or holds your whole home folder "
        "does not count."
    ),
    SaveRefusal.DIR_DOT_COMPONENT: (
        "A part of that save location starts with a dot; attachments are never saved into "
        "such folders."
    ),
    SaveRefusal.DIR_AUTOLOAD: (
        "That folder is read automatically by a tool or the system (commands, agents, launch "
        "agents, autostart), so attachments are never saved there."
    ),
    SaveRefusal.LOCAL_CAP_EXCEEDED: (
        "Saved attachments would pass the 1 GB local limit. Delete some saved attachments first."
    ),
    SaveRefusal.NO_FREE_NAME: "Too many saved files share this name.",
    SaveRefusal.CONFIG_DIR_UNRESOLVED: (
        "The rine config directory could not be resolved, so nothing was saved."
    ),
}


class AttachPathRefusedError(RineError):
    """A path the attach rules refuse. Nothing was read."""

    code = ATTACH_PATH_REFUSED_CODE

    def __init__(self, reason: AttachPathRefusal) -> None:
        """Carry ``reason``, the machine-readable cause; the message is a sentence for people."""
        super().__init__(_ATTACH_MESSAGES[reason])
        self.reason = reason


class SaveRefusedError(RineError):
    """A save the rules refuse. Nothing was written."""

    code = ATTACH_SAVE_REFUSED_CODE

    def __init__(self, reason: SaveRefusal) -> None:
        """Carry ``reason``, the machine-readable cause; the message is a sentence for people."""
        super().__init__(_SAVE_MESSAGES[reason])
        self.reason = reason
