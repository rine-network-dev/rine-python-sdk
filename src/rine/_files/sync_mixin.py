"""The file operations of :class:`rine.SyncRineClient`: attaching, reading, file listings."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from rine._files import api
from rine._files.prepare import prepare_attachments
from rine._files.read import attachment_at, read_attachment
from rine._files.receive import attachments_from_plaintext
from rine._files.replaces import apply_replaces, lookup_senders, replaced_message_ids
from rine._files.report import build_report

if TYPE_CHECKING:
    from collections.abc import Sequence

    from rine._files.report import MessageReport
    from rine._files.types import (
        Attachment,
        AttachmentInput,
        BlobPage,
        FilesUsage,
        MalformedAttachments,
    )
    from rine._http import SyncHttpClient
    from rine.types import DecryptedMessage


class SyncFilesMixin:
    """Attachment operations for the sync client; its HTTP client and agent headers are used."""

    if TYPE_CHECKING:
        _http: SyncHttpClient

        def _resolve_agent_id(self, agent: str | None = None) -> str: ...
        def _agent_header(self, agent: str | None = None) -> dict[str, str] | None: ...
        def _actor_header_dict(self, agent_id: str | None) -> dict[str, str] | None: ...
        def _with_peek(
            self, headers: dict[str, str] | None, *, peek: bool
        ) -> dict[str, str] | None: ...

    def _prepare_attachments(
        self,
        payload: Any,
        attachments: Sequence[AttachmentInput | Attachment],
        agent_id: str,
    ) -> tuple[Any, dict[str, Any]]:
        """The payload to seal and the cleartext fields for a send with ``attachments``."""
        return prepare_attachments(
            self._http, payload, attachments, headers=self._actor_header_dict(agent_id)
        )

    def _received_attachments(
        self, msg: DecryptedMessage, agent_id: str, sender: str
    ) -> tuple[list[Attachment], MalformedAttachments | None]:
        """The attachments of a decrypted message, with what each ``replaces`` looked up."""
        attachments, malformed = attachments_from_plaintext(msg.plaintext, msg.blobs)
        ids = replaced_message_ids(attachments, verified=msg.verified)
        headers = self._with_peek(self._actor_header_dict(agent_id), peek=True)
        senders = lookup_senders(self._http, ids, headers)
        return apply_replaces(attachments, current_sender=sender, senders=senders), malformed

    def attachment_bytes(
        self, message: DecryptedMessage, index: int, *, agent: str | None = None
    ) -> bytes:
        """The plaintext of the message's attachment at ``index``.

        A blob is downloaded and opened against the signed manifest; nothing is returned unless
        every check passes. Nothing downloads on its own: this is the one call that does.

        Args:
            message: A message as returned by ``read``, ``inbox`` or ``thread``.
            index: The zero-based index in ``message.attachments``.
            agent: Agent to download as; it must be able to read the message.

        Raises:
            AttachmentNotFoundError: The message has no attachment at ``index``.
            AttachmentNotGrantedError: The message's own list of blobs does not name the blob.
            BlobGoneError: The blob left the store.
            BlobIntegrityError: The download does not match the signed manifest.
        """
        return read_attachment(
            self._http, attachment_at(message, index), headers=self._agent_header(agent)
        )

    def build_report(
        self,
        message: DecryptedMessage,
        index: int | None = None,
        *,
        note: str | None = None,
        agent: str | None = None,
    ) -> MessageReport:
        """The verifiable report on attachment ``index`` of a received message, or on all of it.

        Hand ``model_dump_json()`` to the operator: it shows them the reported file, and the rest
        of the message, so they can check the sender's signature and open the blob.

        Args:
            message: A message as returned by ``read``, ``inbox`` or ``thread``.
            index: The zero-based index in ``message.attachments``; ``None`` reports them all.
            note: What the reporter wants the operator to know.
            agent: Agent that read the message; a group report names it.

        Raises:
            AttachmentNotFoundError: The message has no attachment at ``index``.
            ReportUnavailableError: The message did not open as a signed envelope.
        """
        reader = None if message.group_id is None else self._resolve_agent_id(agent)
        return build_report(message, index, reader_agent_id=reader, note=note)

    def files_usage(self, *, agent: str | None = None) -> FilesUsage:
        """The org's file storage: what is used, the limit and what expires next.

        Signed as the agent: the meter is the org's, the breakdowns cover this agent's own files.

        Args:
            agent: Agent the breakdowns are scoped to.
        """
        return api.files_usage(self._http, headers=self._agent_header(agent))

    def my_blobs(self, cursor: str | None = None, *, agent: str | None = None) -> BlobPage:
        """One page of the agent's own uploads, newest first.

        Args:
            cursor: The ``next_cursor`` of the previous page.
            agent: Agent whose uploads are listed.
        """
        return api.list_blobs(self._http, cursor, headers=self._agent_header(agent))
