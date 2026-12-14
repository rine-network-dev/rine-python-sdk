"""Reading attachments off a received message, and opening one: only the network is mocked."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime

import httpx
import pytest
import respx

from rine import Attachment, BlobRef
from rine._constants import RECEIVE_ATTACHMENT_LIMIT
from rine._crypto.message import DecryptResult
from rine._files.crypto import encrypt_blob
from rine._files.entries import BLOB_ALG
from rine._files.receive import attachments_from_plaintext
from rine._utils import compact_json, to_base64url
from rine.file_errors import (
    AttachmentNotFoundError,
    AttachmentNotGrantedError,
    BlobIntegrityError,
    BlobIntegrityStep,
    ManifestRefusal,
)
from rine.types import DecryptedMessage

API = "https://rine.network"
STORE = "https://store.example/objects/abc"
BLOB_ID = "11111111-2222-3333-4444-555555555555"
EARLIER_MESSAGE = "bbbb1111-0000-0000-0000-000000000001"
SENDER = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
FILE = b"the whole file\n" * 40


def _inline(name: str = "n.txt", text: str = "hello") -> dict:
    data = text.encode()
    return {
        "kind": "inline",
        "name": name,
        "media_type": "text/plain",
        "size": len(data),
        "sha256_plain": to_base64url(hashlib.sha256(data).digest()),
        "text": text,
    }


def _blob(data: bytes = FILE, blob_id: str = BLOB_ID, name: str = "f.bin") -> tuple[dict, bytes]:
    sealed = encrypt_blob(data)
    entry = {
        "kind": "blob",
        "name": name,
        "media_type": "application/octet-stream",
        "size": len(data),
        "sha256_plain": to_base64url(sealed.sha256_plain),
        "blob_id": blob_id,
        "alg": BLOB_ALG,
        "cipher_size": len(sealed.object),
        "sha256_cipher": to_base64url(sealed.sha256_cipher),
        "key": to_base64url(sealed.key),
        "key_commit": to_base64url(sealed.key_commit),
    }
    return entry, sealed.object


def _plaintext(*entries: dict, **rest: object) -> str:
    return compact_json({"text": "t", **rest, "attachments": list(entries)}).decode()


def _listed(entry: dict) -> list[BlobRef]:
    return [BlobRef(blob_id=entry["blob_id"], cipher_size=entry["cipher_size"], state="committed")]


class TestFromPlaintext:
    def test_an_inline_entry_is_shown_with_its_text(self):
        attachments, malformed = attachments_from_plaintext(_plaintext(_inline()), None)

        assert malformed is None
        (one,) = attachments
        assert (one.index, one.kind, one.name, one.text, one.size) == (
            0,
            "inline",
            "n.txt",
            "hello",
            5,
        )
        assert one.sha256_plain == hashlib.sha256(b"hello").digest()

    def test_a_blob_the_message_lists_is_granted_with_the_servers_state(self):
        entry, _ = _blob()
        blobs = [
            BlobRef(
                blob_id=BLOB_ID,
                cipher_size=entry["cipher_size"],
                state="committed",
                expires_at=datetime(2027, 1, 1, tzinfo=UTC),
            )
        ]

        (one,), _ = attachments_from_plaintext(_plaintext(entry), blobs)

        assert one.granted is True
        assert one.state == "committed"
        assert one.expires_at == datetime(2027, 1, 1, tzinfo=UTC)

    def test_a_blob_the_message_does_not_list_is_shown_but_not_granted(self):
        entry, _ = _blob()

        (one,), malformed = attachments_from_plaintext(_plaintext(entry), [])

        assert malformed is None
        assert one.granted is False
        assert one.state is None

    def test_a_message_that_came_without_blobs_leaves_the_grant_unknown(self):
        entry, _ = _blob()

        (one,), malformed = attachments_from_plaintext(_plaintext(entry), None)

        assert malformed is None
        assert one.granted is None
        assert one.state is None

    def test_a_malformed_manifest_is_reported_and_shows_no_entries(self):
        good = _inline()
        bad = {**_inline("b.txt"), "size": 999}

        attachments, malformed = attachments_from_plaintext(_plaintext(good, bad), None)

        assert attachments == []
        assert malformed is not None
        assert (malformed.reason, malformed.index) == (ManifestRefusal.INLINE_SIZE_MISMATCH, 1)

    def test_a_manifest_over_the_receive_limit_is_malformed(self):
        entries = [_inline(f"n{i}.txt") for i in range(RECEIVE_ATTACHMENT_LIMIT + 1)]

        attachments, malformed = attachments_from_plaintext(_plaintext(*entries), None)

        assert attachments == []
        assert malformed is not None
        assert malformed.reason is ManifestRefusal.TOO_MANY_ATTACHMENTS

    @pytest.mark.parametrize(
        "plaintext",
        [None, "", "not json", '"a string"', "[1,2]", '{"text":"no attachments"}', '{"a":NaN}'],
    )
    def test_a_payload_without_a_usable_manifest_has_no_attachments_and_is_not_malformed(
        self, plaintext
    ):
        assert attachments_from_plaintext(plaintext, None) == ([], None)

    def test_a_replaces_reference_is_kept_and_never_called_a_supersession(self):
        entry = {**_inline(), "replaces": {"message_id": EARLIER_MESSAGE, "index": 2}}

        (one,), _ = attachments_from_plaintext(_plaintext(entry), None)

        assert (one.replaces.message_id, one.replaces.index) == (EARLIER_MESSAGE, 2)
        assert one.replaces_unresolved is True
        assert one.replaces_foreign is False

    def test_the_key_of_a_blob_is_in_no_repr_and_no_dump(self):
        entry, _ = _blob()
        (one,), _ = attachments_from_plaintext(_plaintext(entry), _listed(entry))

        for shown in (repr(one), str(one.model_dump()), one.model_dump_json()):
            assert entry["key"] not in shown
            assert entry["key_commit"] not in shown
        assert one.manifest_entry()["key"] == entry["key"]

    def test_the_manifest_entry_is_a_copy(self):
        (one,), _ = attachments_from_plaintext(
            _plaintext({**_inline(), "replaces": {"message_id": EARLIER_MESSAGE, "index": 0}}),
            None,
        )

        one.manifest_entry()["replaces"]["index"] = 9

        assert one.manifest_entry()["replaces"]["index"] == 0


def _row(blobs: list[BlobRef] | None) -> DecryptedMessage:
    return DecryptedMessage(
        id="11111111-2222-3333-4444-555555555555",
        conversation_id="cccccccc-dddd-eeee-ffff-000000000103",
        type="rine.v1.task_request",
        encrypted_payload="opaque",
        encryption_version="hpke-hybrid-v2",
        created_at=datetime(2024, 1, 1, tzinfo=UTC),
        direction="received",
        from_agent_id=SENDER,
        blobs=blobs,
    )


def _opened(plaintext: str) -> DecryptResult:
    return DecryptResult(plaintext, "kid", True, "verified", None, False)


class TestOnTheMessage:
    def test_a_decrypted_message_carries_its_attachments_sync(
        self, sync_client, agent_id, monkeypatch
    ):
        entry, _ = _blob()
        monkeypatch.setattr(
            "rine._sync_client.decrypt_message_sync",
            lambda *a, **k: _opened(_plaintext(_inline(), entry)),
        )

        msg = sync_client._decrypt_message(agent_id, _row(_listed(entry)))

        assert [(a.kind, a.granted) for a in msg.attachments] == [("inline", None), ("blob", True)]
        assert msg.attachments_malformed is None

    async def test_a_decrypted_message_carries_its_attachments_async(
        self, async_client, agent_id, monkeypatch
    ):
        async def opened(*a, **k):
            return _opened(_plaintext(_inline(), {**_inline("b.txt"), "size": 1}))

        monkeypatch.setattr("rine._client.decrypt_message_async", opened)

        msg = await async_client._decrypt_message(agent_id, _row(None))

        assert msg.attachments == []
        assert msg.attachments_malformed is not None
        assert msg.attachments_malformed.index == 1
        assert msg.plaintext is not None

    def test_a_message_that_has_no_attachments_has_an_empty_list(self):
        assert _row(None).attachments == []
        assert _row(None).attachments_malformed is None


def _message_with(*entries: dict, listed: bool | None = True) -> DecryptedMessage:
    """A decrypted message; ``listed=None`` has no ``blobs`` at all, as on a streamed frame."""
    named = [b for e in entries if e["kind"] == "blob" for b in _listed(e)]
    blobs = None if listed is None else (named if listed else [])
    attachments, malformed = attachments_from_plaintext(_plaintext(*entries), blobs)
    assert malformed is None
    msg = _row(blobs)
    msg.attachments = attachments
    return msg


def _serve(entry: dict, stored: bytes) -> respx.Route:
    respx.post(f"{API}/oauth/token").mock(
        return_value=httpx.Response(200, json={"access_token": "t", "expires_in": 900})
    )
    respx.get(f"{API}/blobs/{BLOB_ID}").mock(
        return_value=httpx.Response(200, json={"url": STORE, "cipher_size": entry["cipher_size"]})
    )
    return respx.get(STORE).mock(return_value=httpx.Response(200, content=stored))


class TestAttachmentBytes:
    async def test_an_inline_attachment_is_its_text_with_no_network(self, call):
        msg = _message_with(_inline(text="héllo"))

        assert await call("attachment_bytes", msg, 0) == "héllo".encode()

    @respx.mock
    async def test_a_blob_is_downloaded_and_opened_against_the_manifest(self, call):
        entry, stored = _blob()
        route = _serve(entry, stored)

        data = await call("attachment_bytes", _message_with(entry), 0)

        assert data == FILE
        assert "authorization" not in route.calls[0].request.headers

    @respx.mock
    async def test_a_tampered_object_raises_and_returns_no_plaintext(self, call):
        entry, stored = _blob()
        tampered = stored[:-1] + bytes([stored[-1] ^ 1])
        _serve(entry, tampered)

        with pytest.raises(BlobIntegrityError) as failed:
            await call("attachment_bytes", _message_with(entry), 0)

        assert failed.value.step is BlobIntegrityStep.SHA256_CIPHER

    @respx.mock
    async def test_a_blob_the_message_did_not_grant_is_never_fetched(self, call):
        entry, stored = _blob()
        route = _serve(entry, stored)

        with pytest.raises(AttachmentNotGrantedError) as refused:
            await call("attachment_bytes", _message_with(entry, listed=False), 0)

        assert refused.value.index == 0
        assert not route.called

    @respx.mock
    async def test_a_blob_on_a_message_without_blobs_is_opened_by_asking_the_server(self, call):
        entry, stored = _blob()
        route = _serve(entry, stored)

        data = await call("attachment_bytes", _message_with(entry, listed=None), 0)

        assert data == FILE
        assert route.called

    @pytest.mark.parametrize("index", [-1, 1])
    async def test_an_index_with_no_attachment_is_not_found(self, call, index):
        with pytest.raises(AttachmentNotFoundError) as missing:
            await call("attachment_bytes", _message_with(_inline()), index)

        assert missing.value.index == index


def test_attachments_serialise_to_json_without_the_digest_as_raw_bytes():
    (one,), _ = attachments_from_plaintext(_plaintext(_inline()), None)

    dumped = json.loads(one.model_dump_json())

    assert dumped["sha256_plain"] == to_base64url(hashlib.sha256(b"hello").digest())
    assert isinstance(one, Attachment)


def test_from_entry_when_the_digest_is_not_canonical_then_it_raises_instead_of_defaulting():
    entry = {**_inline(), "sha256_plain": "not-a-digest"}

    with pytest.raises(ValueError, match="sha256_plain"):
        Attachment.from_entry(entry, index=0, granted=None, blob=None)
