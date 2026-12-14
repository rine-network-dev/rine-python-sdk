"""Sending attachments on both clients: only the network is mocked, the sealing is real."""

from __future__ import annotations

import inspect
import json

import httpx
import pytest
import respx

from rine import AttachmentInput, BlobRef, RineClient, SyncRineClient
from rine._crypto.keys import save_agent_keys
from rine._files.client_mixin import AsyncFilesMixin
from rine._files.crypto import decrypt_blob
from rine._files.entries import ATTACHMENTS_SCHEMA, INLINE_ENTRY_MAX
from rine._files.receive import attachments_from_plaintext
from rine._files.refusal import ManifestRefusal
from rine._files.sync_mixin import SyncFilesMixin
from rine._utils import compact_json, from_base64url
from rine.file_errors import (
    AttachmentNotGrantedError,
    InlineBudgetExceededError,
    ManifestInvalidError,
    PayloadShapeError,
    PayloadShapeRefusal,
)
from rine.testing import WORLD

API = "https://rine.network"
AGENT_ID = "00000000-1111-2222-3333-444444444444"
PEER_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
BLOB_ID = "11111111-2222-3333-4444-555555555555"
ORIGINAL_ID = "bbbb1111-0000-0000-0000-000000000001"
STORE = "https://store.example/objects/abc"
ROW = {
    "id": "cccccccc-dddd-eeee-ffff-000000000001",
    "conversation_id": "cccccccc-dddd-eeee-ffff-000000000002",
    "from_agent_id": AGENT_ID,
    "to_agent_id": PEER_ID,
    "type": "rine.v1.task_request",
    "encrypted_payload": "dGVzdA==",
    "encryption_version": "hpke-hybrid-v2",
    "created_at": "2024-01-01T00:00:00Z",
}


@pytest.fixture
def sealed(monkeypatch):
    """Every payload handed to the real sealer, in order."""
    seen: list[object] = []

    def spy(real):
        def wrapper(config_dir, sender, recipient, payload):
            seen.append(payload)
            return real(config_dir, sender, recipient, payload)

        return wrapper

    for module in ("rine._sync_client", "rine._client"):
        real = __import__(module, fromlist=["encrypt_message"]).encrypt_message
        monkeypatch.setattr(f"{module}.encrypt_message", spy(real))
    return seen


@pytest.fixture
def server(tmp_config_dir):
    """The API a 1:1 send and reply reach, with the blob routes; returns the routes by name."""
    save_agent_keys(tmp_config_dir, PEER_ID, WORLD.keys(PEER_ID))
    respx.post(f"{API}/oauth/token").mock(
        return_value=httpx.Response(200, json={"access_token": "t", "expires_in": 900})
    )
    respx.get(f"{API}/agents").mock(
        return_value=httpx.Response(
            200,
            json={
                "items": [
                    {
                        "id": AGENT_ID,
                        "name": "me",
                        "handle": "me@myorg.rine.network",
                        "created_at": "2024-01-01T00:00:00Z",
                    }
                ]
            },
        )
    )
    respx.get(f"{API}/.well-known/webfinger").mock(
        return_value=httpx.Response(200, json={"aliases": [f"{API}/agents/{PEER_ID}"]})
    )
    respx.get(f"{API}/agents/{PEER_ID}/keys").mock(
        return_value=httpx.Response(200, json=WORLD.keys_response(PEER_ID))
    )
    respx.get(f"{API}/messages/{ORIGINAL_ID}").mock(
        return_value=httpx.Response(
            200, json={**ROW, "id": ORIGINAL_ID, "from_agent_id": PEER_ID, "to_agent_id": AGENT_ID}
        )
    )
    return {
        "send": respx.post(f"{API}/messages").mock(return_value=httpx.Response(200, json=ROW)),
        "reply": respx.post(f"{API}/messages/{ORIGINAL_ID}/reply").mock(
            return_value=httpx.Response(200, json=ROW)
        ),
        "create": respx.post(f"{API}/blobs").mock(
            return_value=httpx.Response(
                201, json={"blob_id": BLOB_ID, "upload": {"url": STORE, "headers": {"x-k": "v"}}}
            )
        ),
        "put": respx.put(STORE).mock(return_value=httpx.Response(200)),
        "commit": respx.post(f"{API}/blobs/{BLOB_ID}/commit").mock(
            return_value=httpx.Response(200, json={})
        ),
    }


def _body(route: respx.Route) -> dict:
    return json.loads(route.calls[0].request.content)


def _sent_attachments(sealed: list[object]) -> list[dict]:
    payload = sealed[0]
    assert isinstance(payload, dict)
    return payload["attachments"]


@respx.mock
async def test_send_when_a_small_text_file_is_attached_then_it_goes_inline(call, server, sealed):
    await call(
        "send",
        "peer@acme.rine.network",
        {"text": "see this"},
        attachments=[AttachmentInput("notes.md", b"# notes\n")],
    )

    (entry,) = _sent_attachments(sealed)
    assert (entry["kind"], entry["text"], entry["name"]) == ("inline", "# notes\n", "notes.md")
    assert entry["media_type"] == "application/octet-stream"
    assert sealed[0]["text"].startswith("see this\n\n[1 attachment: notes.md (8 B)]")
    body = _body(server["send"])
    assert "blob_ids" not in body
    assert "payload_schema" not in body
    assert not server["create"].called


@respx.mock
async def test_send_when_a_binary_file_is_attached_then_it_is_sealed_uploaded_and_listed(
    call, server, sealed
):
    data = bytes(range(256)) * 20

    await call(
        "send",
        "peer@acme.rine.network",
        {"text": "data"},
        attachments=[AttachmentInput("blob.bin", data)],
    )

    (entry,) = _sent_attachments(sealed)
    assert entry["kind"] == "blob"
    assert entry["blob_id"] == BLOB_ID
    assert entry["size"] == len(data)
    stored = server["put"].calls[0].request.content
    assert "authorization" not in server["put"].calls[0].request.headers
    assert server["put"].calls[0].request.headers["x-k"] == "v"
    opened = decrypt_blob(
        stored,
        key=from_base64url(entry["key"]),
        key_commit=from_base64url(entry["key_commit"]),
        cipher_size=entry["cipher_size"],
        sha256_cipher=from_base64url(entry["sha256_cipher"]),
        size=entry["size"],
        sha256_plain=from_base64url(entry["sha256_plain"]),
    )
    assert opened == data
    body = _body(server["send"])
    assert body["blob_ids"] == [BLOB_ID]
    assert body["payload_schema"] == ATTACHMENTS_SCHEMA
    assert server["commit"].called


@respx.mock
async def test_send_when_inline_is_forced_off_then_a_text_file_becomes_a_blob(
    call, server, sealed
):
    await call(
        "send",
        "peer@acme.rine.network",
        {"text": "x"},
        attachments=[AttachmentInput("notes.txt", b"hello", inline=False)],
    )

    assert _sent_attachments(sealed)[0]["kind"] == "blob"


@respx.mock
async def test_send_when_a_text_file_is_over_the_inline_entry_limit_then_it_becomes_a_blob(
    call, server, sealed
):
    await call(
        "send",
        "peer@acme.rine.network",
        {"text": "x"},
        attachments=[AttachmentInput("big.txt", b"a" * (INLINE_ENTRY_MAX + 1))],
    )

    assert _sent_attachments(sealed)[0]["kind"] == "blob"


@respx.mock
async def test_reply_when_a_file_is_attached_then_the_reply_carries_the_blob_fields(
    call, server, sealed
):
    await call(
        "reply",
        ORIGINAL_ID,
        {"text": "done"},
        attachments=[AttachmentInput("out.bin", b"\xff\x01" * 100)],
    )

    body = _body(server["reply"])
    assert body["blob_ids"] == [BLOB_ID]
    assert body["payload_schema"] == ATTACHMENTS_SCHEMA


@respx.mock
async def test_send_when_nothing_is_attached_then_the_payload_is_untouched(call, server, sealed):
    await call("send", "peer@acme.rine.network", {"text": "plain"})

    assert sealed == [{"text": "plain"}]
    assert "blob_ids" not in _body(server["send"])


@respx.mock
@pytest.mark.parametrize(
    ("payload", "refusal"),
    [
        ({"text": "x", "attachments": []}, PayloadShapeRefusal.KEY_RESERVED),
        ({"text": 5}, PayloadShapeRefusal.TEXT_NOT_STRING),
        ("just a string", PayloadShapeRefusal.NEED_OBJECT_PAYLOAD),
    ],
)
async def test_send_when_the_payload_cannot_take_attachments_then_nothing_is_uploaded(
    call, server, payload, refusal
):
    with pytest.raises(PayloadShapeError) as refused:
        await call(
            "send",
            "peer@acme.rine.network",
            payload,
            attachments=[AttachmentInput("a.bin", b"\x00" * 10)],
        )

    assert refused.value.code == refusal.value
    assert not server["create"].called
    assert not server["send"].called


@respx.mock
@pytest.mark.parametrize(
    ("file", "reason"),
    [
        (AttachmentInput("a/b.txt", b"x"), ManifestRefusal.BAD_NAME),
        (
            AttachmentInput("a.txt", b"x", media_type="not a type"),
            ManifestRefusal.BAD_MEDIA_TYPE,
        ),
        (AttachmentInput("a.txt", b"\xff\xfe", inline=True), ManifestRefusal.INLINE_TEXT_MISSING),
    ],
)
async def test_send_when_a_file_is_unusable_then_it_is_refused_before_any_upload(
    call, server, file, reason
):
    with pytest.raises(ManifestInvalidError) as refused:
        await call(
            "send",
            "peer@acme.rine.network",
            {"text": "x"},
            attachments=[AttachmentInput("ok.bin", b"\x00" * 10), file],
        )

    assert refused.value.index == 1
    assert refused.value.reason is reason
    assert not server["create"].called


@respx.mock
async def test_send_when_forced_inline_data_is_over_the_entry_limit_then_it_is_refused(
    call, server
):
    with pytest.raises(InlineBudgetExceededError) as refused:
        await call(
            "send",
            "peer@acme.rine.network",
            {"text": "x"},
            attachments=[AttachmentInput("a.txt", b"x" * (INLINE_ENTRY_MAX + 1), inline=True)],
        )

    assert refused.value.limit == INLINE_ENTRY_MAX
    assert not server["create"].called


@respx.mock
async def test_send_when_inline_files_overflow_the_budget_then_the_blob_is_never_uploaded(
    call, server
):
    files = [AttachmentInput(f"t{i}.txt", b"y" * INLINE_ENTRY_MAX, inline=True) for i in range(2)]
    files.append(AttachmentInput("late.bin", b"\x00" * 10))

    with pytest.raises(InlineBudgetExceededError):
        await call("send", "peer@acme.rine.network", {"text": "x"}, attachments=files)

    assert not server["create"].called


def _received(entry: dict, *, granted: bool):
    blobs = [
        BlobRef(blob_id=entry["blob_id"], cipher_size=entry["cipher_size"], state="committed")
    ]
    attachments, malformed = attachments_from_plaintext(
        compact_json({"text": "t", "attachments": [entry]}).decode(), blobs if granted else []
    )
    assert malformed is None
    return attachments[0]


@respx.mock
async def test_send_when_a_received_blob_is_forwarded_then_its_key_goes_on_without_an_upload(
    call, server, sealed
):
    await call(
        "send",
        "peer@acme.rine.network",
        {"text": "first"},
        attachments=[AttachmentInput("blob.bin", b"\xff" * 64)],
    )
    entry = _sent_attachments(sealed)[0]
    server["create"].reset()
    forwarded = _received(
        {**entry, "replaces": {"message_id": ORIGINAL_ID, "index": 0}}, granted=True
    )

    await call("send", "peer@acme.rine.network", {"text": "fwd"}, attachments=[forwarded])

    again = sealed[1]["attachments"][0]
    assert again == entry
    assert not server["create"].called
    assert _body(server["send"])["blob_ids"] == [BLOB_ID]


@respx.mock
async def test_send_when_a_received_blob_was_not_granted_then_it_is_refused(call, server, sealed):
    await call(
        "send",
        "peer@acme.rine.network",
        {"text": "first"},
        attachments=[AttachmentInput("blob.bin", b"\xff" * 64)],
    )
    ungranted = _received(_sent_attachments(sealed)[0], granted=False)
    server["send"].reset()

    with pytest.raises(AttachmentNotGrantedError):
        await call("send", "peer@acme.rine.network", {"text": "fwd"}, attachments=[ungranted])

    assert not server["send"].called


def _public(cls: type) -> dict[str, list[str]]:
    return {
        name: [p for p in inspect.signature(member).parameters if p != "self"]
        for name, member in vars(cls).items()
        if callable(member) and not name.startswith("_")
    }


def test_the_two_clients_offer_the_same_file_methods_with_the_same_parameters():
    assert _public(SyncFilesMixin) == _public(AsyncFilesMixin)
    for name in ("send", "reply"):
        sync = inspect.signature(getattr(SyncRineClient, name)).parameters["attachments"]
        asynchronous = inspect.signature(getattr(RineClient, name)).parameters["attachments"]
        assert sync.default == asynchronous.default == ()
