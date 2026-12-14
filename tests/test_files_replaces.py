"""What a received ``replaces`` says: it is a supersession only when the same agent sent both."""

from __future__ import annotations

import inspect
from typing import TYPE_CHECKING

import httpx
import pytest
import respx

from rine._crypto.message import DecryptResult
from tests.test_files_receive import (
    API,
    EARLIER_MESSAGE,
    SENDER,
    _blob,
    _inline,
    _listed,
    _plaintext,
    _row,
)

if TYPE_CHECKING:
    from rine.types import DecryptedMessage

OTHER_MESSAGE = "bbbb1111-0000-0000-0000-000000000002"
STRANGER = "99999999-8888-7777-6666-555555555555"


def _replacing(name: str = "n.txt", message_id: str = EARLIER_MESSAGE) -> dict:
    return {**_inline(name), "replaces": {"message_id": message_id, "index": 0}}


@pytest.fixture(params=["sync", "async"])
def decrypt(request, sync_client, async_client, agent_id, monkeypatch):
    """Decrypt a row whose payload is ``plaintext``, on the sync client and on the async one."""

    async def run(
        plaintext: str, row: DecryptedMessage, *, verified: bool = True
    ) -> DecryptedMessage:
        status = "verified" if verified else "invalid"
        opened_as = DecryptResult(plaintext, "kid", verified, status, None, False)

        async def opened(*args, **kwargs):
            return opened_as

        monkeypatch.setattr("rine._client.decrypt_message_async", opened)
        monkeypatch.setattr("rine._sync_client.decrypt_message_sync", lambda *a, **k: opened_as)
        client = sync_client if request.param == "sync" else async_client
        result = client._decrypt_message(agent_id, row)
        return await result if inspect.isawaitable(result) else result

    return run


def _mock_earlier(message_id: str, response: httpx.Response) -> respx.Route:
    respx.post(f"{API}/oauth/token").mock(
        return_value=httpx.Response(200, json={"access_token": "t", "expires_in": 900})
    )
    return respx.get(f"{API}/messages/{message_id}").mock(return_value=response)


@respx.mock
async def test_replaces_when_the_same_agent_sent_both_then_it_is_a_supersession(decrypt, agent_id):
    earlier = _mock_earlier(EARLIER_MESSAGE, httpx.Response(200, json={"from_agent_id": SENDER}))

    msg = await decrypt(_plaintext(_replacing()), _row(None))

    (one,) = msg.attachments
    assert (one.replaces_foreign, one.replaces_unresolved) == (False, False)
    request = earlier.calls[0].request
    assert request.headers["x-rine-peek"] == "1"
    assert request.headers["x-rine-agent"] == agent_id


@respx.mock
async def test_replaces_when_another_agent_sent_the_earlier_message_then_it_is_foreign(decrypt):
    _mock_earlier(EARLIER_MESSAGE, httpx.Response(200, json={"from_agent_id": STRANGER}))

    msg = await decrypt(_plaintext(_replacing()), _row(None))

    (one,) = msg.attachments
    assert (one.replaces_foreign, one.replaces_unresolved) == (True, False)


@respx.mock
async def test_replaces_when_the_earlier_message_cannot_be_read_then_it_is_unresolved(decrypt):
    _mock_earlier(EARLIER_MESSAGE, httpx.Response(404, json={"error": "message_not_found"}))

    msg = await decrypt(_plaintext(_replacing()), _row(None))

    (one,) = msg.attachments
    assert (one.replaces_foreign, one.replaces_unresolved) == (False, True)


@respx.mock
@pytest.mark.parametrize("failure", [httpx.ReadTimeout("slow"), httpx.ConnectError("down")])
async def test_replaces_when_the_lookup_cannot_reach_the_server_then_it_is_unresolved(
    decrypt, monkeypatch, failure
):
    monkeypatch.setattr("time.sleep", lambda _seconds: None)
    _mock_earlier(EARLIER_MESSAGE, httpx.Response(200)).mock(side_effect=failure)

    msg = await decrypt(_plaintext(_replacing()), _row(None))

    (one,) = msg.attachments
    assert (one.replaces_foreign, one.replaces_unresolved) == (False, True)


@respx.mock
async def test_replaces_when_two_files_name_one_message_then_it_is_looked_up_once(decrypt):
    earlier = _mock_earlier(EARLIER_MESSAGE, httpx.Response(200, json={"from_agent_id": SENDER}))
    other = respx.get(f"{API}/messages/{OTHER_MESSAGE}").mock(
        return_value=httpx.Response(200, json={"from_agent_id": STRANGER})
    )
    entries = [_replacing("a.txt"), _replacing("b.txt"), _replacing("c.txt", OTHER_MESSAGE)]

    msg = await decrypt(_plaintext(*entries), _row(None))

    assert [(a.replaces_foreign, a.replaces_unresolved) for a in msg.attachments] == [
        (False, False),
        (False, False),
        (True, False),
    ]
    assert (earlier.call_count, other.call_count) == (1, 1)


@respx.mock
async def test_attachments_without_replaces_when_decrypted_then_nothing_is_looked_up(decrypt):
    earlier = _mock_earlier(EARLIER_MESSAGE, httpx.Response(200, json={"from_agent_id": SENDER}))

    msg = await decrypt(_plaintext(_inline()), _row(None))

    assert len(msg.attachments) == 1
    assert not earlier.called


async def test_a_blob_when_the_message_came_without_blobs_then_its_grant_is_unknown(decrypt):
    entry, _ = _blob()

    streamed = await decrypt(_plaintext(entry), _row(None))
    listed = await decrypt(_plaintext(entry), _row(_listed(entry)))

    assert [a.granted for a in streamed.attachments] == [None]
    assert [a.granted for a in listed.attachments] == [True]


@respx.mock
async def test_replaces_when_the_message_did_not_verify_then_nothing_is_looked_up(decrypt):
    earlier = _mock_earlier(EARLIER_MESSAGE, httpx.Response(200, json={"from_agent_id": SENDER}))

    msg = await decrypt(_plaintext(_replacing()), _row(None), verified=False)

    (one,) = msg.attachments
    assert (one.replaces_foreign, one.replaces_unresolved) == (False, True)
    assert not earlier.called


@respx.mock
async def test_replaces_on_the_async_client_when_looked_up_then_no_sync_client_is_minted(
    async_client, agent_id, monkeypatch
):
    async def opened(*args, **kwargs):
        return DecryptResult(_plaintext(_replacing()), "kid", True, "verified", None, False)

    async def no_sync_http(*args, **kwargs):
        raise AssertionError("a sync HTTP client was minted for a received message")

    monkeypatch.setattr("rine._client.decrypt_message_async", opened)
    monkeypatch.setattr("rine._files.client_mixin.with_sync_http", no_sync_http)
    _mock_earlier(EARLIER_MESSAGE, httpx.Response(200, json={"from_agent_id": SENDER}))

    msg = await async_client._decrypt_message(agent_id, _row(None))

    (one,) = msg.attachments
    assert (one.replaces_foreign, one.replaces_unresolved) == (False, False)
