"""The blob routes and the object store behind them: only the network is mocked."""

from __future__ import annotations

import json

import httpx
import pytest
import respx

from rine._files import api
from rine._files.crypto import decrypt_blob, encrypt_blob
from rine._files.errors import (
    BlobIntegrityError,
    BlobIntegrityStep,
    BlobTransferError,
    BlobTransferProblem,
    BlobTransferStage,
)
from rine._files.file_error_map import FILE_ERRORS
from rine._files.server_errors import BlobGoneError, OverQuotaError
from rine.errors import RateLimitError, RineApiError

API = "https://rine.network"
STORE = "https://store.example/objects/abc"
BLOB_ID = "11111111-2222-3333-4444-555555555555"
SIGNED_HEADERS = {"x-amz-checksum-sha256": "c2ln", "content-type": "application/octet-stream"}


def _mock_token() -> None:
    respx.post(f"{API}/oauth/token").mock(
        return_value=httpx.Response(200, json={"access_token": "test-token", "expires_in": 900})
    )


def _mock_upload(put_status: int = 200) -> dict[str, respx.Route]:
    return {
        "create": respx.post(f"{API}/blobs").mock(
            return_value=httpx.Response(
                201,
                json={
                    "blob_id": BLOB_ID,
                    "upload": {"url": STORE, "headers": SIGNED_HEADERS},
                },
            )
        ),
        "put": respx.put(STORE).mock(return_value=httpx.Response(put_status)),
        "commit": respx.post(f"{API}/blobs/{BLOB_ID}/commit").mock(
            return_value=httpx.Response(200, json={"blob_id": BLOB_ID, "state": "committed"})
        ),
    }


def _mock_download(sealed: bytes, *, cipher_size: int | None = None, status: int = 200):
    respx.get(f"{API}/blobs/{BLOB_ID}").mock(
        return_value=httpx.Response(
            200,
            json={
                "url": STORE,
                "cipher_size": len(sealed) if cipher_size is None else cipher_size,
            },
        )
    )
    return respx.get(STORE).mock(return_value=httpx.Response(status, content=sealed))


class TestUpload:
    @respx.mock
    def test_upload_blob_puts_the_exact_signed_headers_and_no_credentials(self, sync_client):
        _mock_token()
        routes = _mock_upload()
        sealed = encrypt_blob(b"report body")

        blob_id = api.upload_blob(sync_client._http, sealed)

        assert blob_id == BLOB_ID
        put = routes["put"].calls[0].request
        assert put.content == sealed.object
        assert "authorization" not in put.headers
        for name, value in SIGNED_HEADERS.items():
            assert put.headers[name] == value
        create = routes["create"].calls[0].request
        assert create.headers["authorization"] == "Bearer test-token"
        assert routes["commit"].called

    @respx.mock
    def test_upload_blob_for_a_space_sends_its_purpose_and_group(self, sync_client):
        _mock_token()
        routes = _mock_upload()

        api.upload_blob(
            sync_client._http, encrypt_blob(b"x"), purpose=api.BlobPurpose.SPACE, group_id="g-1"
        )

        body = json.loads(routes["create"].calls[0].request.content)
        assert body["purpose"] == "space"
        assert body["group_id"] == "g-1"

    @respx.mock
    def test_upload_blob_by_default_is_an_attachment_with_no_group(self, sync_client):
        _mock_token()
        routes = _mock_upload()

        api.upload_blob(sync_client._http, encrypt_blob(b"x"))

        body = json.loads(routes["create"].calls[0].request.content)
        assert body["purpose"] == "attachment"
        assert "group_id" not in body

    @pytest.mark.parametrize(
        ("purpose", "group_id"),
        [("space", None), ("attachment", "g-1")],
        ids=["space_without_group", "attachment_with_group"],
    )
    def test_upload_blob_when_purpose_and_group_disagree_is_refused_before_any_request(
        self, sync_client, purpose, group_id
    ):
        with pytest.raises(ValueError, match="group"):
            api.upload_blob(
                sync_client._http,
                encrypt_blob(b"x"),
                purpose=api.BlobPurpose(purpose),
                group_id=group_id,
            )

    @respx.mock
    def test_upload_blob_when_the_store_refuses_then_nothing_is_committed(self, sync_client):
        _mock_token()
        routes = _mock_upload(put_status=403)

        with pytest.raises(BlobTransferError) as refused:
            api.upload_blob(sync_client._http, encrypt_blob(b"x"))

        assert refused.value.status == 403
        assert refused.value.stage is BlobTransferStage.UPLOAD
        assert refused.value.problem is BlobTransferProblem.STATUS
        assert not routes["commit"].called

    @respx.mock
    def test_upload_blob_when_the_store_redirects_then_it_is_refused_not_followed(
        self, sync_client
    ):
        _mock_token()
        routes = _mock_upload(put_status=307)
        elsewhere = respx.put("https://elsewhere.example/").mock(return_value=httpx.Response(200))

        with pytest.raises(BlobTransferError) as refused:
            api.upload_blob(sync_client._http, encrypt_blob(b"x"))

        assert refused.value.status == 307
        assert refused.value.stage is BlobTransferStage.UPLOAD
        assert refused.value.problem is BlobTransferProblem.REDIRECT
        assert not elsewhere.called
        assert not routes["commit"].called


class TestDownload:
    @respx.mock
    def test_fetch_blob_when_the_store_matches_then_returns_the_object(self, sync_client):
        _mock_token()
        sealed = encrypt_blob(b"the file")
        store = _mock_download(sealed.object)

        data = api.fetch_blob(sync_client._http, BLOB_ID, cipher_size=len(sealed.object))

        opened = decrypt_blob(
            data,
            key=sealed.key,
            key_commit=sealed.key_commit,
            cipher_size=len(sealed.object),
            sha256_cipher=sealed.sha256_cipher,
            size=len(b"the file"),
            sha256_plain=sealed.sha256_plain,
        )
        assert opened == b"the file"
        assert "authorization" not in store.calls[0].request.headers

    @respx.mock
    def test_fetch_blob_when_the_server_names_another_size_then_integrity_error_before_download(
        self, sync_client
    ):
        _mock_token()
        sealed = encrypt_blob(b"the file")
        store = _mock_download(sealed.object, cipher_size=len(sealed.object) + 1)

        with pytest.raises(BlobIntegrityError) as failed:
            api.fetch_blob(sync_client._http, BLOB_ID, cipher_size=len(sealed.object))

        assert failed.value.step is BlobIntegrityStep.CIPHER_SIZE
        assert not store.called

    @respx.mock
    @pytest.mark.parametrize("delta", [1, -1])
    def test_fetch_blob_when_the_store_sends_another_length_then_integrity_error(
        self, sync_client, delta
    ):
        _mock_token()
        sealed = encrypt_blob(b"the file")
        served = sealed.object + b"!" if delta > 0 else sealed.object[:-1]
        _mock_download(served, cipher_size=len(sealed.object))

        with pytest.raises(BlobIntegrityError) as failed:
            api.fetch_blob(sync_client._http, BLOB_ID, cipher_size=len(sealed.object))

        assert failed.value.step is BlobIntegrityStep.CIPHER_SIZE

    @respx.mock
    def test_fetch_blob_when_the_store_redirects_then_it_is_refused_not_followed(
        self, sync_client
    ):
        _mock_token()
        sealed = encrypt_blob(b"the file")
        respx.get(f"{API}/blobs/{BLOB_ID}").mock(
            return_value=httpx.Response(
                200, json={"url": STORE, "cipher_size": len(sealed.object)}
            )
        )
        respx.get(STORE).mock(
            return_value=httpx.Response(302, headers={"location": "https://elsewhere.example/"})
        )
        elsewhere = respx.get("https://elsewhere.example/").mock(
            return_value=httpx.Response(200, content=sealed.object)
        )

        with pytest.raises(BlobTransferError) as refused:
            api.fetch_blob(sync_client._http, BLOB_ID, cipher_size=len(sealed.object))

        assert refused.value.status == 302
        assert refused.value.stage is BlobTransferStage.DOWNLOAD
        assert refused.value.problem is BlobTransferProblem.REDIRECT
        assert not elsewhere.called


class TestServerErrors:
    @respx.mock
    @pytest.mark.parametrize(
        ("code", "status"),
        [
            ("files_disabled", 503),
            ("file_too_large", 413),
            ("upload_budget_exhausted", 429),
            ("over_quota", 429),
            ("upload_mismatch", 422),
            ("upload_incomplete", 409),
            ("blob_not_found", 404),
            ("blob_gone", 410),
            ("blob_lost", 410),
            ("egress_budget_exhausted", 429),
            ("too_many_attachments", 422),
            ("attachments_not_allowed_in_open_groups", 422),
        ],
    )
    async def test_a_file_code_raises_its_class_which_is_still_the_status_class(
        self, call, code, status, monkeypatch
    ):
        monkeypatch.setattr("rine._http.time.sleep", lambda _: None)
        _mock_token()
        respx.get(f"{API}/blobs").mock(
            return_value=httpx.Response(
                status, json={"error": code, "detail": "words"}, headers={"Retry-After": "7"}
            )
        )

        with pytest.raises(RineApiError) as raised:
            await call("my_blobs")

        assert type(raised.value) is FILE_ERRORS[code]
        assert raised.value.status == status
        assert raised.value.code == code
        if status == 429:
            assert isinstance(raised.value, RateLimitError)
            assert raised.value.retry_after == 7

    @respx.mock
    async def test_a_file_code_on_the_wrong_status_stays_the_plain_status_error(self, call):
        _mock_token()
        respx.get(f"{API}/blobs").mock(
            return_value=httpx.Response(400, json={"error": "blob_gone", "detail": "odd"})
        )

        with pytest.raises(RineApiError) as raised:
            await call("my_blobs")

        assert type(raised.value) is not BlobGoneError
        assert raised.value.code == "blob_gone"

    @respx.mock
    async def test_typed_fields_read_the_body(self, call):
        _mock_token()
        respx.get(f"{API}/blobs").mock(
            return_value=httpx.Response(
                429,
                json={
                    "error": "over_quota",
                    "limit": 100,
                    "used": 99,
                    "frees_at": "2026-12-09T00:00:00Z",
                },
            )
        )

        with pytest.raises(OverQuotaError) as raised:
            await call("my_blobs")

        assert (raised.value.limit, raised.value.used) == (100, 99)
        assert raised.value.frees_at is not None
        assert raised.value.frees_at.year == 2026

    @respx.mock
    @pytest.mark.parametrize(
        "code", ["upload_budget_exhausted", "over_quota", "object_limit", "presign_limit"]
    )
    async def test_a_spent_budget_is_not_slept_on(self, call, code, monkeypatch):
        slept: list[float] = []
        monkeypatch.setattr("rine._http.time.sleep", slept.append)
        _mock_token()
        route = respx.get(f"{API}/blobs").mock(
            return_value=httpx.Response(
                429, json={"error": code}, headers={"Retry-After": "40000"}
            )
        )

        with pytest.raises(RateLimitError):
            await call("my_blobs")

        assert route.call_count == 1
        assert slept == []

    @respx.mock
    async def test_an_ordinary_429_is_still_retried(self, call, monkeypatch):
        slept: list[float] = []
        monkeypatch.setattr("rine._http.time.sleep", slept.append)
        _mock_token()
        respx.get(f"{API}/blobs").mock(
            side_effect=[
                httpx.Response(429, json={"error": "rate_limited"}, headers={"Retry-After": "2"}),
                httpx.Response(200, json={"items": [], "next_cursor": None}),
            ]
        )

        page = await call("my_blobs")

        assert page.items == []
        assert slept == [2.0]


class TestListings:
    @respx.mock
    async def test_files_usage_ignores_members_a_later_server_adds(self, call):
        _mock_token()
        route = respx.get(f"{API}/org/files/usage").mock(
            return_value=httpx.Response(
                200, json={"used_bytes": 5, "limit_bytes": 50, "new_member_from_a_later_server": 1}
            )
        )

        usage = await call("files_usage")

        assert (usage.used_bytes, usage.limit_bytes) == (5, 50)
        assert route.called

    @respx.mock
    async def test_files_usage_when_an_agent_is_named_then_it_acts_as_that_agent(self, call):
        _mock_token()
        route = respx.get(f"{API}/org/files/usage").mock(
            return_value=httpx.Response(200, json={"used_bytes": 5, "limit_bytes": 50})
        )

        await call("files_usage", agent=BLOB_ID)

        assert route.calls[0].request.headers["X-Rine-Agent"] == BLOB_ID

    @respx.mock
    async def test_files_usage_types_the_daily_egress_and_uploads(self, call):
        _mock_token()
        respx.get(f"{API}/org/files/usage").mock(
            return_value=httpx.Response(
                200,
                json={
                    "used_bytes": 5,
                    "limit_bytes": 50,
                    "egress_today": 7,
                    "uploads_today": 3,
                },
            )
        )

        usage = await call("files_usage")

        assert (usage.egress_today, usage.uploads_today) == (7, 3)
        assert "egress_today" in type(usage).model_fields

    @respx.mock
    async def test_my_blobs_passes_the_cursor_and_parses_the_page(self, call):
        _mock_token()
        route = respx.get(f"{API}/blobs").mock(
            return_value=httpx.Response(200, json={"items": [], "next_cursor": "c2"})
        )

        page = await call("my_blobs", "c1")

        assert page.next_cursor == "c2"
        assert b"cursor=c1" in route.calls[0].request.url.query
