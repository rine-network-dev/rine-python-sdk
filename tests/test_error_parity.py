"""The error contract the TypeScript SDK twins.

Every body literal, code constant and message here is also asserted by
``rine-ts-sdk/src/errors-parity.test.ts``, and the constants are read back out of
the TypeScript source, so a drift on either stack fails its own suite.
"""

from __future__ import annotations

import re

import httpx
import pytest
import respx

from rine import RineClient, SyncRineClient
from rine._group_send import encrypt_for_group_sync
from rine._http import SyncHttpClient, _check_response
from rine.errors import (
    AGENT_ID_MISMATCH_CODE,
    ESCROW_GAP_CODE,
    GROUP_IDENTITY_MISMATCH_CODE,
    MLS_INIT_IN_FLIGHT_CODE,
    ORG_MISMATCH_CODE,
    AgentIdMismatchError,
    CryptoError,
    EscrowGapError,
    GroupIdentityMismatchError,
    MlsInitInFlightError,
    NotFoundError,
    OrgMismatchError,
    RateLimitError,
    RineApiError,
    raise_for_status,
    rine_error_code,
)
from rine.testing import write_agent_identity, write_owner
from tests.contract.ts_twin import CORE_SRC

API = "https://rine.network"
AGENT_ID = "00000000-1111-2222-3333-444444444444"
GROUP_ID = "bbbbbbbb-cccc-dddd-eeee-ffffffffffff"
GROUP_HANDLE = "board@acme.rine.network"

#: The response bodies both stacks parse: ``(raw body, code, body)``.
BODIES = {
    "a_body_with_an_error_code": (
        '{"error":"RINE_ORG_MISMATCH","detail":"wrong org"}',
        "RINE_ORG_MISMATCH",
        {"error": "RINE_ORG_MISMATCH", "detail": "wrong org"},
    ),
    "a_body_without_a_code": ('{"detail":"nope"}', None, {"detail": "nope"}),
    "a_non_json_body": ("Bad Gateway", None, None),
    "a_json_array_body": ('["a"]', None, None),
    "a_non_string_error_member": ('{"error":7}', None, {"error": 7}),
    "an_empty_error_member": ('{"error":""}', None, {"error": ""}),
}


def _raised(status: int, text: str) -> RineApiError:
    with pytest.raises(RineApiError) as excinfo:
        _check_response(httpx.Response(status, text=text))
    return excinfo.value


@pytest.mark.parametrize(("raw", "code", "body"), BODIES.values(), ids=BODIES.keys())
def test_check_response_when_the_body_is_given_then_code_and_body_match_the_ts_twin(
    raw, code, body
):
    err = _raised(400, raw)

    assert err.status == 400
    assert err.code == code
    assert err.body == body
    assert rine_error_code(err) == code


def test_rine_error_code_when_the_error_is_foreign_then_it_is_none():
    assert rine_error_code(ValueError("x")) is None
    assert rine_error_code(None) is None


def test_raise_for_status_when_no_body_is_given_then_code_and_body_are_none():
    with pytest.raises(NotFoundError) as excinfo:
        raise_for_status(404, "missing")

    assert excinfo.value.code is None
    assert excinfo.value.body is None


def test_check_response_when_the_status_is_429_then_it_carries_retry_after_and_the_body():
    with pytest.raises(RateLimitError) as excinfo:
        _check_response(
            httpx.Response(429, text='{"error":"rate_limited"}', headers={"Retry-After": "7"})
        )

    assert excinfo.value.retry_after == 7
    assert excinfo.value.code == "rate_limited"


def _ts_literal(path, name: str) -> str:
    text = path.read_text(encoding="utf-8")
    match = re.search(rf'const {name}\s*=\s*"([^"]+)"', text)
    assert match is not None, name
    return match.group(1)


CODES = [
    (AGENT_ID_MISMATCH_CODE, AgentIdMismatchError, "errors-refusals.ts", "AGENT_ID_MISMATCH_CODE"),
    (ORG_MISMATCH_CODE, OrgMismatchError, "errors-refusals.ts", "ORG_MISMATCH_CODE"),
    (ESCROW_GAP_CODE, EscrowGapError, "errors-refusals.ts", "ESCROW_GAP_CODE"),
    (
        GROUP_IDENTITY_MISMATCH_CODE,
        GroupIdentityMismatchError,
        "errors-group-identity.ts",
        "GROUP_IDENTITY_MISMATCH_CODE",
    ),
]


@pytest.mark.parametrize(("code", "cls", "ts_file", "ts_name"), CODES, ids=[c[3] for c in CODES])
def test_code_when_read_then_it_equals_the_class_code_and_the_ts_literal(
    code, cls, ts_file, ts_name
):
    assert cls.code == code
    assert code == _ts_literal(CORE_SRC / ts_file, ts_name)


IN_FLIGHT_MESSAGE = (
    "Group board@acme.rine.network is initialising MLS. The server accepts only MLS "
    "messages here, and the group has no MLS state to encrypt with yet. "
    "Retry once the init completes; a stuck init self-clears server-side after 15 minutes."
)


def test_mls_init_in_flight_when_built_then_code_and_message_equal_the_ts_twin():
    err = MlsInitInFlightError(GROUP_HANDLE)

    assert err.code == MLS_INIT_IN_FLIGHT_CODE == MlsInitInFlightError.code
    assert MLS_INIT_IN_FLIGHT_CODE == _ts_literal(
        CORE_SRC / "crypto" / "mls-init-in-flight.ts", "MLS_INIT_IN_FLIGHT_CODE"
    )
    assert str(err) == IN_FLIGHT_MESSAGE
    assert isinstance(err, CryptoError)
    assert err.group_handle == GROUP_HANDLE


@respx.mock
def test_send_when_the_group_init_is_in_flight_then_it_raises_before_any_encryption(
    tmp_config_dir,
):
    write_agent_identity(tmp_config_dir, AGENT_ID)
    respx.post(f"{API}/oauth/token").mock(
        return_value=httpx.Response(200, json={"access_token": "t", "expires_in": 900})
    )
    respx.get(f"{API}/groups").mock(
        return_value=httpx.Response(
            200,
            json={
                "items": [
                    {
                        "id": GROUP_ID,
                        "name": "board",
                        "handle": GROUP_HANDLE,
                        "created_at": "2024-01-01T00:00:00Z",
                        "mls_enabled": True,
                        "mls_group_id": None,
                        "mls_pending": True,
                    }
                ]
            },
        )
    )
    members = respx.get(f"{API}/groups/{GROUP_ID}/members").mock(
        return_value=httpx.Response(200, json={"items": []})
    )
    http = SyncHttpClient(config_dir=tmp_config_dir, api_url=API)
    try:
        with pytest.raises(MlsInitInFlightError) as excinfo:
            encrypt_for_group_sync(http, tmp_config_dir, AGENT_ID, GROUP_HANDLE, {"a": 1})
    finally:
        http.close()

    assert excinfo.value.group_handle == GROUP_HANDLE
    assert excinfo.value.code == "RINE_GROUP_MLS_INIT_IN_FLIGHT"
    assert not members.called, "nothing is fanned out while the init is in flight"


class TestWithOptionsKeepsState:
    @pytest.fixture
    def dirs(self, tmp_path, monkeypatch):
        monkeypatch.delenv("RINE_OWNER_DIR", raising=False)
        runtime = str(tmp_path / "runtime")
        owner = str(tmp_path / "owner")
        write_agent_identity(runtime, AGENT_ID)
        write_owner(owner)
        return runtime, owner

    @pytest.mark.parametrize("client_class", [SyncRineClient, RineClient])
    def test_with_options_when_the_client_has_an_owner_dir_and_profile_then_both_carry_over(
        self, client_class, dirs
    ):
        runtime, owner = dirs
        client = client_class(config_dir=runtime, api_url=API, owner_dir=owner, profile="work")

        derived = client.with_options(timeout=5.0)

        assert derived._owner_dir == client._owner_dir == owner
        assert derived._profile == "work"
        assert derived._agent_only is False

    @pytest.mark.parametrize("client_class", [SyncRineClient, RineClient])
    def test_with_options_when_the_client_is_agent_only_then_the_derived_one_is_too(
        self, client_class, dirs
    ):
        runtime, _ = dirs
        client = client_class(config_dir=runtime, api_url=API, agent_only=True)

        derived = client.with_options(max_retries=0)

        assert derived._agent_only is True
        assert derived._owner_dir is None

    def test_with_options_when_an_http_client_was_injected_then_the_derived_one_shares_it(
        self, dirs
    ):
        runtime, owner = dirs
        injected = httpx.Client(
            transport=httpx.MockTransport(lambda request: httpx.Response(200, json={}))
        )
        client = SyncRineClient(
            config_dir=runtime, api_url=API, owner_dir=owner, http_client=injected
        )

        derived = client.with_options(timeout=1.0)
        derived.close()

        assert not injected.is_closed

    @pytest.mark.parametrize("client_class", [SyncRineClient, RineClient])
    def test_with_agent_and_with_timeout_when_called_then_only_that_option_changes(
        self, client_class, dirs
    ):
        runtime, owner = dirs
        client = client_class(config_dir=runtime, api_url=API, owner_dir=owner, profile="work")

        as_agent = client.with_agent("bot")
        slower = client.with_timeout(2.5)

        assert as_agent._agent == "bot"
        assert as_agent._timeout == client._timeout
        assert slower._timeout == 2.5
        assert slower._agent == client._agent
        assert as_agent._profile == slower._profile == "work"


def test_package_root_when_read_then_it_exports_the_recovery_and_error_names_the_ts_entry_does():
    import rine

    for name in (
        "AGENT_ID_MISMATCH_CODE",
        "ESCROW_GAP_CODE",
        "GROUP_IDENTITY_MISMATCH_CODE",
        "MLS_INIT_IN_FLIGHT_CODE",
        "ORG_MISMATCH_CODE",
        "MlsInitInFlightError",
        "PhraseError",
        "rine_error_code",
        "validate_slug",
    ):
        assert name in rine.__all__
        assert getattr(rine, name) is not None
    assert issubclass(rine.PhraseError, rine.CryptoError)
