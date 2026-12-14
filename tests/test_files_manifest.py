"""Manifest, names, fallback line, digest and the inline ceiling: ``tests/vectors/files/manifest.json``."""

from __future__ import annotations

import hashlib
import json

import pytest

from rine._files.entries import (
    ATTACHMENTS_SCHEMA,
    BLOB_ALG,
    INLINE_ENTRY_MAX,
    INLINE_PAYLOAD_MAX,
)
from rine._files.errors import (
    ForbiddenCharacterError,
    InlineBudgetExceededError,
    NameProblem,
    PayloadShapeError,
    TextField,
)
from rine._files.manifest import ManifestOk, ManifestRefused, validate_manifest
from rine._files.names import (
    media_type_problem,
    name_problem,
    note_problem,
    require_well_formed,
    sender_name,
    utf8_bytes,
)
from rine._files.payload import (
    attach_to_payload,
    attachments_digest,
    ensure_inline_budget,
    fallback_line,
    format_size,
    payload_schema_for,
    pick_kind,
    resolve_replaces,
    serialized_size,
    strip_fallback,
)
from rine._files.refusal import ManifestRefusal
from rine._utils import compact_json, loads_exact, to_base64url
from tests.files_vectors_support import load_vector

MANIFEST = load_vector("manifest.json")


def _id(case):
    return case.get("id") or repr(case.get("name", case.get("input", case.get("media_type"))))


def _verdict(verdict):
    if isinstance(verdict, ManifestOk):
        entries = [
            {"index": s.index, "kind": s.kind.value}
            | ({} if s.granted is None else {"granted": s.granted})
            for s in verdict.entries
        ]
        return {"valid": True, "entries": entries}
    return {"valid": False, "reason": verdict.reason.value} | (
        {} if verdict.index is None else {"index": verdict.index}
    )


def test_constants_match_the_vectors():
    constants = MANIFEST["constants"]
    assert constants["inline_payload_max"] == INLINE_PAYLOAD_MAX
    assert constants["inline_entry_max"] == INLINE_ENTRY_MAX
    assert constants["alg"] == BLOB_ALG
    assert constants["attachments_schema"] == ATTACHMENTS_SCHEMA


@pytest.mark.parametrize("case", MANIFEST["names"], ids=_id)
def test_name_problem_matches_the_vector(case):
    problem = name_problem(case["name"])
    assert (problem.value if problem else "accept") == case["expect"]


@pytest.mark.parametrize("case", MANIFEST["sender_names"], ids=_id)
def test_sender_name_matches_the_vector(case):
    result = sender_name(case["input"])
    assert result.name == case.get("name")
    assert (result.problem.value if result.problem else None) == case.get("problem")


@pytest.mark.parametrize("case", MANIFEST["media_types"], ids=_id)
def test_media_type_problem_matches_the_vector(case):
    problem = media_type_problem(case["media_type"])
    assert (problem.value if problem else "accept") == case["expect"]


@pytest.mark.parametrize("case", MANIFEST["payload_shape"], ids=_id)
def test_attach_to_payload_matches_the_vector(case):
    expect = case["expect"]
    if "error" in expect:
        with pytest.raises(PayloadShapeError) as caught:
            attach_to_payload(case["input"], case["attachments"])
        assert caught.value.code == expect["error"]
    else:
        assert attach_to_payload(case["input"], case["attachments"]) == expect["payload"]


@pytest.mark.parametrize("case", MANIFEST["sizes"], ids=lambda case: str(case["size"]))
def test_format_size_matches_the_vector(case):
    assert format_size(case["size"]) == case["text"]


@pytest.mark.parametrize("case", MANIFEST["fallback_line"], ids=_id)
def test_fallback_line_matches_the_vector(case):
    assert fallback_line(case["entries"]) == case["line"]


@pytest.mark.parametrize("case", MANIFEST["attachments_digest"], ids=_id)
def test_attachments_digest_matches_the_vector(case):
    assert attachments_digest(case["text"], case["entries"]).hex() == case["digest"]


@pytest.mark.parametrize("case", MANIFEST["manifests"], ids=_id)
def test_validate_manifest_matches_the_vector(case):
    verdict = validate_manifest(
        case["attachments"], limit=case["limit"], blob_ids=case["blob_ids"]
    )
    assert _verdict(verdict) == case["result"]


@pytest.mark.parametrize("case", MANIFEST["replaces"], ids=_id)
def test_resolve_replaces_matches_the_vector(case):
    referenced = case["referenced"]
    view = resolve_replaces(
        case["current_sender"], None if referenced is None else referenced["sender_agent_id"]
    )
    expect = case["view"]
    assert view.render.value == expect["render"]
    assert view.replaces_foreign == expect.get("replaces_foreign", False)
    assert view.replaces_unresolved == expect.get("replaces_unresolved", False)


@pytest.mark.parametrize("case", MANIFEST["pick_kind"], ids=_id)
def test_pick_kind_matches_the_vector(case):
    kind = pick_kind(
        utf8=case["utf8"],
        size=case["size"],
        force=case["force"],
        serialized_if_inline=case["serializedIfInline"],
    )
    assert kind.value == case["kind"]


@pytest.mark.parametrize(
    "case", MANIFEST["payload_schema"], ids=lambda case: str(case["blob_ids"])
)
def test_payload_schema_is_set_only_with_blobs(case):
    assert payload_schema_for(case["blob_ids"]) == case["payload_schema"]


def _inline_entry(name: str, text: str, media_type: str = "text/plain"):
    raw = utf8_bytes(text)
    return {
        "kind": "inline",
        "name": name,
        "media_type": media_type,
        "size": len(raw),
        "sha256_plain": to_base64url(hashlib.sha256(raw).digest()),
        "text": text,
    }


def _ceiling_payload_dict(extra: int = 0):
    recipe = MANIFEST["inline_ceiling"]["recipe"]
    entries = [
        _inline_entry(
            spec["name"],
            recipe["filler_char"]
            * (spec["filler_len"] + (extra if spec["name"] == "b.txt" else 0)),
            recipe["media_type"],
        )
        for spec in recipe["entries"]
    ]
    return {"text": fallback_line(entries), "attachments": entries}


def test_the_inline_ceiling_payload_is_exactly_the_budget():
    ceiling = MANIFEST["inline_ceiling"]
    payload = _ceiling_payload_dict()
    compact = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode()
    assert len(compact) == ceiling["payload_len"] == INLINE_PAYLOAD_MAX
    assert hashlib.sha256(compact).hexdigest() == ceiling["payload_sha256"]
    assert serialized_size(payload) == INLINE_PAYLOAD_MAX
    ensure_inline_budget(payload)


def test_one_byte_over_the_ceiling_is_refused():
    over = MANIFEST["inline_ceiling"]["over_ceiling"]
    payload = _ceiling_payload_dict(extra=1)
    assert serialized_size(payload) == over["payload_len"]
    with pytest.raises(InlineBudgetExceededError) as caught:
        ensure_inline_budget(payload)
    assert caught.value.code == over["expect"]


def test_strip_fallback_removes_only_the_manifests_own_line():
    entries = _ceiling_payload_dict()["attachments"]
    line = fallback_line(entries)
    assert strip_fallback(f"see attached\n\n{line}", entries) == "see attached"
    assert strip_fallback(line, entries) == ""
    assert strip_fallback("see attached\n\n[2 attachments: other (1 B)]", entries) == (
        "see attached\n\n[2 attachments: other (1 B)]"
    )


@pytest.mark.parametrize("text", ["a\ud800b", "\udc00", "a\ud83d"])
def test_a_lone_surrogate_in_sender_text_is_a_typed_refusal(text):
    for field in TextField:
        with pytest.raises(ForbiddenCharacterError) as caught:
            require_well_formed(text, field)
        assert caught.value.code == "forbidden_character"
        assert caught.value.field is field


def test_well_formed_text_passes_the_sender_check():
    require_well_formed("naive cafe é \U0001f600", TextField.NOTE)


def test_a_lone_surrogate_reads_as_the_replacement_character_like_the_ts_stack():
    assert utf8_bytes("a\ud800b") == b"a\xef\xbf\xbdb"
    assert utf8_bytes("\U0001f600") == "\U0001f600".encode()


def test_a_received_inline_entry_with_a_lone_surrogate_is_refused_without_raising():
    entry = _inline_entry("x.txt", "a\ud800b")
    assert entry["size"] == 5
    verdict = validate_manifest([entry], limit=10, blob_ids=[])
    assert isinstance(verdict, ManifestRefused)
    assert (verdict.reason, verdict.index) == (ManifestRefusal.FORBIDDEN_CHARACTER, 0)


@pytest.mark.parametrize("case", MANIFEST["meta_notes"])
def test_note_problem_matches_the_vector(case):
    problem = note_problem(case["note"])
    assert (problem.value if problem else "accept") == case["expect"]


def test_a_lone_surrogate_in_a_name_is_forbidden_character_not_an_encode_error():
    assert name_problem("a\ud800b") is NameProblem.FORBIDDEN_CHARACTER
    entry = {**_inline_entry("x.txt", "ok"), "name": "a\ud800b"}
    verdict = validate_manifest([entry], limit=10, blob_ids=[])
    assert not isinstance(verdict, ManifestOk)
    assert verdict.reason is ManifestRefusal.BAD_NAME


@pytest.mark.parametrize("case", MANIFEST["manifests_raw_numbers"], ids=_id)
def test_validate_manifest_reads_the_raw_json_text_of_a_count(case):
    if not case["parses"]:
        with pytest.raises(ValueError, match="not a JSON value"):
            loads_exact(case["attachments_json"])
        return
    verdict = validate_manifest(
        loads_exact(case["attachments_json"]), limit=case["limit"], blob_ids=case["blob_ids"]
    )
    assert _verdict(verdict) == case["result"]


def test_a_lone_surrogate_in_the_digest_input_is_a_typed_refusal():
    entry = {**_inline_entry("x.txt", "ok"), "name": "a\ud800b"}
    with pytest.raises(ForbiddenCharacterError) as caught:
        attachments_digest("fine", [entry])
    assert caught.value.code == "forbidden_character"
    with pytest.raises(ForbiddenCharacterError):
        attachments_digest("a\ud800b", [])


def test_a_lone_surrogate_in_a_payload_is_refused_by_the_inline_budget():
    with pytest.raises(ForbiddenCharacterError) as caught:
        ensure_inline_budget({"text": "a\ud800b"})
    assert caught.value.field is TextField.PAYLOAD
    with pytest.raises(ForbiddenCharacterError):
        serialized_size({"text": "a\ud800b"})


def test_the_inline_budget_counts_the_bytes_the_sealer_writes_for_non_ascii_text():
    payload = {"text": "caf\u00e9 \U0001f600"}
    assert serialized_size(payload) == len(compact_json(payload))
    assert serialized_size(payload) == len(b'{"text":"caf\xc3\xa9 \xf0\x9f\x98\x80"}')
