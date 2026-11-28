"""A funnel hook's secret store is the same rules and the same file layout on both client stacks.

``rine relay`` and the TypeScript SDK read what the Python SDK writes, so the name rule, its
sentences and the path come from ``rine-core`` as written there, never restated here.

Lives in ``tests/contract/`` because that is the directory ``ci.sh`` runs for this package.
"""

from __future__ import annotations

import os
import re

import pytest

from rine._funnel_secrets import (
    AGENT_ID_SENTENCE,
    HOOK_NAME_MIN_LENGTH,
    HOOK_NAME_PATTERN,
    generate_hook_secret,
    hook_name_error,
    hook_name_pattern_error,
    hook_secret_path,
)
from rine.errors import (
    HOOK_CREATE_LOCK_STALE_MS,
    HookCreateInProgressError,
    HookSecretPurgeError,
    HookSecretStoreError,
)
from tests.contract.ts_twin import CORE_SRC, function_body, literals, source

pytestmark = pytest.mark.skipif(not CORE_SRC.is_dir(), reason="rine-core is not checked out")

KEY_STORE = "funnel/hook-key-store.ts"
HOOK_ERRORS = "funnel/hook-errors.ts"
AGENT = "0d0d0d0d-0d0d-4d0d-8d0d-0d0d0d0d0d0d"


def _ts_min_length_placeholder(text: str) -> str:
    return text.replace("${HOOK_NAME_MIN_LENGTH}", str(HOOK_NAME_MIN_LENGTH))


def test_the_hook_name_pattern_when_compared_with_core_then_it_is_equal() -> None:
    match = re.search(r"const HOOK_NAME_RE = /(.+)/;", source(KEY_STORE))

    assert match is not None
    assert match.group(1) == HOOK_NAME_PATTERN


def test_the_hook_name_minimum_length_when_compared_with_core_then_it_is_equal() -> None:
    match = re.search(r"export const HOOK_NAME_MIN_LENGTH = (\d+);", source(KEY_STORE))

    assert match is not None
    assert int(match.group(1)) == HOOK_NAME_MIN_LENGTH


def test_the_hook_name_sentences_when_compared_with_core_then_they_are_equal() -> None:
    core = literals(source(KEY_STORE))
    too_short = hook_name_error("a")
    wrong_shape = hook_name_error("A" * HOOK_NAME_MIN_LENGTH)

    assert _ts_min_length_placeholder(core).count(too_short) == 1
    assert core.count(wrong_shape) == 1
    assert hook_name_pattern_error("a") is None
    assert hook_name_pattern_error("A") == wrong_shape


def test_the_agent_id_sentence_when_compared_with_core_then_it_is_equal() -> None:
    assert literals(source(KEY_STORE)).count(AGENT_ID_SENTENCE) == 1


def _static_parts(sentence: str, *dynamic: str) -> list[str]:
    """What is left of ``sentence`` once the values it was built from are cut out."""
    return [part for part in re.split("|".join(map(re.escape, dynamic)), sentence) if part]


@pytest.mark.parametrize(
    ("error", "dynamic"),
    [
        (HookSecretStoreError.unreadable("«path»", "«reason»"), ("«path»", "«reason»")),
        (
            HookCreateInProgressError("«path»", "«name»", "«agent»"),
            ("«path»", "«name»", "«agent»", str(HOOK_CREATE_LOCK_STALE_MS // 60_000)),
        ),
        (
            HookSecretPurgeError("«path»", "«name»", OSError("«cause»")),
            ("«path»", "«name»", "[Errno None] «cause»", "«cause»"),
        ),
    ],
    ids=["store", "in-progress", "purge"],
)
def test_the_hook_secret_error_sentences_when_compared_with_core_then_every_clause_is_there(
    error: Exception, dynamic: tuple[str, ...]
) -> None:
    core = literals(source(HOOK_ERRORS))

    for clause in _static_parts(str(error), *dynamic):
        assert clause in core


def test_the_secret_path_when_compared_with_core_then_the_layout_is_equal() -> None:
    text = source(KEY_STORE)

    assert literals(function_body(text, "funnelSecretDir")) == "funnel"
    assert literals(function_body(text, "hookSecretPath")) == "${name}.secret"
    assert hook_secret_path("cfg", AGENT, "name") == os.path.join(
        "cfg", "funnel", AGENT, "name.secret"
    )


def test_the_generated_secret_when_compared_with_core_then_both_are_32_random_bytes_as_hex() -> (
    None
):
    assert 'randomBytes(32).toString("hex")' in function_body(
        source(KEY_STORE), "generateHookSecret"
    )
    assert re.fullmatch(r"[0-9a-f]{64}", generate_hook_secret())
