"""A payload nested past the parser's depth is a payload with no manifest, never an exception."""

from __future__ import annotations

import pytest

from rine._files.receive import attachments_from_plaintext
from rine._utils import loads_exact
from tests.files_vectors_support import deep_text, load_vector

DEEP = load_vector("manifest.json")["deep_payloads"]


@pytest.mark.parametrize("case", DEEP, ids=lambda case: case["id"])
def test_a_deeply_nested_payload_has_no_attachments_and_is_not_malformed(case):
    assert case["expect"] == "no_manifest"
    assert attachments_from_plaintext(deep_text(case), None) == ([], None)


def test_loads_exact_refuses_a_deeply_nested_text_as_a_value_error():
    with pytest.raises(ValueError, match="too deeply"):
        loads_exact(deep_text(DEEP[0]))
