"""The statement ``rine fleet connect`` signs in rine-core verifies with the SDK's verifier.

The fixture is rine-core's own output for a fixed root (``rine-core/test/fleet-connect.test.ts``
pins its bytes), so the TypeScript signer and the Python verifier the fleet runs agree on it.
"""

from __future__ import annotations

import json
from pathlib import Path

from rine._crypto.derive_nodes import derive_org
from rine._crypto.jws import JwsTyp, verify_jws

_VECTOR = json.loads(
    (Path(__file__).parents[1] / "fixtures" / "fleet_connect_statement_vector.json").read_text()
)


def test_fleet_connect_statement_when_signed_by_rine_core_verifies_against_the_root() -> None:
    org = derive_org(bytes.fromhex(_VECTOR["root_hex"]))
    assert org.org_id == _VECTOR["org_id"]
    assert org.ed_pk.hex() == _VECTOR["org_public_key_hex"]

    claims = verify_jws(_VECTOR["statement"], org.ed_pk, JwsTyp.FLEET_CONNECT)

    assert claims == _VECTOR["claims"]
