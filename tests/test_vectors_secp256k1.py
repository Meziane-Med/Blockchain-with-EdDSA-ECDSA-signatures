"""secp256k1 reference-library vectors (not RFC vectors) against the project ECDSA."""

import json
from pathlib import Path

import pytest

from crypto.ecdsa_scheme import SIGNATURE_SIZE, sign, verify

FIXTURE = json.loads(
    (Path(__file__).parent / "vectors" / "secp256k1_reference.json").read_text(
        encoding="utf-8"
    )
)
VECTORS = FIXTURE["vectors"]
IDS = [vector["id"] for vector in VECTORS]


@pytest.mark.parametrize("vector", VECTORS, ids=IDS)
def test_project_signature_matches_reference(vector: dict) -> None:
    """RFC 6979 signing without low-s reproduces the reference r || s."""
    secret = bytes.fromhex(vector["private_key"])
    message = vector["message"].encode("ascii")
    signature = sign(message, secret, low_s=False)
    assert len(signature) == SIGNATURE_SIZE
    assert signature.hex() == vector["r"] + vector["s"]


@pytest.mark.parametrize("vector", VECTORS, ids=IDS)
def test_project_verifies_reference_signature(vector: dict) -> None:
    """The reference signature verifies; high-s only when low-s is not required."""
    message = vector["message"].encode("ascii")
    signature = bytes.fromhex(vector["r"] + vector["s"])
    public = bytes.fromhex(vector["public_key_compressed"])
    assert verify(message, signature, public, require_low_s=False)
    assert verify(message, signature, public, require_low_s=True) == vector["s_is_low"]
