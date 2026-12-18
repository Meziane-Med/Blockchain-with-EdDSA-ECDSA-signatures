"""RFC 8032 Section 7.1 Ed25519 vectors: independent and project checks."""

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from crypto import eddsa_scheme

FIXTURE = json.loads(
    (Path(__file__).parent / "vectors" / "rfc8032_ed25519.json").read_text(
        encoding="utf-8"
    )
)
VECTORS = FIXTURE["vectors"]
IDS = [vector["id"] for vector in VECTORS]


def test_fixture_has_section_7_1_vectors() -> None:
    """Section 7.1 has five pure Ed25519 vectors with the stated lengths."""
    assert IDS == ["TEST 1", "TEST 2", "TEST 3", "TEST 1024", "TEST SHA(abc)"]
    assert [v["message_length_bytes"] for v in VECTORS] == [0, 1, 2, 1023, 64]


@pytest.mark.parametrize("vector", VECTORS, ids=IDS)
def test_fixture_matches_reference_library(vector: dict) -> None:
    """pyca/cryptography reproduces the RFC public key and signature."""
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(vector["secret_key"]))
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    message = bytes.fromhex(vector["message"])
    assert public.hex() == vector["public_key"]
    assert key.sign(message).hex() == vector["signature"]
    key.public_key().verify(bytes.fromhex(vector["signature"]), message)


@pytest.mark.parametrize("vector", VECTORS, ids=IDS)
def test_project_ed25519(vector: dict) -> None:
    """Member 2's Ed25519 matches the RFC; skipped until it is implemented."""
    secret = bytes.fromhex(vector["secret_key"])
    message = bytes.fromhex(vector["message"])
    try:
        sk, pk = eddsa_scheme.keygen(secret)
        signature = eddsa_scheme.sign(message, sk)
        accepted = eddsa_scheme.verify(
            message, bytes.fromhex(vector["signature"]), bytes.fromhex(vector["public_key"])
        )
    except NotImplementedError:
        pytest.skip("EdDSA not implemented yet (member 2)")
    assert pk.hex() == vector["public_key"]
    assert signature.hex() == vector["signature"]
    assert accepted
