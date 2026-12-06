"""RFC 6979 Appendix A.2.5 (P-256) vectors: independent and project checks."""

import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from crypto.ecdsa_scheme import _rfc6979_nonce_candidates, _sign
from crypto.weierstrass import NIST_P256, scalar_multiply_curve

FIXTURE = json.loads(
    (Path(__file__).parent / "vectors" / "rfc6979_ecdsa_p256.json").read_text(
        encoding="utf-8"
    )
)
HASHES = {
    "SHA-1": (hashes.SHA1, "sha1"),
    "SHA-224": (hashes.SHA224, "sha224"),
    "SHA-256": (hashes.SHA256, "sha256"),
    "SHA-384": (hashes.SHA384, "sha384"),
    "SHA-512": (hashes.SHA512, "sha512"),
}
SECRET = int(FIXTURE["private_key"], 16)
PUBLIC = (int(FIXTURE["public_key"]["x"], 16), int(FIXTURE["public_key"]["y"], 16))
IDS = [vector["id"] for vector in FIXTURE["vectors"]]


def test_fixture_has_all_ten_signatures() -> None:
    """A.2.5 lists two messages under five hash functions."""
    assert len(FIXTURE["vectors"]) == 10
    assert all(v["section"] == "A.2.5" for v in FIXTURE["vectors"])


def test_public_key_matches_reference_library() -> None:
    """pyca/cryptography derives the RFC public key from the RFC private key."""
    numbers = ec.derive_private_key(SECRET, ec.SECP256R1()).public_key().public_numbers()
    assert (numbers.x, numbers.y) == PUBLIC


@pytest.mark.parametrize("vector", FIXTURE["vectors"], ids=IDS)
def test_fixture_signature_verifies_with_reference_library(vector: dict) -> None:
    """The (r, s) pair in the fixture verifies under an independent library."""
    public_key = ec.EllipticCurvePublicNumbers(*PUBLIC, ec.SECP256R1()).public_key()
    signature = encode_dss_signature(int(vector["r"], 16), int(vector["s"], 16))
    public_key.verify(
        signature, vector["message"].encode("ascii"), ec.ECDSA(HASHES[vector["hash"]][0]())
    )


def test_project_public_key() -> None:
    """Our scalar multiplication reproduces the RFC public key."""
    assert scalar_multiply_curve(SECRET, NIST_P256.G, NIST_P256) == PUBLIC


@pytest.mark.parametrize("vector", FIXTURE["vectors"], ids=IDS)
def test_project_nonce_and_signature(vector: dict) -> None:
    """Our RFC 6979 nonce, r and s equal the RFC values exactly."""
    hash_name = HASHES[vector["hash"]][1]
    message = vector["message"].encode("ascii")
    digest = hashlib.new(hash_name, message).digest()
    nonce = next(_rfc6979_nonce_candidates(SECRET, digest, NIST_P256, hash_name))
    assert nonce == int(vector["k"], 16)
    secret_bytes = SECRET.to_bytes(32, "big")
    r, s = _sign(message, secret_bytes, NIST_P256, hash_name, low_s=False)
    assert (r, s) == (int(vector["r"], 16), int(vector["s"], 16))
