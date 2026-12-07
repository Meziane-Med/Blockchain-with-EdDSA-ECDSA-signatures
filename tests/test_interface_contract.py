"""Shared behavior tests for every registered signature scheme."""

import pytest  # type: ignore[import-not-found]

from chain.schemes import SCHEMES


@pytest.mark.parametrize("scheme_name", list(SCHEMES))
def test_round_trip(scheme_name: str) -> None:
    """Check that a registered scheme verifies a signature it created."""
    if scheme_name != "dummy":
        pytest.skip("TODO member 1 or 2")
    scheme = SCHEMES[scheme_name]
    sk, pk = scheme.keygen(b"0" * 32)
    assert scheme.verify(b"message", scheme.sign(b"message", sk), pk)


def test_dummy_keygen_uses_random_keys_without_seed() -> None:
    """Unseeded dummy wallets should not all share the same identity."""
    first_sk, first_pk = SCHEMES["dummy"].keygen()
    second_sk, second_pk = SCHEMES["dummy"].keygen()

    assert first_sk != second_sk
    assert first_pk != second_pk


def test_dummy_keygen_is_deterministic_with_seed() -> None:
    """An explicit seed should remain reproducible for tests."""
    seed = b"reproducible test seed".ljust(32, b"\0")

    assert SCHEMES["dummy"].keygen(seed) == SCHEMES["dummy"].keygen(seed)


@pytest.mark.parametrize("scheme_name", list(SCHEMES))
def test_tampered_message_fails(scheme_name: str) -> None:
    """Check that a signature does not verify for a different message."""
    if scheme_name != "dummy":
        pytest.skip("TODO member 1 or 2")
    scheme = SCHEMES[scheme_name]
    sk, pk = scheme.keygen(b"1" * 32)
    assert not scheme.verify(b"tampered", scheme.sign(b"message", sk), pk)


@pytest.mark.parametrize("scheme_name", list(SCHEMES))
def test_wrong_key_fails(scheme_name: str) -> None:
    """Check that a signature does not verify under another public key."""
    if scheme_name != "dummy":
        pytest.skip("TODO member 1 or 2")
    scheme = SCHEMES[scheme_name]
    sk, _ = scheme.keygen(b"2" * 32)
    _, wrong_pk = scheme.keygen(b"3" * 32)
    assert not scheme.verify(b"message", scheme.sign(b"message", sk), wrong_pk)


@pytest.mark.parametrize("scheme_name", list(SCHEMES))
@pytest.mark.parametrize(("signature", "public_key"), [(b"", b""), (b"x", b"y")])
def test_malformed_input_returns_false(
    scheme_name: str, signature: bytes, public_key: bytes
) -> None:
    """Check that malformed encodings are rejected without raising."""
    if scheme_name != "dummy":
        pytest.skip("TODO member 1 or 2")
    assert not SCHEMES[scheme_name].verify(b"message", signature, public_key)
