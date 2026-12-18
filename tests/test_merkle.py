"""Tests for Merkle roots and odd-leaf duplication."""

import hashlib

from chain.merkle import merkle_root


def _leaf_hash(leaf: bytes) -> bytes:
    return hashlib.sha256(leaf).digest()


def test_empty_tree_uses_hash_of_empty_bytes() -> None:
    assert merkle_root([]) == hashlib.sha256(b"").digest()


def test_single_leaf_is_hashed_once() -> None:
    assert merkle_root([b"transaction"]) == _leaf_hash(b"transaction")


def test_two_leaves_hash_the_concatenated_leaf_hashes() -> None:
    left = _leaf_hash(b"left")
    right = _leaf_hash(b"right")

    assert merkle_root([b"left", b"right"]) == hashlib.sha256(left + right).digest()


def test_odd_level_duplicates_its_final_hash() -> None:
    first = _leaf_hash(b"first")
    second = _leaf_hash(b"second")
    third = _leaf_hash(b"third")
    left = hashlib.sha256(first + second).digest()
    right = hashlib.sha256(third + third).digest()

    assert merkle_root([b"first", b"second", b"third"]) == hashlib.sha256(
        left + right
    ).digest()


def test_odd_leaf_duplication_has_documented_ambiguous_shape() -> None:
    leaves = [b"first", b"second", b"third"]

    assert merkle_root(leaves) == merkle_root([*leaves, leaves[-1]])
