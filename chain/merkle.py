"""Merkle tree scaffold; odd levels duplicate the final leaf."""

import hashlib


def merkle_root(leaves: list[bytes]) -> bytes:
    """Compute a SHA-256 Merkle root, duplicating an unpaired final leaf at each level."""
    if not leaves:
        return hashlib.sha256(b"").digest()
    level = [hashlib.sha256(leaf).digest() for leaf in leaves]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [
            hashlib.sha256(level[index] + level[index + 1]).digest()
            for index in range(0, len(level), 2)
        ]
    return level[0]
