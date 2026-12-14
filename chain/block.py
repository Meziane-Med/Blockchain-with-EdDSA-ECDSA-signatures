"""Proof-of-work block header scaffold."""

import hashlib
import json
from dataclasses import dataclass


@dataclass
class Block:
    """Represent a block header and its transaction list."""

    index: int
    prev_hash: str
    merkle_root: str
    timestamp: int
    difficulty_bits: int
    pow_nonce: int = 0

    def hash(self) -> str:
        """Hash the canonical block header using SHA-256."""
        header = json.dumps(
            [
                self.index,
                self.prev_hash,
                self.merkle_root,
                self.timestamp,
                self.difficulty_bits,
                self.pow_nonce,
            ],
            separators=(",", ":"),
        ).encode("ascii")
        return hashlib.sha256(header).hexdigest()

    def has_valid_pow(self) -> bool:
        """Return whether the header hash meets its configured leading-zero-bit target."""
        if (
            not isinstance(self.difficulty_bits, int)
            or isinstance(self.difficulty_bits, bool)
            or not 0 <= self.difficulty_bits <= 256
        ):
            return False
        return int(self.hash(), 16) >> (256 - self.difficulty_bits) == 0

    def mine(self) -> None:
        """Find a proof-of-work nonce satisfying the configured leading-zero-bit target."""
        if (
            not isinstance(self.difficulty_bits, int)
            or isinstance(self.difficulty_bits, bool)
            or not 0 <= self.difficulty_bits <= 256
        ):
            raise ValueError("difficulty_bits must be between 0 and 256")
        while int(self.hash(), 16) >> (256 - self.difficulty_bits) != 0:
            self.pow_nonce += 1
