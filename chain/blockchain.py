"""Account-based blockchain validation scaffold for member 3."""

from chain.block import Block
from chain.merkle import merkle_root
from chain.schemes import SCHEMES
from chain.transaction import Transaction

_GENESIS_PREV_HASH = "0" * 64


def _registered_public_key_sizes() -> set[int]:
    """Return the public-key sizes advertised by the current scheme registry."""
    return {
        scheme.PUBLIC_KEY_SIZE
        for scheme in SCHEMES.values()
        if isinstance(scheme.PUBLIC_KEY_SIZE, int)
        and not isinstance(scheme.PUBLIC_KEY_SIZE, bool)
        and scheme.PUBLIC_KEY_SIZE > 0
    }


class Blockchain:
    """Hold blocks and initial balances for a single-process project network."""

    def __init__(
        self,
        genesis_balances: dict[str, int] | None = None,
        difficulty_bits: int = 16,
        *,
        enforce_account_nonce: bool = True,
    ) -> None:
        """Initialize genesis balances and the chain-wide proof-of-work target.

        ``enforce_account_nonce=False`` is UNSAFE and exists only for the replay
        security laboratory: it disables the per-sender nonce comparison, so a signed
        transaction can be replayed. Signature, balance and field checks stay active.
        """
        if (
            not isinstance(difficulty_bits, int)
            or isinstance(difficulty_bits, bool)
            or not 0 <= difficulty_bits <= 256
        ):
            raise ValueError("difficulty_bits must be an integer between 0 and 256")
        self.genesis_balances = dict(genesis_balances or {})
        self.difficulty_bits = difficulty_bits
        self.enforce_account_nonce = bool(enforce_account_nonce)
        self.blocks: list[tuple[Block, list[Transaction]]] = []

    def add_block(
        self,
        transactions: list[Transaction],
        timestamp: int | None = None,
    ) -> Block:
        """Mine and append a validated block containing the supplied transactions."""
        if not isinstance(transactions, list):
            raise ValueError("transactions must be a list")
        if timestamp is None:
            timestamp = len(self.blocks) + 1
        if (
            not isinstance(timestamp, int)
            or isinstance(timestamp, bool)
            or timestamp < 0
        ):
            raise ValueError("timestamp must be a non-negative integer")

        previous_hash = (
            self.blocks[-1][0].hash() if self.blocks else _GENESIS_PREV_HASH
        )
        try:
            root = merkle_root(
                [bytes.fromhex(transaction.txid()) for transaction in transactions]
            ).hex()
        except (AttributeError, TypeError, ValueError):
            raise ValueError("transactions contain an invalid transaction ID") from None

        block = Block(
            index=len(self.blocks),
            prev_hash=previous_hash,
            merkle_root=root,
            timestamp=timestamp,
            difficulty_bits=self.difficulty_bits,
        )
        block.mine()
        self.blocks.append((block, transactions))

        is_valid, reason = self.validate_chain_with_reason()
        if not is_valid:
            self.blocks.pop()
            raise ValueError(reason)
        return block

    def validate_chain(self) -> bool:
        """Validate linkage, proof of work, Merkle roots, signatures, nonces, and balances."""
        is_valid, _ = self.validate_chain_with_reason()
        return is_valid

    def validate_chain_with_reason(self) -> tuple[bool, str]:
        """Return chain validity and an explanation when validation fails."""
        if (
            not isinstance(self.difficulty_bits, int)
            or isinstance(self.difficulty_bits, bool)
            or not 0 <= self.difficulty_bits <= 256
        ):
            return False, "The chain has an invalid proof-of-work difficulty."
        public_key_sizes = _registered_public_key_sizes()
        balances = dict(self.genesis_balances)
        for address, balance in balances.items():
            if (
                not isinstance(address, str)
                or not isinstance(balance, int)
                or isinstance(balance, bool)
                or balance < 0
            ):
                return False, (
                    "Genesis balances must map hex public keys to non-negative integer amounts."
                )
            try:
                address_bytes = bytes.fromhex(address)
            except ValueError:
                return False, "A genesis account address is not valid hexadecimal."
            if address_bytes.hex() != address or len(address_bytes) not in public_key_sizes:
                return False, (
                    "A genesis address is non-canonical or has an invalid key length."
                )

        next_nonces = {address: 0 for address in balances}
        previous_hash = _GENESIS_PREV_HASH

        for expected_index, entry in enumerate(self.blocks):
            if not isinstance(entry, tuple) or len(entry) != 2:
                return False, (
                    f"Block entry {expected_index} must be a (block, transactions) tuple."
                )
            block, transactions = entry
            if (
                not isinstance(block, Block)
                or not isinstance(transactions, list)
                or not isinstance(block.index, int)
                or isinstance(block.index, bool)
                or block.index != expected_index
                or not isinstance(block.timestamp, int)
                or isinstance(block.timestamp, bool)
                or block.timestamp < 0
                or not isinstance(block.difficulty_bits, int)
                or isinstance(block.difficulty_bits, bool)
                or block.difficulty_bits != self.difficulty_bits
                or not isinstance(block.pow_nonce, int)
                or isinstance(block.pow_nonce, bool)
                or block.pow_nonce < 0
                or not isinstance(block.prev_hash, str)
                or not isinstance(block.merkle_root, str)
                or len(block.merkle_root) != 64
                or any(char not in "0123456789abcdef" for char in block.merkle_root)
                or block.prev_hash != previous_hash
                or not block.has_valid_pow()
            ):
                return False, (
                    f"Block {expected_index} has invalid metadata, linkage, or proof of work."
                )

            try:
                root = merkle_root(
                    [bytes.fromhex(transaction.txid()) for transaction in transactions]
                ).hex()
            except (AttributeError, TypeError, ValueError):
                return False, f"Block {expected_index} contains an invalid transaction ID."
            if root != block.merkle_root:
                return False, f"Block {expected_index} Merkle root does not match its transactions."

            for transaction in transactions:
                if not isinstance(transaction, Transaction):
                    return False, f"Block {expected_index} contains a non-transaction entry."
                if not transaction.verify():
                    return False, f"Block {expected_index} has an invalid transaction signature."
                if (
                    not isinstance(transaction.amount, int)
                    or isinstance(transaction.amount, bool)
                    or transaction.amount <= 0
                    or not isinstance(transaction.account_nonce, int)
                    or isinstance(transaction.account_nonce, bool)
                    or transaction.account_nonce < 0
                    or not isinstance(transaction.timestamp, int)
                    or isinstance(transaction.timestamp, bool)
                    or transaction.timestamp < 0
                    or not isinstance(transaction.recipient, str)
                ):
                    return False, f"Block {expected_index} contains invalid transaction fields."

                try:
                    recipient_key = bytes.fromhex(transaction.recipient)
                except ValueError:
                    return False, f"Block {expected_index} contains an invalid recipient address."
                if (
                    recipient_key.hex() != transaction.recipient
                    or len(recipient_key) not in public_key_sizes
                ):
                    return False, f"Block {expected_index} has a non-canonical recipient address."

                sender = transaction.sender
                if sender not in balances:
                    return False, f"Block {expected_index} has an unknown sender."
                if self.enforce_account_nonce and transaction.account_nonce != next_nonces.get(
                    sender, 0
                ):
                    return False, f"Block {expected_index} has an incorrect account nonce."
                if balances.get(sender, 0) < transaction.amount:
                    return False, f"Block {expected_index} spends more than the sender's balance."

                balances[sender] = balances.get(sender, 0) - transaction.amount
                balances[transaction.recipient] = (
                    balances.get(transaction.recipient, 0) + transaction.amount
                )
                next_nonces[sender] = transaction.account_nonce + 1

            previous_hash = block.hash()

        return True, ""
