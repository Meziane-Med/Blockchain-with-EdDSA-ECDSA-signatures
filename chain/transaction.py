"""Transaction data model and member 3 implementation points."""

from dataclasses import dataclass


@dataclass
class Transaction:
    """Represent a signed account-based transfer with a declared signature scheme."""

    sender: str
    recipient: str
    amount: int
    account_nonce: int
    timestamp: int
    scheme_type: str
    signature: str = ""

    def signing_payload(self) -> bytes:
        """Implement canonical fixed-order payload encoding.

        Include ARMO-BC-v1, scheme, sender, recipient, amount, account_nonce,
        and timestamp; exclude the signature.
        """
        raise NotImplementedError

    def txid(self) -> str:
        """Implement a stable transaction identifier from the canonical transaction bytes."""
        raise NotImplementedError

    def sign_with(self, sk: bytes) -> None:
        """Implement signing with the scheme selected by scheme_type."""
        raise NotImplementedError

    def verify(self) -> bool:
        """Implement signature verification via the scheme selected by scheme_type."""
        raise NotImplementedError
