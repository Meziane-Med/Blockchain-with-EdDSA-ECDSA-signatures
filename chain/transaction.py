"""Transaction data model and member 3 implementation points."""

import hashlib
import json
from dataclasses import asdict, dataclass

from chain.schemes import SCHEMES

DOMAIN = b"ARMO-BC-v1"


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
        """Return canonical fixed-order bytes to sign, excluding the signature."""
        fields = [
            self.scheme_type,
            self.sender,
            self.recipient,
            self.amount,
            self.account_nonce,
            self.timestamp,
        ]
        body = json.dumps(fields, separators=(",", ":")).encode("ascii")
        return DOMAIN + b"|" + body

    def txid(self) -> str:
        """Return a stable ID from the signing payload and signature."""
        if not isinstance(self.signature, str):
            raise ValueError("signature must be a string")
        try:
            signature_bytes = self.signature.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ValueError("signature must contain only ASCII characters") from exc
        data = self.signing_payload() + b"|" + signature_bytes
        return hashlib.sha256(data).hexdigest()

    def sign_with(self, sk: bytes) -> None:
        """Sign with the scheme selected by scheme_type."""
        scheme = SCHEMES.get(self.scheme_type)
        if scheme is None:
            raise ValueError(f"Unknown signature scheme: {self.scheme_type}")
        self.signature = scheme.sign(self.signing_payload(), sk).hex()

    def verify(self) -> bool:
        """Return whether the transaction signature is valid."""
        if not isinstance(self.scheme_type, str):
            return False
        scheme = SCHEMES.get(self.scheme_type)
        if (
            scheme is None
            or not isinstance(self.sender, str)
            or not isinstance(self.signature, str)
        ):
            return False
        try:
            public_key = bytes.fromhex(self.sender)
            signature = bytes.fromhex(self.signature)
            payload = self.signing_payload()
        except (TypeError, ValueError, UnicodeEncodeError):
            return False
        if (
            public_key.hex() != self.sender
            or signature.hex() != self.signature
            or len(public_key) != scheme.PUBLIC_KEY_SIZE
            or len(signature) != scheme.SIGNATURE_SIZE
        ):
            return False
        try:
            return bool(scheme.verify(payload, signature, public_key))
        except Exception:
            return False

    def to_dict(self) -> dict:
        """Return the transaction fields as a dictionary."""
        return asdict(self)
