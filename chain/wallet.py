"""Wallet creation and password-encrypted local persistence."""

import base64
import json
import os
from pathlib import Path
from typing import TypedDict

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from chain.schemes import SCHEMES

_WALLET_VERSION = 1
_SALT_SIZE = 16


class Wallet(TypedDict):
    """Hex-encoded key pair and its signature scheme."""

    scheme: str
    private_key: str
    public_key: str


def new_wallet(scheme: str) -> Wallet:
    """Generate a wallet with the selected registered signature scheme."""
    try:
        scheme_module = SCHEMES[scheme]
    except KeyError as exc:
        raise ValueError(f"Unknown signature scheme: {scheme}") from exc

    private_key, public_key = scheme_module.keygen()
    return {
        "scheme": scheme,
        "private_key": private_key.hex(),
        "public_key": public_key.hex(),
    }


def save_wallet(wallet: Wallet, path: str | Path, password: str) -> None:
    """Encrypt a wallet with a password and save it as a JSON envelope."""
    _validate_wallet(wallet)
    password_bytes = _password_bytes(password)
    salt = os.urandom(_SALT_SIZE)
    key = _derive_key(password_bytes, salt)
    token = Fernet(base64.urlsafe_b64encode(key)).encrypt(
        json.dumps(wallet, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    envelope = {
        "version": _WALLET_VERSION,
        "kdf": "scrypt",
        "salt": base64.b64encode(salt).decode("ascii"),
        "ciphertext": token.decode("ascii"),
    }
    Path(path).write_text(
        json.dumps(envelope, sort_keys=True, separators=(",", ":")),
        encoding="utf-8",
    )


def load_wallet(path: str | Path, password: str) -> Wallet:
    """Load and decrypt a wallet saved by :func:`save_wallet`."""
    password_bytes = _password_bytes(password)
    envelope = json.loads(Path(path).read_text(encoding="utf-8"))
    if (
        not isinstance(envelope, dict)
        or envelope.get("version") != _WALLET_VERSION
        or envelope.get("kdf") != "scrypt"
        or not isinstance(envelope.get("salt"), str)
        or not isinstance(envelope.get("ciphertext"), str)
    ):
        raise ValueError("Invalid or unsupported wallet file")

    try:
        salt = base64.b64decode(envelope["salt"], validate=True)
        token = envelope["ciphertext"].encode("ascii")
    except (UnicodeEncodeError, ValueError) as exc:
        raise ValueError("Invalid wallet file encoding") from exc
    if len(salt) != _SALT_SIZE:
        raise ValueError("Invalid wallet salt")

    key = _derive_key(password_bytes, salt)
    try:
        plaintext = Fernet(base64.urlsafe_b64encode(key)).decrypt(token)
    except InvalidToken as exc:
        raise ValueError("Incorrect wallet password or corrupted wallet file") from exc

    wallet = json.loads(plaintext)
    _validate_wallet(wallet)
    return wallet


def _password_bytes(password: str) -> bytes:
    if not isinstance(password, str) or not password:
        raise ValueError("Wallet password must be a non-empty string")
    return password.encode("utf-8")


def _derive_key(password: bytes, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**14, r=8, p=1).derive(password)


def _validate_wallet(wallet: object) -> None:
    if not isinstance(wallet, dict):
        raise ValueError("Wallet must be a mapping")
    scheme = wallet.get("scheme")
    private_key = wallet.get("private_key")
    public_key = wallet.get("public_key")
    if not isinstance(scheme, str) or scheme not in SCHEMES:
        raise ValueError("Wallet has an unknown signature scheme")
    if not isinstance(private_key, str) or not isinstance(public_key, str):
        raise ValueError("Wallet keys must be hexadecimal strings")
    try:
        private_bytes = bytes.fromhex(private_key)
        public_bytes = bytes.fromhex(public_key)
    except ValueError as exc:
        raise ValueError("Wallet keys must be valid hexadecimal strings") from exc
    if not private_bytes or not public_bytes:
        raise ValueError("Wallet keys must not be empty")
    if len(public_bytes) != SCHEMES[scheme].PUBLIC_KEY_SIZE:
        raise ValueError("Wallet public key has the wrong length for its scheme")
