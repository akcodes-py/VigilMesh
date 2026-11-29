import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_NONCE_SIZE = 12


def _parse_master_key(master_key_hex: str) -> bytes:
    try:
        key = bytes.fromhex(master_key_hex)
    except ValueError as exc:
        raise ValueError("Master key must be valid hexadecimal.") from exc
    if len(key) != 32:
        raise ValueError("Master key must be 32 bytes (64 hex characters) for AES-256-GCM.")
    return key


def encrypt_secret(plaintext: str, master_key_hex: str) -> bytes:
    """Encrypt plaintext with AES-256-GCM using a random 12-byte nonce prepended."""
    key = _parse_master_key(master_key_hex)
    nonce = os.urandom(_NONCE_SIZE)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    return nonce + ciphertext


def decrypt_secret(blob: bytes, master_key_hex: str) -> str:
    """Decrypt an AES-256-GCM blob (nonce + ciphertext); raise ValueError on failure."""
    key = _parse_master_key(master_key_hex)
    if len(blob) <= _NONCE_SIZE:
        raise ValueError("Encrypted blob is too short.")
    nonce = blob[:_NONCE_SIZE]
    ciphertext = blob[_NONCE_SIZE:]
    try:
        plaintext_bytes = AESGCM(key).decrypt(nonce, ciphertext, None)
    except Exception as exc:
        raise ValueError("Secret decryption failed: invalid key or tampered ciphertext.") from exc
    return plaintext_bytes.decode("utf-8")
