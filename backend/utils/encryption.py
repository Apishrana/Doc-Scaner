import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_RAW_ENCRYPTION_KEY = os.getenv("ENCRYPTION_KEY")
ENCRYPTION_KEY = base64.b64decode(_RAW_ENCRYPTION_KEY) if _RAW_ENCRYPTION_KEY else b""


def _get_key() -> bytes:
    if not ENCRYPTION_KEY:
        raise RuntimeError("ENCRYPTION_KEY environment variable is not configured")
    return ENCRYPTION_KEY


def encryptFile(contents: bytes) -> bytes:
    aesgcm = AESGCM(_get_key())
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, contents, None)
    return nonce + ciphertext


def decryptFile(encrypted_contents: bytes) -> bytes:
    aesgcm = AESGCM(_get_key())
    nonce = encrypted_contents[:12]
    ciphertext = encrypted_contents[12:]
    return aesgcm.decrypt(
        nonce,
        ciphertext,
        None,
    )