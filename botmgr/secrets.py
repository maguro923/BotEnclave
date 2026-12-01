"""Manager-side secret storage helpers.

Owns the key file used to encrypt values at rest (TOTP secrets in the
auth database; the per-bot .env fallback backend uses the same key).
The key lives in a 0600 file next to the databases and never inside
them, so a database copy alone does not disclose the values.

Ciphertext format: new values are AES-256-GCM (SP 800-38D) under a
key derived from the stored key material, prefixed ``gcm1.`` so the
reader can tell formats apart. Legacy Fernet tokens (AES-128-CBC +
HMAC-SHA-256) remain readable, so existing stores migrate lazily as
values are re-saved; nothing needs a flag day.
"""

from __future__ import annotations

import base64
import hashlib
import os
import time
from pathlib import Path

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_FILENAME = "secret.key"
TOKEN_KEY_FILENAME = "token-hash.key"
TOKEN_FINGERPRINT_ITERATIONS = 210_000

_GCM_PREFIX = "gcm1."
_GCM_NONCE_BYTES = 12


def _load_or_create_raw_key(root: Path) -> bytes:
    """The 32 key bytes behind secret.key (stored urlsafe-b64, the
    same encoding Fernet keys have always used in this file). When
    systemd delivered the key as a sealed credential (botmgr.keyseal),
    that copy wins and the plaintext file is never consulted."""
    from botmgr.keyseal import delivered_bytes

    delivered = delivered_bytes("secret-key")
    if delivered and delivered.strip():
        return base64.urlsafe_b64decode(delivered.strip())
    key_path = root / KEY_FILENAME
    if key_path.exists():
        existing = key_path.read_bytes().strip()
        if existing:
            return base64.urlsafe_b64decode(existing)
        # An empty file is a concurrent creator mid-write; fall through
        # to the O_EXCL path, which waits for the winner's content.
    key_path.parent.mkdir(parents=True, exist_ok=True)
    raw = os.urandom(32)
    encoded = base64.urlsafe_b64encode(raw)
    try:
        # O_EXCL makes creation atomic: two processes starting against a
        # fresh root cannot each generate a key and overwrite the
        # other's, which would orphan everything the first encrypted.
        # The mode applies at creation, so the key is never briefly
        # visible at umask permissions either.
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        # Another process won the race; use its key (it may still be
        # mid-write, so wait briefly for content).
        for _ in range(50):
            existing = key_path.read_bytes().strip()
            if existing:
                return base64.urlsafe_b64decode(existing)
            time.sleep(0.1)
        return base64.urlsafe_b64decode(key_path.read_bytes().strip())
    with os.fdopen(fd, "wb") as fh:
        fh.write(encoded)
    return raw


class TextCipher:
    """Encrypts short texts at rest: AES-256-GCM for new values,
    Fernet for reading legacy ones (see module docstring)."""

    def __init__(self, raw_key: bytes) -> None:
        self._fernet = Fernet(base64.urlsafe_b64encode(raw_key))
        # Derive a dedicated 256-bit key for GCM use rather than
        # reusing the Fernet key bytes directly (key separation).
        self._gcm = AESGCM(hashlib.sha256(raw_key).digest())

    def encrypt(self, plaintext: str) -> str:
        nonce = os.urandom(_GCM_NONCE_BYTES)
        sealed = self._gcm.encrypt(nonce, plaintext.encode(), None)
        return _GCM_PREFIX + base64.urlsafe_b64encode(nonce + sealed).decode()

    def decrypt(self, token: str) -> str:
        if token.startswith(_GCM_PREFIX):
            blob = base64.urlsafe_b64decode(token[len(_GCM_PREFIX) :].encode())
            nonce, sealed = blob[:_GCM_NONCE_BYTES], blob[_GCM_NONCE_BYTES:]
            return self._gcm.decrypt(nonce, sealed, None).decode()
        return self._fernet.decrypt(token.encode()).decode()


def load_or_create_cipher(root: Path) -> TextCipher:
    return TextCipher(_load_or_create_raw_key(root))


def load_or_create_fernet(root: Path) -> Fernet:
    raw = _load_or_create_raw_key(root)
    return Fernet(base64.urlsafe_b64encode(raw))


def encrypt_text(cipher: TextCipher, plaintext: str) -> str:
    return cipher.encrypt(plaintext)


def decrypt_text(cipher: TextCipher, ciphertext: str) -> str:
    return cipher.decrypt(ciphertext)


def load_or_create_token_key(secrets_dir: Path) -> bytes:
    """Load (or create) the key for token fingerprints.

    The key lives in the 0700 secrets directory as its own 0600 file,
    never in the database that holds the fingerprints: a database copy
    alone must not let anyone test candidate tokens against the
    registry. Creation is O_EXCL for the same reason as the Fernet key.
    """
    key_path = secrets_dir / TOKEN_KEY_FILENAME
    if key_path.exists():
        existing = key_path.read_bytes()
        if existing:
            return existing
    secrets_dir.mkdir(parents=True, exist_ok=True)
    key = os.urandom(32)
    try:
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        for _ in range(50):
            existing = key_path.read_bytes()
            if existing:
                return existing
            time.sleep(0.1)
        return key_path.read_bytes()
    with os.fdopen(fd, "wb") as fh:
        fh.write(key)
    return key


def token_fingerprint(
    key: bytes, token: str, iterations: int = TOKEN_FINGERPRINT_ITERATIONS
) -> str:
    """A lookup fingerprint for duplicate-token detection.

    PBKDF2-HMAC-SHA-256 (SP 800-132) with the server-side key as a
    secret salt: without the key, a rainbow table (or any
    precomputation) against the stored fingerprints is useless, and
    the iteration count raises the cost of testing guesses even for
    someone who obtains the key. Deterministic for a given key, so
    the same token fingerprints identically across bots — which is
    the registry's only job. (Fingerprints stored by the previous
    iterated-HMAC scheme do not match the new values; as with that
    scheme's introduction, a bot's entry is rewritten the next time
    its environment is saved.)
    """
    return hashlib.pbkdf2_hmac(
        "sha256", token.encode(), key, iterations
    ).hex()
