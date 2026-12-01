"""Sealing the manager's own key material with systemd-creds.

The manager holds three long-lived secrets as files in the data
root: the TLS private key, the at-rest encryption key (secret.key)
and the web secret. Plaintext files are protected only by their
0600 modes and the data root's permissions. On systemd hosts they
can do better: the file is stored systemd-creds-encrypted (AES-256-
GCM under the host key) and the manager's unit declares it as a
LoadCredentialEncrypted credential, so PID 1 decrypts it into the
unit's private credentials directory (tmpfs) at service start and
the plaintext never touches the disk at runtime.

Sealing happens as root in `botmgr systemd install` (and in the
helper's rotate_tls op for renewals). Reading the delivered values
needs no privilege: the credentials directory is visible only to
the service itself. Hosts without systemd keep the plaintext files;
every reader here falls back to them when no credential was
delivered, so the two modes can be mixed safely during migration.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

# credential name -> plaintext filename in the data root. The
# credential name doubles as the systemd-creds embedded name: for
# LoadCredentialEncrypted, systemd requires the name embedded in the
# ciphertext to match the credential ID in the unit, so the keys are
# encrypted under their plain credential names (the bot credentials
# use botmgr-<bot> for both sides the same way).
KEY_FILES = {
    "tls-key": "tls-key.pem",
    "secret-key": "secret.key",
    "web-secret": "web-secret",
}


class SealError(RuntimeError):
    """Raised when systemd-creds sealing cannot be performed."""


def cred_path(root: Path, name: str) -> Path:
    return root / f"{KEY_FILES[name]}.cred"


def sealed_names(root: Path) -> list[str]:
    """Credential names whose encrypted file exists in the root."""
    return [name for name in KEY_FILES if cred_path(root, name).exists()]


def is_sealed(root: Path, name: str) -> bool:
    """Sealed mode for one key: the encrypted file exists and the
    plaintext is gone (a leftover plaintext means sealing has not
    completed for this key)."""
    plain = root / KEY_FILES[name]
    return cred_path(root, name).exists() and not plain.exists()


def credentials_dir() -> Path | None:
    """The unit's credentials directory, when running under systemd
    with credentials delivered (None anywhere else)."""
    raw = os.environ.get("CREDENTIALS_DIRECTORY")
    if not raw:
        return None
    path = Path(raw)
    return path if path.is_dir() else None


def delivered_path(name: str) -> Path | None:
    """The decrypted file for a credential inside the credentials
    directory, if this process received one."""
    directory = credentials_dir()
    if directory is None:
        return None
    path = directory / name
    return path if path.exists() else None


def delivered_bytes(name: str) -> bytes | None:
    path = delivered_path(name)
    if path is None:
        return None
    try:
        return path.read_bytes()
    except OSError:
        return None


def systemd_creds_encrypt(credential: str, data: bytes, dest: Path) -> None:
    """Encrypt data into dest under the given credential name, fed
    on stdin so the plaintext never lands in a temporary file."""
    binary = shutil.which("systemd-creds")
    if binary is None:
        raise SealError("systemd-creds is not available on this host")
    proc = subprocess.run(
        [binary, "encrypt", f"--name={credential}", "-", str(dest)],
        input=data,
        capture_output=True,
        timeout=60,
        check=False,
    )
    if proc.returncode != 0:
        raise SealError(
            f"systemd-creds encrypt failed: {proc.stderr.decode(errors='replace').strip()}"
        )
    dest.chmod(0o600)


def seal_manager_keys(root: Path) -> list[str]:
    """Encrypt every plaintext manager key file in the root and
    remove the plaintext (root only: the host key requires it).
    Returns the names sealed by this call. Idempotent: keys already
    sealed (no plaintext left) are skipped."""
    sealed: list[str] = []
    for name, filename in KEY_FILES.items():
        plain = root / filename
        if not plain.exists():
            continue
        systemd_creds_encrypt(name, plain.read_bytes(), cred_path(root, name))
        plain.unlink()
        sealed.append(name)
    return sealed
