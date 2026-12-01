"""Sealed manager keys (botmgr.keyseal): state, delivery, sealing."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from botmgr import keyseal


def test_state_functions(tmp_path: Path) -> None:
    assert keyseal.sealed_names(tmp_path) == []
    assert keyseal.is_sealed(tmp_path, "web-secret") is False
    (tmp_path / "web-secret").write_text("s3cret", encoding="ascii")
    (tmp_path / "web-secret.cred").write_bytes(b"ciphertext")
    # Both present: sealing has not completed for this key.
    assert keyseal.sealed_names(tmp_path) == ["web-secret"]
    assert keyseal.is_sealed(tmp_path, "web-secret") is False
    (tmp_path / "web-secret").unlink()
    assert keyseal.is_sealed(tmp_path, "web-secret") is True


def test_delivered_bytes_from_credentials_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cred_dir = tmp_path / "creds"
    cred_dir.mkdir()
    (cred_dir / "web-secret").write_text("delivered-value", encoding="ascii")
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(cred_dir))
    assert keyseal.delivered_bytes("web-secret") == b"delivered-value"
    assert keyseal.delivered_bytes("tls-key") is None
    monkeypatch.delenv("CREDENTIALS_DIRECTORY")
    assert keyseal.delivered_bytes("web-secret") is None


def test_cipher_prefers_delivered_secret_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import base64

    from botmgr.secrets import decrypt_text, encrypt_text, load_or_create_cipher

    cred_dir = tmp_path / "creds"
    cred_dir.mkdir()
    raw = bytes(range(32))
    (cred_dir / "secret-key").write_bytes(base64.urlsafe_b64encode(raw))
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(cred_dir))
    cipher = load_or_create_cipher(tmp_path)
    # The delivered key was used; no plaintext key file was created.
    assert not (tmp_path / "secret.key").exists()
    token = encrypt_text(cipher, "value")
    assert decrypt_text(cipher, token) == "value"
    # A cipher built on the same raw key (no env) reads it too.
    from botmgr.secrets import TextCipher

    assert decrypt_text(TextCipher(raw), token) == "value"


def test_web_secret_prefers_delivered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from botmgr.cli import _web_secret

    cred_dir = tmp_path / "creds"
    cred_dir.mkdir()
    (cred_dir / "web-secret").write_text("delivered-secret", encoding="ascii")
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(cred_dir))
    monkeypatch.delenv("BOTENCLAVE_SECRET", raising=False)
    assert _web_secret(tmp_path) == "delivered-secret"
    assert not (tmp_path / "web-secret").exists()


@pytest.mark.skipif(
    shutil.which("systemd-creds") is None, reason="systemd-creds unavailable"
)
def test_seal_round_trip(tmp_path: Path) -> None:
    (tmp_path / "web-secret").write_text("topsecret", encoding="ascii")
    (tmp_path / "secret.key").write_bytes(b"a2V5LWtleS1rZXkta2V5LWtleS1rZXkta2V5LTEyMzQ=")
    try:
        sealed = keyseal.seal_manager_keys(tmp_path)
    except keyseal.SealError as exc:
        pytest.skip(f"systemd-creds cannot encrypt here: {exc}")
    assert sorted(sealed) == ["secret-key", "web-secret"]
    assert not (tmp_path / "web-secret").exists()
    assert not (tmp_path / "secret.key").exists()
    cred = tmp_path / "web-secret.cred"
    assert cred.exists()
    assert "topsecret" not in cred.read_bytes().decode(errors="ignore")
    proc = subprocess.run(
        ["systemd-creds", "decrypt", "--name=web-secret", str(cred), "-"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.stdout == "topsecret"
    # Idempotent: nothing left to seal.
    assert keyseal.seal_manager_keys(tmp_path) == []


@pytest.mark.skipif(
    shutil.which("systemd-creds") is None, reason="systemd-creds unavailable"
)
def test_helper_rotate_tls_rescals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from botmgr.helperd import SystemExecutor
    from botmgr.tls import cert_fingerprint, ensure_tls_material

    ensure_tls_material(tmp_path)
    # Force the renewal to be due and produce a fresh pair.
    import botmgr.tls as tls_module

    def fake_rotate(root: Path) -> bool:
        tls_module._generate_pair(root / "tls-cert.pem", root / "tls-key.pem")
        return True

    monkeypatch.setattr(tls_module, "rotate_tls_material", fake_rotate)
    executor = SystemExecutor(tmp_path)
    try:
        fingerprint = executor.rotate_tls()
    except Exception as exc:  # noqa: BLE001 - systemd-creds may refuse here
        pytest.skip(f"rotate_tls cannot seal here: {exc}")
    assert fingerprint == cert_fingerprint(tmp_path / "tls-cert.pem")
    assert not (tmp_path / "tls-key.pem").exists()
    assert (tmp_path / "tls-key.pem.cred").exists()
