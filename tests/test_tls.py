"""Self-signed TLS material and the HTTPS-only listener (botmgr.tls)."""

from __future__ import annotations

import http.client
import ipaddress
import ssl
import stat
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest
import uvicorn
from cryptography import x509

from botmgr.tls import cert_fingerprint, ensure_tls_material


def test_material_created_with_sans_and_key_permissions(tmp_path: Path) -> None:
    cert_path, key_path = ensure_tls_material(tmp_path)
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    san = cert.extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value
    assert "localhost" in san.get_values_for_type(x509.DNSName)
    ips = san.get_values_for_type(x509.IPAddress)
    assert ipaddress.ip_address("127.0.0.1") in ips
    assert ipaddress.ip_address("::1") in ips
    assert cert_fingerprint(cert_path)


def test_interface_ipv4s_are_valid_addresses() -> None:
    from botmgr.tls import _interface_ipv4s

    for raw in _interface_ipv4s():
        assert ipaddress.ip_address(raw).version == 4


def test_material_is_stable_across_calls(tmp_path: Path) -> None:
    cert_path, key_path = ensure_tls_material(tmp_path)
    first = (cert_path.read_bytes(), key_path.read_bytes())
    again = ensure_tls_material(tmp_path)
    assert again == (cert_path, key_path)
    assert (cert_path.read_bytes(), key_path.read_bytes()) == first


def test_cert_regenerated_from_existing_key(tmp_path: Path) -> None:
    cert_path, _key_path = ensure_tls_material(tmp_path)
    first = x509.load_pem_x509_certificate(cert_path.read_bytes())
    cert_path.unlink()
    ensure_tls_material(tmp_path)
    second = x509.load_pem_x509_certificate(cert_path.read_bytes())
    # Same key, new certificate.
    assert second.public_key().public_numbers() == first.public_key().public_numbers()
    assert second.serial_number != first.serial_number


async def _ok_app(scope, receive, send):  # type: ignore[no-untyped-def]
    if scope["type"] == "http":
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"text/plain")],
            }
        )
        await send({"type": "http.response.body", "body": b"ok"})


def test_https_served_and_plain_http_refused(tmp_path: Path) -> None:
    cert_path, key_path = ensure_tls_material(tmp_path)
    config = uvicorn.Config(
        _ok_app,
        host="127.0.0.1",
        port=0,
        ssl_certfile=str(cert_path),
        ssl_keyfile=str(key_path),
        log_level="error",
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        for _ in range(100):
            if server.started:
                break
            thread.join(timeout=0.05)
        assert server.started
        port = server.servers[0].sockets[0].getsockname()[1]

        ctx = ssl.create_default_context(cafile=str(cert_path))
        with urllib.request.urlopen(
            f"https://127.0.0.1:{port}/healthz", context=ctx, timeout=5
        ) as resp:
            assert resp.status == 200
            assert resp.read() == b"ok"

        # No redirect, no plaintext fallback: the request is refused
        # (TLS handshake failure / connection reset, never an HTTP
        # response of any kind).
        with pytest.raises(
            (urllib.error.URLError, ConnectionError, ssl.SSLError, http.client.HTTPException)
        ):
            urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5)
    finally:
        server.should_exit = True
        thread.join(timeout=10)


def test_validity_is_about_a_month(tmp_path: Path) -> None:
    import datetime

    cert_path, _ = ensure_tls_material(tmp_path)
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    span = cert.not_valid_after_utc - cert.not_valid_before_utc
    assert datetime.timedelta(days=30) <= span <= datetime.timedelta(days=32)


def test_near_expiry_pair_rotates_with_a_new_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from botmgr import tls

    monkeypatch.setattr(tls, "_VALIDITY_DAYS", 3)
    cert_path, key_path = ensure_tls_material(tmp_path)
    old_key = key_path.read_bytes()
    old_cert = cert_path.read_bytes()
    monkeypatch.setattr(tls, "_VALIDITY_DAYS", 31)
    ensure_tls_material(tmp_path)
    assert key_path.read_bytes() != old_key
    assert cert_path.read_bytes() != old_cert
    assert not tls.tls_needs_rotation(cert_path)


def test_rotate_tls_material_only_when_due(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from botmgr import tls

    _cert_path, key_path = ensure_tls_material(tmp_path)
    assert tls.rotate_tls_material(tmp_path) is False
    monkeypatch.setattr(tls, "_RENEW_WITHIN_DAYS", 40)
    old_key = key_path.read_bytes()
    assert tls.rotate_tls_material(tmp_path) is True
    assert key_path.read_bytes() != old_key


def test_mismatched_pair_is_repaired(tmp_path: Path) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    cert_path, key_path = ensure_tls_material(tmp_path)
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_path.write_bytes(
        other.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    ensure_tls_material(tmp_path)
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    assert (
        cert.public_key().public_numbers() == other.public_key().public_numbers()
    )


def test_legacy_long_lived_pair_converges_to_monthly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from botmgr import tls

    monkeypatch.setattr(tls, "_VALIDITY_DAYS", 1825)
    cert_path, key_path = ensure_tls_material(tmp_path)
    old_key = key_path.read_bytes()
    monkeypatch.setattr(tls, "_VALIDITY_DAYS", 31)
    ensure_tls_material(tmp_path)
    assert key_path.read_bytes() != old_key
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    span = cert.not_valid_after_utc - cert.not_valid_before_utc
    assert span.days <= 32


def _serve_once(ctx: ssl.SSLContext) -> tuple[int, threading.Thread, ssl.SSLSocket]:
    import socket as socket_module

    listener = socket_module.socket()
    listener.setsockopt(socket_module.SOL_SOCKET, socket_module.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    def accept() -> None:
        conn, _ = listener.accept()
        try:
            wrapped = ctx.wrap_socket(conn, server_side=True)
            wrapped.recv(16)
            wrapped.close()
        except (ssl.SSLError, OSError):
            conn.close()
        listener.close()

    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    return port, thread, listener  # type: ignore[return-value]


def _client_context(cert_path: Path) -> ssl.SSLContext:
    return ssl.create_default_context(cafile=str(cert_path))


def test_context_floor_and_aead_only(tmp_path: Path) -> None:
    from botmgr.tls import build_server_context

    cert_path, key_path = ensure_tls_material(tmp_path)
    ctx = build_server_context(cert_path, key_path)
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    names = {c["name"] for c in ctx.get_ciphers()}
    assert names  # TLS 1.2 suites are listed
    assert all("GCM" in n or "CHACHA20" in n for n in names), names
    ctx13 = build_server_context(cert_path, key_path, tls13_only=True)
    assert ctx13.minimum_version == ssl.TLSVersion.TLSv1_3


def test_handshakes_enforce_floor_and_aead(tmp_path: Path) -> None:
    from botmgr.tls import build_server_context

    cert_path, key_path = ensure_tls_material(tmp_path)
    server_ctx = build_server_context(cert_path, key_path)

    def attempt(configure) -> str:  # type: ignore[no-untyped-def]
        port, thread, _listener = _serve_once(server_ctx)
        client = _client_context(cert_path)
        configure(client)
        import socket as socket_module

        try:
            with client.wrap_socket(
                socket_module.create_connection(("127.0.0.1", port), timeout=5),
                server_hostname="localhost",
            ) as conn:
                conn.sendall(b"ping")
                return str(conn.cipher()[0])
        finally:
            thread.join(timeout=5)

    # TLS 1.1 is refused even when the client insists on it.
    def force_11(c: ssl.SSLContext) -> None:
        c.minimum_version = ssl.TLSVersion.TLSv1_1
        c.maximum_version = ssl.TLSVersion.TLSv1_1
        c.set_ciphers("ALL:@SECLEVEL=0")

    with pytest.raises(ssl.SSLError):
        attempt(force_11)

    # A TLS 1.2 CBC-only client is refused (AEAD only).
    def force_cbc(c: ssl.SSLContext) -> None:
        c.maximum_version = ssl.TLSVersion.TLSv1_2
        c.set_ciphers("ECDHE-ECDSA-AES256-SHA:@SECLEVEL=0")

    with pytest.raises(ssl.SSLError):
        attempt(force_cbc)

    # TLS 1.2 AEAD and TLS 1.3 both succeed.
    def force_12(c: ssl.SSLContext) -> None:
        c.maximum_version = ssl.TLSVersion.TLSv1_2

    assert "GCM" in attempt(force_12) or "CHACHA" in attempt(force_12)
    assert attempt(lambda c: None).startswith("TLS_")


def test_ensure_cert_for_key_repairs_missing_cert(tmp_path: Path) -> None:
    from botmgr.tls import ensure_cert_for_key, tls_renewal_due

    cert_path, key_path = ensure_tls_material(tmp_path)
    assert tls_renewal_due(tmp_path) is False
    first = cert_path.read_bytes()
    # A usable pair is left alone.
    assert ensure_cert_for_key(tmp_path, key_path) == cert_path
    assert cert_path.read_bytes() == first
    # A missing certificate is reissued for the delivered key.
    cert_path.unlink()
    ensure_cert_for_key(tmp_path, key_path)
    assert cert_path.exists()
    from botmgr.tls import build_server_context

    assert build_server_context(cert_path, key_path) is not None


def _load_key(key_path: Path):  # type: ignore[no-untyped-def]
    from cryptography.hazmat.primitives import serialization

    return serialization.load_pem_private_key(
        key_path.read_bytes(), password=None
    )


def test_generated_key_is_rsa_3072(tmp_path: Path) -> None:
    from cryptography.hazmat.primitives.asymmetric import rsa

    _cert_path, key_path = ensure_tls_material(tmp_path)
    key = _load_key(key_path)
    assert isinstance(key, rsa.RSAPrivateKey)
    assert key.key_size == 3072


def test_ec_pair_is_rotated_to_rsa(tmp_path: Path) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    from botmgr.tls import _build_cert_pem

    ec_key = ec.generate_private_key(ec.SECP256R1())
    (tmp_path / "tls-key.pem").write_bytes(
        ec_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (tmp_path / "tls-cert.pem").write_bytes(_build_cert_pem(ec_key))

    cert_path, key_path = ensure_tls_material(tmp_path)
    assert isinstance(_load_key(key_path), rsa.RSAPrivateKey)
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    assert isinstance(cert.public_key(), rsa.RSAPublicKey)


def test_ec_certificate_needs_rotation(tmp_path: Path) -> None:
    from cryptography.hazmat.primitives.asymmetric import ec

    from botmgr.tls import _build_cert_pem, tls_needs_rotation

    ec_key = ec.generate_private_key(ec.SECP256R1())
    cert_path = tmp_path / "tls-cert.pem"
    cert_path.write_bytes(_build_cert_pem(ec_key))
    assert tls_needs_rotation(cert_path) is True


def test_rotate_tls_material_without_key_file(tmp_path: Path) -> None:
    """Sealed installs hold no plaintext key in the root; rotation
    must still run when the certificate is due (here: an EC pair
    converging on RSA)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    from botmgr.tls import _build_cert_pem, rotate_tls_material

    ec_key = ec.generate_private_key(ec.SECP256R1())
    (tmp_path / "tls-cert.pem").write_bytes(_build_cert_pem(ec_key))
    assert rotate_tls_material(tmp_path) is True
    key = serialization.load_pem_private_key(
        (tmp_path / "tls-key.pem").read_bytes(), password=None
    )
    assert isinstance(key, rsa.RSAPrivateKey)


def test_off_size_rsa_certificate_needs_rotation(tmp_path: Path) -> None:
    from cryptography.hazmat.primitives.asymmetric import rsa

    from botmgr.tls import _build_cert_pem, tls_needs_rotation

    big = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    cert_path = tmp_path / "tls-cert.pem"
    cert_path.write_bytes(_build_cert_pem(big))
    assert tls_needs_rotation(cert_path) is True
