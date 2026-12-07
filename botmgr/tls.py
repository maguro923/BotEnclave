"""Self-signed TLS for the manager's web panel.

The panel serves HTTPS only — there is no HTTP listener and no
redirect (a plain-HTTP request to the port simply fails the TLS
handshake). At first start a self-signed certificate is generated
into the data root.

Following the industry move to short-lived certificates, the
certificate is valid for 31 days and is renewed roughly monthly:
when 7 days or less remain (checked at startup and once a day while
running), a fresh key pair is generated and both files are replaced
atomically — a new key every cycle, SANs recomputed so address
changes are picked up. A failed renewal never takes the panel down:
the old pair keeps serving and the renewal is retried at the next
check. Under systemd the manager then restarts itself to pick the
new pair up (the unit is Restart=always); elsewhere the pair takes
effect at the next restart. Deleting the two files and restarting
also regenerates them immediately. Pairs created before this policy
(their validity span is far longer than 31 days) are rotated once
at startup, so existing installs converge on monthly renewal.

Keys are RSA-3072 (the 128-bit security level; generating and
handshaking with 4096-bit keys costs measurably more for no
practical gain here). Elliptic-curve keys are no longer generated;
a pair whose key is off-policy (not RSA, or a different RSA size)
is rotated at startup under the same convergence rule, so existing
installs move to the current policy without any operator action.

The certificate is not a secret (mode 644); the key is mode 600 and
never leaves the host. Browsers warn on first visit because the
certificate is self-signed — the trust bootstrap is the same shell
access that hands out the setup token, and the SHA-256 fingerprint
is printed at startup (and at every renewal) so it can be compared.

The TLS stack itself is pinned in code (build_server_context), not
left to platform defaults: TLS 1.2 is the floor (1.0/1.1 are refused
by construction, per SP 800-52 Rev. 2 and RFC 8996), TLS 1.2 cipher
suites are restricted to AEAD, and key-exchange groups are
deliberately NOT pinned — OpenSSL's defaults already negotiate the
hybrid post-quantum X25519MLKEM768 where the client offers it, and
pinning groups would switch that off.
"""

from __future__ import annotations

import datetime
import ipaddress
import logging
import os
import socket
import ssl
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CERT_FILENAME = "tls-cert.pem"
KEY_FILENAME = "tls-key.pem"
_VALIDITY_DAYS = 31  # short-lived, renewed monthly (see module docstring)
_RENEW_WITHIN_DAYS = 7
_RSA_BITS = 3072

# Certificates are only ever built for RSA keys (generated here) or,
# in sealed mode, for a delivered key of either supported type.
_AnyKey = ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey


def _new_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=_RSA_BITS)

# TLS 1.2 suites: AEAD only (GCM / ChaCha20-Poly1305), all with ECDHE
# forward secrecy. CBC and static-RSA suites are excluded by omission.
# TLS 1.3 suites are fixed by the protocol and are all AEAD.
TLS12_AEAD_CIPHERS = (
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"
)


def build_server_context(
    cert_path: Path, key_path: Path, *, tls13_only: bool = False
) -> ssl.SSLContext:
    """The panel's TLS configuration, fixed in code rather than
    inherited from the host's OpenSSL defaults (which vary by distro
    and would silently re-admit TLS 1.0/1.1 on a permissive host)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = (
        ssl.TLSVersion.TLSv1_3 if tls13_only else ssl.TLSVersion.TLSv1_2
    )
    ctx.set_ciphers(TLS12_AEAD_CIPHERS)
    ctx.options |= ssl.OP_NO_COMPRESSION
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    return ctx


def _interface_ipv4s() -> list[str]:
    """All IPv4 addresses assigned to local interfaces (SIOCGIFCONF).

    Hostname resolution alone is not enough: on many servers the
    hostname resolves to 127.0.1.1 while the LAN address lives only
    on the interface, and a certificate missing that address fails
    verification exactly where LAN access is used.
    """
    import array
    import fcntl
    import struct

    max_bytes = 8192
    names = array.array("B", b"\0" * max_bytes)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            out = fcntl.ioctl(
                sock.fileno(),
                0x8912,  # SIOCGIFCONF
                struct.pack("iL", max_bytes, names.buffer_info()[0]),
            )
    except OSError:
        return []
    out_bytes = struct.unpack("iL", out[: struct.calcsize("iL")])[0]
    data = names.tobytes()[:out_bytes]
    result: list[str] = []
    for offset in range(0, len(data) - 23, 40):  # sizeof(struct ifreq)
        result.append(socket.inet_ntoa(data[offset + 20 : offset + 24]))
    return result


def _san_values() -> tuple[list[str], list[ipaddress.IPv4Address | ipaddress.IPv6Address]]:
    names = {"localhost"}
    addresses: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = {
        ipaddress.ip_address("127.0.0.1"),
        ipaddress.ip_address("::1"),
    }
    for raw in _interface_ipv4s():
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            continue
        if not ip.is_unspecified:
            addresses.add(ip)
    try:
        hostname = socket.gethostname()
    except OSError:
        hostname = ""
    if hostname:
        names.add(hostname)
        try:
            for info in socket.getaddrinfo(hostname, None):
                try:
                    addresses.add(ipaddress.ip_address(info[4][0]))
                except ValueError:
                    continue
        except OSError:
            pass
    return sorted(names), sorted(addresses, key=str)


def _load_or_create_key(key_path: Path) -> rsa.RSAPrivateKey:
    if key_path.exists():
        loaded = serialization.load_pem_private_key(
            key_path.read_bytes(), password=None
        )
        if isinstance(loaded, rsa.RSAPrivateKey):
            return loaded
        # A pre-RSA-policy key: replace it. This path runs when the
        # certificate is missing too, so nothing depends on it yet.
        key = _new_key()
        _atomic_write(key_path, _key_pem(key), 0o600)
        return key
    key = _new_key()
    pem = _key_pem(key)
    try:
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        # A concurrent first start won; use its key if it is RSA.
        loaded = serialization.load_pem_private_key(
            key_path.read_bytes(), password=None
        )
        if isinstance(loaded, rsa.RSAPrivateKey):
            return loaded
        key = _new_key()
        _atomic_write(key_path, _key_pem(key), 0o600)
        return key
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    return key


def _build_cert_pem(key: _AnyKey) -> bytes:
    names, addresses = _san_values()
    san: list[x509.GeneralName] = [x509.DNSName(n) for n in names]
    san += [x509.IPAddress(a) for a in addresses]
    hostname = names[-1] if names else "localhost"
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=_VALIDITY_DAYS - 1))
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def _write_cert(cert_path: Path, key: _AnyKey) -> None:
    pem = _build_cert_pem(key)
    try:
        fd = os.open(cert_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except FileExistsError:
        return
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)


def _atomic_write(path: Path, data: bytes, mode: int) -> None:
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _key_pem(key: _AnyKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _generate_pair(cert_path: Path, key_path: Path) -> None:
    """Replace both files with a fresh key pair, atomically per file.

    The key lands first; a crash between the two replaces leaves a
    mismatched pair, which the next ensure_tls_material repairs by
    re-issuing the certificate for the key on disk.
    """
    key = _new_key()
    _atomic_write(key_path, _key_pem(key), 0o600)
    _atomic_write(cert_path, _build_cert_pem(key), 0o644)


def cert_not_after(cert_path: Path) -> datetime.datetime | None:
    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    except (OSError, ValueError):
        return None
    return cert.not_valid_after_utc


def _validity_span(cert_path: Path) -> datetime.timedelta | None:
    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    except (OSError, ValueError):
        return None
    return cert.not_valid_after_utc - cert.not_valid_before_utc


def _cert_key_matches_policy(cert_path: Path) -> bool:
    """The certificate's key is RSA at the policy size. Any other
    key (elliptic-curve, or an RSA size from an older policy) makes
    the pair due for rotation, so installs converge on the current
    policy without operator action."""
    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    except (OSError, ValueError):
        return False
    public = cert.public_key()
    return isinstance(public, rsa.RSAPublicKey) and public.key_size == _RSA_BITS


def tls_needs_rotation(
    cert_path: Path, *, now: datetime.datetime | None = None
) -> bool:
    """True when the certificate is unreadable, expired, within the
    renewal window, or its key is off-policy (pre-policy pairs
    converge at the next check)."""
    not_after = cert_not_after(cert_path)
    if not_after is None:
        return True
    if not _cert_key_matches_policy(cert_path):
        return True
    now = now or datetime.datetime.now(datetime.UTC)
    return not_after - now <= datetime.timedelta(days=_RENEW_WITHIN_DAYS)


def _pair_matches(cert_path: Path, key_path: Path) -> bool:
    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        key = serialization.load_pem_private_key(
            key_path.read_bytes(), password=None
        )
    except (OSError, ValueError):
        return False
    spki = serialization.PublicFormat.SubjectPublicKeyInfo
    der = serialization.Encoding.DER
    return cert.public_key().public_bytes(der, spki) == key.public_key(
    ).public_bytes(der, spki)


logger = logging.getLogger(__name__)


def _log(message: str) -> None:
    logger.info("%s", message)


def ensure_tls_material(root: Path) -> tuple[Path, Path]:
    """Return (cert_path, key_path), generating or renewing as needed.

    Existing material is kept while it is valid and outside the
    renewal window. Renewal replaces the whole pair; if renewal
    fails, the old pair is kept so the panel still starts.
    """
    cert_path = root / CERT_FILENAME
    key_path = root / KEY_FILENAME
    if not cert_path.exists() or not key_path.exists():
        key = _load_or_create_key(key_path)
        if not cert_path.exists():
            _write_cert(cert_path, key)
            _log("generated a self-signed certificate")
    if not _pair_matches(cert_path, key_path):
        # One file was replaced or corrupted without the other (or a
        # renewal was interrupted): re-issue for the key on disk.
        try:
            loaded = serialization.load_pem_private_key(
                key_path.read_bytes(), password=None
            )
            if not isinstance(loaded, rsa.RSAPrivateKey):
                # A non-RSA key is never re-issued for: fall through
                # to a full regeneration with an RSA pair.
                raise TypeError("existing key is not RSA")
            _atomic_write(cert_path, _build_cert_pem(loaded), 0o644)
            _log("re-issued the certificate for the existing key")
        except Exception:  # noqa: BLE001 - fall through to full renewal
            _generate_pair(cert_path, key_path)
            _log("regenerated the TLS key pair")
        return cert_path, key_path
    span = _validity_span(cert_path)
    legacy = span is not None and span > datetime.timedelta(
        days=_VALIDITY_DAYS + 9
    )
    if not _cert_key_matches_policy(cert_path):
        legacy = True
    if legacy or tls_needs_rotation(cert_path):
        # Legacy pairs predate the short-lived policy (their span is
        # far longer than 31 days): rotate once at startup so every
        # install converges on monthly renewal.
        try:
            _generate_pair(cert_path, key_path)
        except Exception as exc:  # noqa: BLE001 - keep serving on the old pair
            logger.warning("certificate renewal failed (%s); keeping the old pair", exc)
        else:
            _log(
                "certificate renewed with a fresh key pair "
                f"(expires {cert_not_after(cert_path)})"
            )
    return cert_path, key_path


def tls_renewal_due(root: Path) -> bool:
    """True when the stored certificate should be renewed (missing,
    unreadable, expired, or inside the renewal window)."""
    cert_path = root / CERT_FILENAME
    if not cert_path.exists():
        return False
    return tls_needs_rotation(cert_path)


def ensure_cert_for_key(root: Path, key_path: Path) -> Path:
    """Sealed-key mode (botmgr.keyseal): the private key is delivered
    by systemd and cannot be rewritten by the manager, but the
    certificate is public material. Reissue it locally when it is
    missing, mismatched, or expired, so a damaged certificate file
    never wedges a sealed install. (Renewal inside the normal window
    still rotates the key itself, via the helper.)"""
    cert_path = root / CERT_FILENAME
    not_after = cert_not_after(cert_path) if cert_path.exists() else None
    usable = (
        cert_path.exists()
        and _pair_matches(cert_path, key_path)
        and not_after is not None
        and not_after > datetime.datetime.now(datetime.UTC)
    )
    if usable:
        return cert_path
    key = serialization.load_pem_private_key(key_path.read_bytes(), None)
    if not isinstance(key, rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey):
        raise TypeError("delivered TLS key is not a supported private key")
    _write_cert(cert_path, key)
    _log(
        "certificate reissued for the sealed TLS key "
        f"(expires {cert_not_after(cert_path)})"
    )
    return cert_path


def rotate_tls_material(root: Path) -> bool:
    """Renew the pair on disk when due; True when a renewal happened.

    Used by the running manager's daily check. The new pair takes
    effect when the process restarts; failures keep the old pair and
    are retried at the next check.
    """
    cert_path = root / CERT_FILENAME
    key_path = root / KEY_FILENAME
    # Only the certificate gates rotation: renewal generates a fresh
    # pair and never reads the old key. Requiring the key file would
    # wedge sealed installs, whose root holds no plaintext key.
    if not cert_path.exists():
        return False
    if not tls_needs_rotation(cert_path):
        return False
    try:
        _generate_pair(cert_path, key_path)
    except Exception as exc:  # noqa: BLE001 - retried at the next check
        logger.warning("certificate renewal failed (%s); keeping the old pair", exc)
        return False
    _log(
        "certificate renewed with a fresh key pair "
        f"(expires {cert_not_after(cert_path)})"
    )
    return True


def cert_fingerprint(cert_path: Path) -> str:
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    digest = cert.fingerprint(hashes.SHA256()).hex().upper()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))
