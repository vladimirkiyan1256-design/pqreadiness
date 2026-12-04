
import pytest

from pqreadiness.detect.der import DerError, parse_certificate
from pqreadiness.detect.tls import TlsObservation, analyse
from pqreadiness.models import ScanResult


def test_parse_generated_certificate(openssl_cert):
    info = parse_certificate(openssl_cert["der"].read_bytes())
    assert info.public_key_algorithm == "rsa"
    assert info.key_bits == 2048
    assert info.signature_algorithm == "sha256WithRSA"
    assert info.signature_oid == "1.2.840.113549.1.1.11"


def test_parse_ec_certificate(ec_cert):
    info = parse_certificate(ec_cert["der"].read_bytes())
    assert info.public_key_algorithm == "ec"
    assert info.curve == "P-256"
    assert info.signature_algorithm == "ecdsa-with-SHA256"


def test_malformed_input_raises():
    with pytest.raises(DerError):
        parse_certificate(b"\x30\x03\x02\x01")


def test_sha1_certificate_is_flagged(openssl_cert):
    from pqreadiness.detect import tls as tls_module
    info = parse_certificate(openssl_cert["der"].read_bytes())
    info.signature_oid = "1.2.840.113549.1.1.5"
    info.signature_algorithm = "sha1WithRSA"
    assets = tls_module.certificate_assets(info)
    assert "SHA-1" in {asset.label for asset in assets}


def test_certificate_validity_dates(openssl_cert):
    info = parse_certificate(openssl_cert["der"].read_bytes())
    assert info.not_before and info.not_after
    assert info.not_before.endswith("Z") and len(info.not_before) == 20
    assert info.not_after > info.not_before


def test_scan_path_inventories_certificate_files(openssl_cert, tmp_path):
    from pqreadiness.detect.source import scan_path

    (tmp_path / "server.pem").write_bytes(openssl_cert["pem"].read_bytes())
    (tmp_path / "ca.der").write_bytes(openssl_cert["der"].read_bytes())

    result = scan_path(tmp_path)

    certificates = [a for a in result.assets if a.surface == "certificate"]
    assert {a.location for a in certificates} == {"server.pem", "ca.der"}
    assert all(a.line == 1 for a in certificates)
    assert any("expires" in a.evidence for a in certificates)
    assert any(a.algorithm.label == "RSA-2048" for a in certificates)


def _expired_certificate(directory):
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "legacy.internal")])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=800))
        .not_valid_after(now - datetime.timedelta(days=400))
        .sign(key, hashes.SHA256())
    )
    path = directory / "expired.pem"
    path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    return path


def test_expired_certificate_raises_warning(tmp_path):
    from pqreadiness.detect.source import scan_path

    _expired_certificate(tmp_path)

    result = scan_path(tmp_path)

    assert any("expired" in warning for warning in result.warnings)
    assert not any("expires soon" in warning for warning in result.warnings)


def test_certificate_expiring_soon_raises_warning(openssl_cert, tmp_path):
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization

    # rebuild the same subject but valid for only a few days
    key_pem = openssl_cert["key"].read_bytes()
    from cryptography.hazmat.primitives import serialization as ser

    key = ser.load_pem_private_key(key_pem, password=None)
    source = x509.load_der_x509_certificate(openssl_cert["der"].read_bytes())
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(source.subject)
        .issuer_name(source.issuer)
        .public_key(source.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=5))
        .sign(key, hashes.SHA256())
    )
    (tmp_path / "soon.pem").write_bytes(certificate.public_bytes(serialization.Encoding.PEM))

    from pqreadiness.detect.source import scan_path

    result = scan_path(tmp_path)

    assert any("expires soon" in warning for warning in result.warnings)
    assert not any("expired on" in warning for warning in result.warnings)
