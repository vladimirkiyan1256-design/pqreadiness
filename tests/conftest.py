import datetime
import os
import ssl
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec as ec_module
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def _write_certificate(directory: Path, name: str, key) -> dict:
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1")),
            ]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    pem = directory / f"{name}_cert.pem"
    der = directory / f"{name}_cert.der"
    key_path = directory / f"{name}_key.pem"
    pem.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    der.write_bytes(certificate.public_bytes(serialization.Encoding.DER))
    key_path.write_bytes(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))
    return {"pem": pem, "der": der, "key": key_path}


@pytest.fixture(scope="session")
def openssl_cert(tmp_path_factory) -> dict:
    directory = tmp_path_factory.mktemp("rsa-certs")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return _write_certificate(directory, "rsa", key)


@pytest.fixture(scope="session")
def ec_cert(tmp_path_factory) -> dict:
    directory = tmp_path_factory.mktemp("ec-certs")
    key = ec_module.generate_private_key(ec_module.SECP256R1())
    return _write_certificate(directory, "ec", key)


@pytest.fixture
def tls_server(openssl_cert):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=str(openssl_cert["pem"]), keyfile=str(openssl_cert["key"]))
    return context


@pytest.fixture(scope="session")
def require_bwrap():
    from pqreadiness import harness

    if harness.available():
        return True
    message = "bubblewrap OS sandbox is unavailable; dynamic probes are refused as unsupported"
    if os.environ.get("PQR_REQUIRE_BWRAP") == "1":
        pytest.fail(f"required {message}")
    pytest.skip(message)
