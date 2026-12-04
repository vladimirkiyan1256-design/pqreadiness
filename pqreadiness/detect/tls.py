from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass

from .. import registry
from ..models import AlgorithmInfo, CryptoAsset, ScanResult
from .der import SIGNATURE_OIDS, CertificateInfo, DerError, parse_certificate

VERSIONS = {
    "TLSv1": "tlsv1.0",
    "TLSv1.1": "tlsv1.1",
    "TLSv1.2": "tlsv1.2",
    "TLSv1.3": "tlsv1.3",
    "SSLv3": "sslv3",
    "SSLv2": "sslv3",
}


@dataclass
class TlsObservation:
    host: str
    port: int
    version: str | None = None
    cipher: str | None = None
    certificate: CertificateInfo | None = None
    error: str | None = None


def probe(host: str, port: int = 443, timeout: float = 5.0,
          context: ssl.SSLContext | None = None) -> TlsObservation:
    observation = TlsObservation(host=host, port=port)
    context = context or ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls_socket:
                observation.version = tls_socket.version()
                cipher = tls_socket.cipher()
                observation.cipher = cipher[0] if cipher else None
                der = tls_socket.getpeercert(binary_form=True)
        if der:
            observation.certificate = parse_certificate(der)
    except (OSError, ssl.SSLError, DerError) as exc:
        observation.error = f"{type(exc).__name__}: {exc}"
    return observation


def _cbc_asset(size: str | None) -> AlgorithmInfo:
    label = f"AES-{size}-CBC" if size else "AES-CBC"
    return AlgorithmInfo(
        key="aes-cbc",
        label=label,
        family="symmetric",
        primitive="block-cipher",
        severity="low",
        replacement="AES-GCM or ChaCha20-Poly1305",
        note="CBC mode provides no authenticated integrity; prefer an AEAD mode.",
    )


def _cipher_assets(cipher: str) -> list[AlgorithmInfo]:
    suite = cipher.upper()
    assets: list[AlgorithmInfo] = []
    if "3DES" in suite or "DES-CBC3" in suite:
        assets.append(registry.lookup("3des"))
    elif "DES" in suite:
        assets.append(registry.lookup("des"))
    if "RC4" in suite:
        assets.append(registry.lookup("rc4"))
    if "NULL" in suite or "EXPORT" in suite:
        assets.append(registry.lookup("des"))
    if "AES" in suite:
        size = "256" if "AES256" in suite else "128" if "AES128" in suite else None
        if "GCM" in suite or "CCM" in suite:
            assets.append(registry.parameterized("aes", size))
        elif "CBC" in suite:
            assets.append(_cbc_asset(size))
    if "CHACHA20" in suite:
        assets.append(registry.lookup("chacha20"))
    if suite.startswith("ECDHE"):
        assets.append(registry.lookup("ecdh"))
    elif suite.startswith("DHE"):
        assets.append(registry.lookup("dh"))
    elif suite.startswith("TLS_RSA") or "RSA_WITH" in suite:
        assets.append(registry.lookup("rsa"))
    return [asset for asset in assets if asset]


def certificate_assets(cert: CertificateInfo) -> list[AlgorithmInfo]:
    assets: list[AlgorithmInfo] = []
    signature = cert.signature_oid or ""
    digest = None
    if signature in SIGNATURE_OIDS:
        _, digest = SIGNATURE_OIDS[signature]
    if digest in {"md5", "sha1"}:
        assets.append(registry.lookup(digest))
    elif digest in {"sha256", "sha384", "sha512"}:
        pass
    if cert.public_key_algorithm == "rsa":
        assets.append(registry.rsa_info(cert.key_bits))
    elif cert.public_key_algorithm == "ec":
        assets.append(registry.ec_info(cert.curve, signing=False))
    elif cert.public_key_algorithm in {"ed25519", "ed448", "x25519", "x448"}:
        assets.append(registry.lookup(cert.public_key_algorithm))
    elif cert.public_key_algorithm == "dsa":
        assets.append(registry.lookup("dsa"))
    return [asset for asset in assets if asset]


def analyse(observation: TlsObservation, result: ScanResult) -> None:
    if observation.error:
        result.errors.append(f"{observation.host}:{observation.port}: {observation.error}")
        return
    location = f"{observation.host}:{observation.port}"

    version_key = VERSIONS.get(observation.version or "")
    if version_key:
        info = registry.lookup(version_key)
        if info:
            result.add(CryptoAsset(info, "tls", location, evidence=f"negotiated protocol {observation.version}",
                                   host=observation.host, port=observation.port))

    if observation.cipher:
        for info in _cipher_assets(observation.cipher):
            result.add(CryptoAsset(info, "tls", location,
                                   evidence=f"negotiated cipher suite {observation.cipher}",
                                   host=observation.host, port=observation.port))

    if observation.certificate:
        cert = observation.certificate
        for info in certificate_assets(cert):
            detail = f"certificate signature {cert.signature_algorithm}, public key {cert.public_key_algorithm}"
            result.add(CryptoAsset(info, "certificate", location, evidence=detail,
                                   host=observation.host, port=observation.port))


def probe_endpoints(endpoints: list[tuple[str, int]], result: ScanResult,
                    timeout: float = 5.0) -> ScanResult:
    for host, port in endpoints:
        observation = probe(host, port, timeout)
        analyse(observation, result)
        result.scanned_endpoints += 1
    return result
