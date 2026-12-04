import socket
import ssl
import threading

import pytest

from pqreadiness.detect import tls
from pqreadiness.models import ScanResult


def _serve(context, ready, stop):
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    ready.append(server.getsockname()[1])
    while not stop.is_set():
        try:
            conn, _ = server.accept()
        except OSError:
            break
        try:
            with context.wrap_socket(conn, server_side=True) as tls_conn:
                tls_conn.recv(1)
        except (OSError, ssl.SSLError):
            pass
    server.close()


@pytest.fixture
def running_server(tls_server):
    ready: list[int] = []
    stop = threading.Event()
    thread = threading.Thread(target=_serve, args=(tls_server, ready, stop), daemon=True)
    thread.start()
    for _ in range(100):
        if ready:
            break
        thread.join(0.05)
    yield ready[0]
    stop.set()
    try:
        socket.create_connection(("127.0.0.1", ready[0]), timeout=0.2).close()
    except OSError:
        pass


def test_probe_reports_protocol_and_certificate(running_server, openssl_cert):
    context = ssl.create_default_context(cafile=str(openssl_cert["pem"]))
    observation = tls.probe("127.0.0.1", running_server, timeout=5.0, context=context)
    assert observation.error is None
    assert observation.version in {"TLSv1.2", "TLSv1.3"}
    assert observation.certificate is not None
    assert observation.certificate.public_key_algorithm == "rsa"
    assert observation.certificate.key_bits == 2048
    assert observation.certificate.signature_algorithm == "sha256WithRSA"


def test_analyse_emits_protocol_and_rsa_assets(running_server, openssl_cert):
    context = ssl.create_default_context(cafile=str(openssl_cert["pem"]))
    observation = tls.probe("127.0.0.1", running_server, timeout=5.0, context=context)
    result = ScanResult()
    tls.analyse(observation, result)
    labels = {asset.algorithm.label for asset in result.assets}
    assert "RSA-2048" in labels
    assert any(label.startswith("TLS 1.") for label in labels)
    assert result.errors == []


def test_failed_connection_is_recorded_as_error():
    observation = tls.probe("127.0.0.1", 9, timeout=1.0)
    result = ScanResult()
    tls.analyse(observation, result)
    assert observation.error
    assert result.errors
    assert result.assets == []
