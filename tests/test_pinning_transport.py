"""DNS-pinning contract between from_url() and its network transport.

Verifies the connection really goes to the validated IP (Host header, SNI and
certificate checks keep the hostname), that no hop resolves the name again,
and that the transport boundary admits only Transport objects.
"""
from __future__ import annotations

import dataclasses
import http.client
import socket

import pytest

from pqreadiness.research import connectors

ENTRY = {"source_id": "x", "title": "t", "publisher": "NIST",
         "source_type": "nist", "url": "https://a.example/doc"}


def _forbid_resolution(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("hostname resolution must not happen")
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket, "gethostbyname", forbidden)


def _fake_socket_layer(monkeypatch, *, sni_seen, addresses):
    class FakeSocket:
        pass

    class FakeContext:
        check_hostname = True
        verify_mode = 2  # ssl.CERT_REQUIRED

        def wrap_socket(self, sock, server_hostname=None):
            sni_seen.append(server_hostname)
            return sock

    def fake_create_connection(address, timeout=None, source_address=None):
        addresses.append(address)
        return FakeSocket()

    monkeypatch.setattr(connectors.socket, "create_connection",
                        fake_create_connection)
    return FakeContext


def test_from_url_admits_only_transport_objects():
    with pytest.raises(ValueError, match="Transport"):
        connectors.from_url(ENTRY, transport=lambda target: b"text",
                            resolver=lambda host: ["8.8.8.8"])
    with pytest.raises(ValueError, match="explicit Transport"):
        connectors.from_url(ENTRY, resolver=lambda host: ["8.8.8.8"])
    assert connectors.NetworkTransport.test_only is False
    assert connectors.MockTransport.test_only is True
    transport = connectors.MockTransport(lambda target: b"text")
    record = connectors.from_url(ENTRY, transport=transport,
                                 allow_test_transport=True,
                                 resolver=lambda host: ["8.8.8.8"])
    assert record["checksum"] and len(transport.calls) == 1


def test_mock_transport_is_refused_without_explicit_permission():
    transport = connectors.MockTransport(lambda target: b"text")
    with pytest.raises(ValueError, match="test-only transport"):
        connectors.from_url(ENTRY, transport=transport,
                            resolver=lambda host: ["8.8.8.8"])
    assert transport.calls == []


def test_mock_transport_works_with_allow_test_transport_true():
    transport = connectors.MockTransport(lambda target: b"text")
    record = connectors.from_url(ENTRY, transport=transport,
                                 allow_test_transport=True,
                                 resolver=lambda host: ["8.8.8.8"])
    assert record["checksum"]
    assert len(transport.calls) == 1


def test_network_transport_is_allowed_without_extra_permission():
    # NetworkTransport passes the type check and reaches URL validation,
    # which refuses a private destination before any socket is opened.
    with pytest.raises(ValueError, match="public destination"):
        connectors.from_url(ENTRY, transport=connectors.NetworkTransport(),
                            resolver=lambda host: ["127.0.0.1"])


def test_custom_class_with_test_only_false_gets_no_trust():
    class Custom(connectors.Transport):
        test_only = False

        def fetch(self, target, *, max_bytes=connectors.DEFAULT_MAX_BYTES):
            return b"text"

    with pytest.raises(ValueError, match="unsupported transport type"):
        connectors.from_url(ENTRY, transport=Custom(),
                            resolver=lambda host: ["8.8.8.8"])


def test_custom_class_with_test_only_true_cannot_bypass_check():
    class Custom(connectors.Transport):
        test_only = True

        def fetch(self, target, *, max_bytes=connectors.DEFAULT_MAX_BYTES):
            return b"text"

    with pytest.raises(ValueError, match="unsupported transport type"):
        connectors.from_url(ENTRY, transport=Custom(),
                            allow_test_transport=True,
                            resolver=lambda host: ["8.8.8.8"])


def test_none_and_plain_function_transports_are_still_refused():
    with pytest.raises(ValueError, match="explicit Transport"):
        connectors.from_url(ENTRY, resolver=lambda host: ["8.8.8.8"])
    with pytest.raises(ValueError, match="not a bare callable"):
        connectors.from_url(ENTRY, transport=lambda target: b"text",
                            allow_test_transport=True,
                            resolver=lambda host: ["8.8.8.8"])


def test_production_pipeline_never_allows_test_transport():
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent / "pqreadiness"
    offenders = []
    for path in root.rglob("*.py"):
        if path.name == "connectors.py":
            continue
        text = path.read_text(encoding="utf-8")
        if "allow_test_transport" in text or "MockTransport" in text:
            offenders.append(str(path.relative_to(root)))
    assert offenders == []


def test_pinned_url_is_immutable():
    target = connectors.PinnedURL("https://a.example/doc", host="a.example",
                                  port=443, address="8.8.8.8")
    with pytest.raises(dataclasses.FrozenInstanceError):
        target.address = "10.0.0.7"
    with pytest.raises(dataclasses.FrozenInstanceError):
        target.host = "evil.example"
    with pytest.raises(ValueError, match="PinnedURL"):
        connectors.NetworkTransport().fetch("https://a.example/doc")


def test_network_transport_https_connects_to_validated_ip(monkeypatch):
    _forbid_resolution(monkeypatch)
    addresses, sni = [], []

    class FakeSocket:
        def close(self):
            pass

    class FakeContext:
        check_hostname = True
        verify_mode = 2

        def wrap_socket(self, sock, server_hostname=None):
            sni.append(server_hostname)
            return sock

    monkeypatch.setattr(connectors.ssl, "create_default_context",
                        lambda: FakeContext())
    monkeypatch.setattr(connectors.socket, "create_connection",
                        lambda address, timeout=None, source_address=None:
                        addresses.append(address) or FakeSocket())

    def no_request(self, *args, **kwargs):
        self.connect()
        raise OSError("stop after connect")

    monkeypatch.setattr(connectors._PinnedHTTPSConnection, "request", no_request)
    target = connectors.PinnedURL("https://a.example/doc", host="a.example",
                                  port=443, address="8.8.8.8")
    with pytest.raises(OSError, match="stop after connect"):
        connectors.NetworkTransport().fetch(target)
    assert addresses == [("8.8.8.8", 443)]
    assert sni == ["a.example"]


def test_network_transport_keeps_host_for_sni_and_certificate_checks(monkeypatch):
    _forbid_resolution(monkeypatch)
    conn = connectors._PinnedHTTPSConnection("a.example", 443, "8.8.8.8")
    assert conn.host == "a.example" and conn._address == "8.8.8.8"
    assert conn._context.check_hostname is True
    assert conn._context.verify_mode == connectors.ssl.CERT_REQUIRED


def test_network_transport_https_sends_host_header(monkeypatch):
    _forbid_resolution(monkeypatch)
    addresses, sni = [], []
    seen_requests = []

    class FakeResponse:
        status = 200

        def getheaders(self):
            return [("Content-Type", "text/plain")]

        def read(self, n):
            return b"ok"

    class FakeConn(connectors._PinnedHTTPSConnection):
        def __init__(self, host, port, address, **kwargs):
            super().__init__(host, port, address, **kwargs)
            self._context = type("Ctx", (), {
                "check_hostname": True, "verify_mode": 2,
                "wrap_socket": lambda self, sock, server_hostname=None:
                    sni.append(server_hostname) or sock})()

        def request(self, method, url, headers=None, **kwargs):
            # http.client builds "Host: <self.host>" from the validated name
            seen_requests.append((method, url, self.host, self._address))

        def getresponse(self):
            return FakeResponse()

    monkeypatch.setattr(connectors, "_PinnedHTTPSConnection", FakeConn)
    target = connectors.PinnedURL("https://a.example/doc?x=1", host="a.example",
                                  port=443, address="8.8.8.8")
    result = connectors.NetworkTransport().fetch(target)
    assert result["content"] == b"ok"
    assert seen_requests == [("GET", "/doc?x=1", "a.example", "8.8.8.8")]


def test_network_transport_http_connects_to_ip_and_host_header(monkeypatch):
    _forbid_resolution(monkeypatch)
    addresses, sent = [], []

    import io

    class FakeSock:
        def sendall(self, data):
            sent.append(data)

        def close(self):
            pass

        def makefile(self, *args, **kwargs):
            return io.BufferedReader(io.BytesIO(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                b"Content-Length: 2\r\n\r\nok"))

    monkeypatch.setattr(connectors.socket, "create_connection",
                        lambda address, timeout=None, source_address=None:
                        addresses.append(address) or FakeSock())
    result = connectors.NetworkTransport().fetch(
        connectors.PinnedURL("http://a.example/doc", host="a.example",
                             port=80, address="8.8.8.8"))
    assert result["content"] == b"ok"
    assert addresses == [("8.8.8.8", 80)]
    request = b"".join(sent)
    assert request.startswith(b"GET /doc HTTP/1.1\r\n")
    assert b"\r\nHost: a.example\r\n" in request


def test_redirect_hops_are_pinned_before_each_request():
    resolved = []

    def resolver(host):
        resolved.append(host)
        return {"a.example": ["8.8.8.8"], "b.example": ["1.1.1.1"]}[host]

    def respond(target):
        if target.host == "a.example":
            return {"status": 302, "location": "https://b.example/moved"}
        return {"content": b"public document", "content_type": "text/plain"}

    transport = connectors.MockTransport(respond)
    record = connectors.from_url(ENTRY, transport=transport,
                                 allow_test_transport=True, resolver=resolver)
    assert record["checksum"]
    assert resolved == ["a.example", "b.example"]
    assert [(str(t), t.host, t.address) for t in transport.calls] == [
        ("https://a.example/doc", "a.example", "8.8.8.8"),
        ("https://b.example/moved", "b.example", "1.1.1.1"),
    ]


def test_redirect_to_private_address_is_never_sent_to_transport():
    transport = connectors.MockTransport(
        lambda target: {"status": 302, "location": "https://b.example/admin"})

    def resolver(host):
        return ["8.8.8.8"] if host == "a.example" else ["127.0.0.1"]

    with pytest.raises(ValueError, match="public destination"):
        connectors.from_url(ENTRY, transport=transport,
                            allow_test_transport=True, resolver=resolver)
    assert [(t.host, t.address) for t in transport.calls] == [("a.example", "8.8.8.8")]


def test_any_private_resolved_address_blocks_before_transport():
    transport = connectors.MockTransport(lambda target: b"x")
    with pytest.raises(ValueError, match="public destination"):
        connectors.from_url(ENTRY, transport=transport,
                            allow_test_transport=True,
                            resolver=lambda host: ["8.8.8.8", "10.0.0.5"])
    assert transport.calls == []


def test_network_transport_never_resolves_hostname(monkeypatch):
    _forbid_resolution(monkeypatch)
    calls = []

    def fake_create_connection(address, timeout=None, source_address=None):
        calls.append(address)
        raise OSError("stop")

    monkeypatch.setattr(connectors.socket, "create_connection",
                        fake_create_connection)
    target = connectors.PinnedURL("https://a.example/doc", host="a.example",
                                  port=443, address="8.8.8.8")
    with pytest.raises(OSError, match="stop"):
        connectors.NetworkTransport().fetch(target)
    assert calls == [("8.8.8.8", 443)]
