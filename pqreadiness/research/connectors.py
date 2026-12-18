"""Source ingestion connectors (master specification §8.2).

A connector turns a local file or an explicitly fetched URL into a raw source
record that :func:`pqreadiness.research.sources.ingest` validates: identity,
title, URL, publisher, type, dates, version, checksum, trust, related
algorithms and vulnerability classes.  Nothing fetches the network implicitly:
the URL connector needs an explicit :class:`Transport` passed by the caller,
so a test or an operator decides which hosts are contacted.
"""
from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping
from urllib.parse import urljoin, urlsplit

from . import sources

DEFAULT_MAX_BYTES = 10 * 1024 * 1024
DEFAULT_MAX_REDIRECTS = 3
ALLOWED_CONTENT_TYPES = (
    "text/plain", "text/markdown", "text/html", "application/xhtml+xml",
    "application/pdf", "application/json", "application/xml", "text/xml",
)


def check_resolved_addresses(host: str, addresses: Iterable[str]) -> None:
    """Network adapter check against DNS rebinding (§8.2).

    An adapter that resolves the host must pass every resolved IP here before
    connecting: loopback, private, link-local, reserved and unspecified
    addresses are refused even when the hostname itself looked public.
    """
    checked = ""
    for raw in addresses:
        try:
            address = ipaddress.ip_address(str(raw).split("%")[0])
        except ValueError as exc:
            raise ValueError(f"{host}: resolved address {raw!r} is not valid") from exc
        candidates = [address]
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            candidates.append(address.ipv4_mapped)
        for candidate in candidates:
            if (candidate.is_private or candidate.is_loopback or candidate.is_link_local
                    or candidate.is_reserved or candidate.is_multicast
                    or candidate.is_unspecified or not candidate.is_global):
                raise ValueError(
                    f"{host}: resolved address {candidate} is not a public destination")
        checked = host
    if not checked:
        raise ValueError(f"{host}: host did not resolve to any address")


@dataclass(frozen=True)
class PinnedURL:
    """Validated URL carrying the single resolved IP address to connect to.

    The value is immutable: once :func:`resolve_and_pin` has checked every
    resolved address, neither the address nor the host can be replaced.
    """

    url: str
    host: str
    port: int
    address: str

    def __str__(self) -> str:
        return self.url


def _system_addresses(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    result: list[str] = []
    for info in infos:
        raw = str(info[4][0])
        if raw not in result:
            result.append(raw)
    return result


def resolve_and_pin(url: str, *,
                    resolver: Callable[[str], Iterable[str]] | None = None,
                    allowed_schemes: Iterable[str] = ("https",),
                    allowed_hosts: Iterable[str] | None = None,
                    allowed_ports: Iterable[int] = (443,)) -> PinnedURL:
    """Validate ``url``, resolve its host and return a :class:`PinnedURL`.

    Every resolved address is checked before any connection is made; the
    returned target carries the single validated address a fetcher must use.
    """
    sources.validate_url(url, allowed_schemes=allowed_schemes,
                         allowed_hosts=allowed_hosts, allowed_ports=allowed_ports)
    parts = urlsplit(url)
    host = (parts.hostname or "").lower().strip(".")
    port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    if resolver is not None:
        addresses = [str(raw) for raw in resolver(host)]
    else:
        addresses = _system_addresses(host, port)
    check_resolved_addresses(host, addresses)
    address = addresses[0].split("%")[0]
    return PinnedURL(url, host=host, port=port, address=address)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, address: str, **kwargs: Any) -> None:
        super().__init__(host, port, **kwargs)
        self._address = address

    def connect(self) -> None:
        self.sock = socket.create_connection((self._address, self.port),
                                             self.timeout, self.source_address)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, address: str, **kwargs: Any) -> None:
        super().__init__(host, port,
                         context=ssl.create_default_context(), **kwargs)
        self._address = address

    def connect(self) -> None:
        sock = socket.create_connection((self._address, self.port),
                                        self.timeout, self.source_address)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def fetch_pinned(target: PinnedURL, *, timeout: float = 30.0,
                 max_bytes: int = DEFAULT_MAX_BYTES) -> dict[str, Any]:
    """Perform ONE HTTP(S) request to the validated IP in ``target``.

    Connects the TCP socket to ``target.address`` while keeping ``target.host``
    for the HTTP Host header and TLS SNI/certificate verification; the hostname
    is never resolved here.  Redirects are not followed so :func:`from_url`
    can validate and pin each hop first.  Called only by
    :class:`NetworkTransport`.
    """
    if not isinstance(target, PinnedURL):
        raise ValueError("fetch_pinned requires a PinnedURL from resolve_and_pin")
    parts = urlsplit(str(target))
    scheme = parts.scheme.lower()
    if scheme == "https":
        conn: http.client.HTTPConnection = _PinnedHTTPSConnection(
            target.host, target.port, target.address, timeout=timeout)
    elif scheme == "http":
        conn = _PinnedHTTPConnection(
            target.host, target.port, target.address, timeout=timeout)
    else:
        raise ValueError(f"unsupported scheme {scheme!r}")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    try:
        conn.request("GET", path, headers={"User-Agent": "pqreadiness-connector/1.0"})
        response = conn.getresponse()
        headers = {key.lower(): value for key, value in response.getheaders()}
        body = response.read(max_bytes + 1)
        result: dict[str, Any] = {
            "content": body,
            "status": response.status,
            "content_type": headers.get("content-type", ""),
            "headers": headers,
        }
        length = headers.get("content-length")
        if length and length.isdigit():
            result["content_length"] = int(length)
        if response.status in (301, 302, 303, 307, 308):
            result["location"] = headers.get("location", "")
        return result
    finally:
        conn.close()


class Transport(ABC):
    """Trusted network transport used by :func:`from_url`.

    :func:`from_url` dispatches on the exact concrete class, never on a bare
    callback and never on inherited attributes: only :class:`NetworkTransport`
    is accepted in production (it is the only one that opens sockets,
    connecting to :attr:`PinnedURL.address` with ``host`` kept for
    Host/SNI/certificate checks).  :class:`MockTransport` is refused unless
    the caller passes ``allow_test_transport=True``.  Any other subclass is
    rejected with ``unsupported transport type``: a ``test_only`` attribute
    does not grant trust.
    """

    test_only = False

    @abstractmethod
    def fetch(self, target: PinnedURL, *,
              max_bytes: int = DEFAULT_MAX_BYTES) -> Any:
        """Return a response mapping (or raw bytes) for one pinned request."""


class NetworkTransport(Transport):
    """Production transport: connects only to the validated address."""

    test_only = False

    def fetch(self, target: PinnedURL, *,
              max_bytes: int = DEFAULT_MAX_BYTES) -> dict[str, Any]:
        return fetch_pinned(target, max_bytes=max_bytes)


class MockTransport(Transport):
    """TEST-ONLY transport: never opens a socket.

    ``respond`` is a test callback receiving the :class:`PinnedURL` and
    returning a response mapping (or raw bytes).  It exists for tests only and
    is never a production pinned fetcher; :func:`from_url` still enforces all
    URL, DNS, redirect, content-type, size and checksum checks around it.
    """

    test_only = True

    def __init__(self, respond: Callable[[PinnedURL], Any]) -> None:
        self._respond = respond
        self.calls: list[PinnedURL] = []

    def fetch(self, target: PinnedURL, *,
              max_bytes: int = DEFAULT_MAX_BYTES) -> Any:
        self.calls.append(target)
        return self._respond(target)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _iso_mtime(path: Path) -> str:
    try:
        stamp = path.stat().st_mtime
    except OSError:
        return ""
    return datetime.fromtimestamp(stamp, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _record(meta: Mapping[str, Any], data: bytes, source_id: str,
            file_modified_at: str = "") -> dict[str, Any]:
    return {
        "source_id": source_id,
        "title": str(meta.get("title") or source_id),
        "url": str(meta.get("url") or ""),
        "publisher": str(meta.get("publisher") or ""),
        "source_type": str(meta.get("source_type") or ""),
        "published_at": str(meta.get("published_at") or ""),
        "updated_at": str(meta.get("updated_at") or ""),
        "file_modified_at": file_modified_at,
        "version": str(meta.get("version") or ""),
        "retrieved_at": str(meta.get("retrieved_at") or _now()),
        "checksum": sources.checksum(data),
        "related_algorithms": list(meta.get("related_algorithms") or ()),
        "related_vulnerability_classes": list(
            meta.get("related_vulnerability_classes") or ()),
        "content": data,
    }


def from_file(path: str | Path, *, source_id: str | None = None, title: str = "",
              url: str = "", publisher: str = "", source_type: str = "",
              version: str = "", published_at: str = "", updated_at: str = "",
              related_algorithms: Iterable[str] = (),
              related_vulnerability_classes: Iterable[str] = ()) -> dict[str, Any]:
    file_path = Path(path)
    data = file_path.read_bytes()
    sid = source_id or f"file-{file_path.name}"
    meta = {
        "title": title or file_path.name,
        "url": url,
        "publisher": publisher,
        "source_type": source_type,
        "version": version,
        # Publication dates describe the source itself and are never guessed
        # from the local file: the mtime is local metadata, kept apart.
        "published_at": published_at,
        "updated_at": updated_at,
        "related_algorithms": related_algorithms,
        "related_vulnerability_classes": related_vulnerability_classes,
    }
    return _record(meta, data, sid, file_modified_at=_iso_mtime(file_path))


def from_directory(directory: str | Path, *, pattern: str = "*",
                   recursive: bool = False, source_type: str = "",
                   publisher: str = "", version: str = "",
                   related_algorithms: Iterable[str] = (),
                   related_vulnerability_classes: Iterable[str] = ()) -> list[dict[str, Any]]:
    root = Path(directory)
    if not root.is_dir():
        raise ValueError(f"not a directory: {root}")
    paths = sorted((root.rglob(pattern) if recursive else root.glob(pattern)))
    records = []
    for path in paths:
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        # The id is the relative path itself, so distinct paths (a-b.txt vs
        # a/b.txt) can never collide.
        records.append(from_file(
            path, source_id=f"file-{rel.as_posix()}", title=rel.as_posix(),
            publisher=publisher, source_type=source_type, version=version,
            related_algorithms=related_algorithms,
            related_vulnerability_classes=related_vulnerability_classes,
        ))
    return records


def _check_content_type(source_id: str, content_type: Any) -> None:
    if not content_type:
        return
    declared = str(content_type).split(";")[0].strip().lower()
    if declared and declared not in ALLOWED_CONTENT_TYPES:
        raise ValueError(f"{source_id}: content type {declared!r} is not allowed")


def _validate_fetch_target(url: str, *, allowed_schemes: Iterable[str],
                           allowed_hosts: Iterable[str] | None,
                           allowed_ports: Iterable[int]) -> str:
    return sources.validate_url(url, allowed_schemes=allowed_schemes,
                                allowed_hosts=allowed_hosts,
                                allowed_ports=allowed_ports)


def from_url(entry: Mapping[str, Any], *,
             transport: Transport | None = None,
             allow_test_transport: bool = False,
             max_bytes: int = DEFAULT_MAX_BYTES,
             max_redirects: int = DEFAULT_MAX_REDIRECTS,
             allowed_schemes: Iterable[str] = ("https",),
             allowed_hosts: Iterable[str] | None = None,
             allowed_ports: Iterable[int] = (443,),
             resolver: Callable[[str], Iterable[str]] | None = None
             ) -> dict[str, Any]:
    """Turn an explicitly fetched URL into a source record.

    Before each request the URL is validated (HTTPS by default, no loopback /
    private / link-local / internal hosts, no credentials, allowed port and
    host only), its host is resolved and every address is checked against
    DNS rebinding.  The :class:`Transport` receives a :class:`PinnedURL` with
    the validated ``address``; the production :class:`NetworkTransport`
    connects to that address with ``host`` kept for Host/SNI/certificate
    checks and never resolves the name again.  Redirects are followed one hop at a time,
    each hop validated and pinned before its request, with at most
    ``max_redirects`` hops.  Downloaded data is capped at ``max_bytes``, the
    content type is checked against an allowlist, and the checksum is
    verified when one was declared.
    """
    source_id = str(entry.get("source_id") or "").strip()
    url = str(entry.get("url") or "").strip()
    if not source_id:
        raise ValueError("source_id is required")
    if not url:
        raise ValueError(f"{source_id}: url is required")
    _validate_fetch_target(url, allowed_schemes=allowed_schemes,
                           allowed_hosts=allowed_hosts, allowed_ports=allowed_ports)
    if transport is None:
        raise ValueError("an explicit Transport is required: "
                         "the connector never uses the network implicitly")
    if not isinstance(transport, Transport):
        raise ValueError(
            "transport must be a connectors.Transport (NetworkTransport in "
            "production, MockTransport in tests), not a bare callable")
    transport_type = type(transport)
    if transport_type is NetworkTransport:
        pass
    elif transport_type is MockTransport:
        if not allow_test_transport:
            raise ValueError(
                "MockTransport is a test-only transport and is refused by "
                "default; pass allow_test_transport=True explicitly in tests")
    else:
        raise ValueError(
            f"unsupported transport type {transport_type.__name__}: only "
            "NetworkTransport is allowed in production (MockTransport "
            "requires allow_test_transport=True in tests); test_only "
            "attributes do not grant trust")
    current_url = url
    extra: Mapping[str, Any] = {}
    raw: Any = None
    followed: list[str] = []
    for hop_index in range(max_redirects + 1):
        pinned = resolve_and_pin(
            current_url, resolver=resolver, allowed_schemes=allowed_schemes,
            allowed_hosts=allowed_hosts, allowed_ports=allowed_ports)
        fetched = transport.fetch(pinned, max_bytes=max_bytes)
        if isinstance(fetched, Mapping):
            extra = fetched
            raw = fetched.get("content", fetched.get("body"))
        else:
            extra = {}
            raw = fetched
        status = extra.get("status")
        location = extra.get("location") or extra.get("redirect")
        if (isinstance(status, int) and status in (301, 302, 303, 307, 308)
                and location):
            if hop_index == max_redirects:
                raise ValueError(
                    f"{source_id}: too many redirects (> {max_redirects})")
            target = urljoin(current_url, str(location))
            followed.append(current_url)
            current_url = target
            raw = None
            continue
        break
    redirects = extra.get("redirects") or extra.get("history") or ()
    if isinstance(redirects, (str, bytes)):
        raise ValueError(f"{source_id}: redirect chain must be a sequence")
    redirects = list(redirects)
    if len(redirects) + len(followed) > max_redirects:
        raise ValueError(
            f"{source_id}: too many redirects ({len(redirects) + len(followed)} > {max_redirects})")
    targets: list[str] = []
    for hop in redirects:
        target = hop.get("url") if isinstance(hop, Mapping) else str(hop)
        targets.append(str(target))
    final_url = extra.get("final_url") or extra.get("url")
    if final_url and str(final_url) != current_url:
        targets.append(str(final_url))
    for target in targets:
        resolve_and_pin(
            target, resolver=resolver, allowed_schemes=allowed_schemes,
            allowed_hosts=allowed_hosts, allowed_ports=allowed_ports)
    headers = extra.get("headers") if isinstance(extra.get("headers"), Mapping) else {}
    content_type = extra.get("content_type") or headers.get("content-type") or headers.get("Content-Type")
    _check_content_type(source_id, content_type)
    declared_length = extra.get("content_length")
    if isinstance(declared_length, int) and declared_length > max_bytes:
        raise ValueError(f"{source_id}: content length {declared_length} exceeds limit {max_bytes}")
    if isinstance(raw, str):
        data = raw.encode("utf-8")
    elif isinstance(raw, (bytes, bytearray)):
        data = bytes(raw)
    else:
        raise ValueError(f"{source_id}: fetcher returned no content")
    if len(data) > max_bytes:
        raise ValueError(f"{source_id}: fetched content ({len(data)} bytes) exceeds limit {max_bytes}")
    expected = str(extra.get("checksum") or entry.get("checksum") or "")
    computed = sources.checksum(data)
    if expected and expected != computed:
        raise ValueError(f"{source_id}: checksum does not match fetched content")
    meta = dict(entry)
    if final_url and not meta.get("url"):
        meta["url"] = str(final_url)
    for key in ("title", "publisher", "source_type", "version",
                "published_at", "updated_at", "retrieved_at"):
        if extra.get(key) and not meta.get(key):
            meta[key] = extra[key]
    return _record(meta, data, source_id)


def from_urls(entries: Iterable[Mapping[str, Any]], *,
              transport: Transport | None = None,
              **kwargs: Any) -> list[dict[str, Any]]:
    return [from_url(entry, transport=transport, **kwargs) for entry in entries]
