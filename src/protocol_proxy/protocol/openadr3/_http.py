"""Outbound HTTP for both roles: one request, read whole, reported to the evidence listener."""
from __future__ import annotations

import asyncio
import ssl
from datetime import datetime, timezone
from typing import Any, Mapping, Optional, Union
from urllib.parse import urlsplit

import aiohttp

from .evidence import EvidenceListener, Exchange, TlsFacts, emit, peer_address, pick_headers, tls_facts

SslOption = Union[ssl.SSLContext, bool, None]


class _RecordingConnector(aiohttp.TCPConnector):
    """A connector that notes the peer address and TLS facts of the connection each request is given. A response
    that is complete when its headers arrive has already released its connection, so the facts cannot be read from
    the response afterwards."""

    def __init__(self, *args: Any, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self.facts: dict[tuple[Optional[str], Optional[int]], tuple[Optional[TlsFacts], Optional[str]]] = {}

    async def connect(self, req, traces, timeout):
        connection = await super().connect(req, traces, timeout)
        try:
            self.facts[(req.url.host, req.url.port)] = (tls_facts(connection.transport),
                                                        peer_address(connection.transport))
        except Exception:       # evidence is best effort; the request itself must go on
            pass
        return connection


def new_session() -> aiohttp.ClientSession:
    """A client session whose connections report their TLS facts to :func:`send`."""
    return aiohttp.ClientSession(connector=_RecordingConnector())


class TransportError(Exception):
    """An outbound request got no HTTP response (refused, timed out, TLS failure...)."""


def client_ssl(ca_path: Optional[str] = None, verify: bool = True, cert_path: Optional[str] = None,
               key_path: Optional[str] = None) -> SslOption:
    """The ``ssl`` argument for outbound requests: TLS 1.2 or later (Definition, "HTTPS/TLS"), verified against
    ``ca_path`` or the system store unless ``verify`` is false, presenting a client certificate when one is given."""
    if not verify and not cert_path:
        return False
    context = ssl.create_default_context(cafile=ca_path)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    if cert_path:
        context.load_cert_chain(cert_path, key_path)
    return context


async def send(session: aiohttp.ClientSession, method: str, url: str, *, role: str,
               headers: Optional[Mapping[str, str]] = None, body: Optional[bytes] = None,
               evidence: Optional[EvidenceListener] = None, client_id: Optional[str] = None,
               operation: Optional[str] = None, timeout: float = 30.0, ssl_option: SslOption = None) -> tuple[int, Mapping[str, str], bytes, Optional[Exchange]]:
    """Make one request without following redirects and return ``(status, headers, body, exchange)``.

    The exchange (``None`` when there is no listener) has not been emitted yet: the caller adds the problems it finds
    in the response and then awaits :func:`evidence.emit`. A request that gets no response is emitted here, with
    ``error`` set, before :class:`TransportError` is raised.
    """
    parts = urlsplit(url)
    exchange = None
    if evidence is not None:
        exchange = Exchange(role=role, direction='outbound', method=method, url=url, path=parts.path or '/',
                            query=parts.query, request_headers=pick_headers(headers or {}),
                            request_body=body or b'', client_id=client_id, operation=operation,
                            started=datetime.now(timezone.utc))
    kwargs: dict[str, Any] = {}
    if parts.scheme == 'https' and ssl_option is not None:
        kwargs['ssl'] = ssl_option
    try:
        async with session.request(method, url, headers=headers, data=body, allow_redirects=False,
                                   timeout=aiohttp.ClientTimeout(total=timeout), **kwargs) as response:
            if exchange is not None:
                noted = getattr(session.connector, 'facts', None)
                if noted is not None:
                    exchange.tls, exchange.peer = noted.get((response.url.host, response.url.port), (None, None))
                elif response.connection is not None:
                    exchange.tls = tls_facts(response.connection.transport)
                    exchange.peer = peer_address(response.connection.transport)
            content = await response.read()
            if exchange is not None:
                exchange.status = response.status
                exchange.response_headers = pick_headers(response.headers)
                exchange.response_body = content
                exchange.finished = datetime.now(timezone.utc)
            return response.status, response.headers, content, exchange
    except (aiohttp.ClientError, asyncio.TimeoutError, ssl.SSLError, OSError) as e:
        detail = f'{type(e).__name__}: {e}' if str(e) else type(e).__name__
        if exchange is not None:
            exchange.error = detail
            await emit(evidence, exchange)
        raise TransportError(f'{method} {url} failed: {detail}') from e
