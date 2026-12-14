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
               operation: Optional[str] = None, timeout: float = 30.0, ssl_option: SslOption = None,
               tls_cache: Optional[dict[str, Any]] = None) -> tuple[int, Mapping[str, str], bytes, Optional[Exchange]]:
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
                transport = response.connection.transport if response.connection is not None else None
                facts: Optional[TlsFacts] = tls_facts(transport)
                peer = peer_address(transport)
                if tls_cache is not None:       # a kept-alive connection may already be released: reuse its facts
                    if transport is not None:
                        tls_cache[parts.netloc] = (facts, peer)
                    else:
                        facts, peer = tls_cache.get(parts.netloc, (None, None))
                exchange.tls, exchange.peer = facts, peer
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
