"""The evidence hook: every HTTP exchange a role takes part in, as it was on the wire.

A VTN or VEN object given an ``evidence`` listener calls it once per exchange with an :class:`Exchange`: requests it
received and answered (``inbound``) and requests it made (``outbound``: a VEN's calls to the VTN, a VTN's webhook
deliveries and callback challenges). Bodies are the raw bytes, before any interpretation, so a recorder sees what a
non-conforming peer really sent. ``problems`` lists what validation found; in lenient mode that list is the only
trace of an invalid message that was nevertheless accepted.

An exchange carries credentials as sent (``Authorization`` headers, the ``client_secret`` in a token request);
whoever keeps evidence is responsible for protecting it. Nothing is assembled when no listener is registered.
"""
from __future__ import annotations

import hashlib
import inspect
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Mapping, Optional, Union

__all__ = ['EvidenceListener', 'Exchange', 'HEADERS_OF_INTEREST', 'TlsFacts', 'emit', 'pick_headers', 'tls_facts']

_log = logging.getLogger(__name__)

#: The headers copied into an exchange (matched case-insensitively, recorded under these spellings).
HEADERS_OF_INTEREST = ('Authorization', 'Content-Type', 'Content-Length', 'Content-Encoding', 'Accept',
                       'Accept-Encoding', 'User-Agent', 'Host', 'WWW-Authenticate', 'Location', 'Retry-After')


@dataclass
class TlsFacts:
    """What is known about the TLS session an exchange travelled on.

    :ivar version: the protocol version (``TLSv1.3``).
    :ivar cipher: the cipher suite name.
    :ivar peer_certificate_sha256: hex SHA-256 fingerprint of the certificate the peer presented (in its binary encoding), or
        ``None`` when it presented none (a client without a certificate) or it is not available.
    """
    version: Optional[str] = None
    cipher: Optional[str] = None
    peer_certificate_sha256: Optional[str] = None


@dataclass
class Exchange:
    """One HTTP request and its response.

    :ivar role: the role of the object reporting it, ``vtn`` or ``ven``.
    :ivar direction: ``inbound`` (the object was the server) or ``outbound`` (the object was the client).
    :ivar method: the HTTP method.
    :ivar url: the full request URL as far as the reporting side knows it.
    :ivar path: the request path, as sent.
    :ivar query: the raw query string (no leading ``?``; empty when there was none).
    :ivar status: the response status, or ``None`` when an outbound request got no response.
    :ivar request_headers: the request's headers of interest.
    :ivar response_headers: the response's headers of interest.
    :ivar request_body: the request body as raw bytes.
    :ivar response_body: the response body as raw bytes.
    :ivar client_id: the authenticated client concerned, if any. Inbound to a VTN: resolved from the bearer token
        (or named in the token request). Outbound from a VEN: the client ID it is configured with. Outbound from a
        VTN: the client whose subscription the notification or challenge belongs to.
    :ivar peer: the other side's address, ``host:port``.
    :ivar tls: the TLS facts, or ``None`` over plain HTTP.
    :ivar started: when the request was received (inbound) or sent (outbound), UTC.
    :ivar finished: when the response was complete, UTC.
    :ivar operation: the OpenAPI ``operationId`` the request resolved to (inbound to a VTN), a short name for other
        exchanges (``webhookNotification``, ``webhookChallenge``), or ``None``.
    :ivar problems: validation problems found in the request (inbound) or the response (outbound), one line each.
    :ivar error: why an outbound request got no response (connection refused, timeout, TLS failure), else ``None``.
    """
    role: str
    direction: str
    method: str
    url: str
    path: str
    query: str = ''
    status: Optional[int] = None
    request_headers: dict[str, str] = field(default_factory=dict)
    response_headers: dict[str, str] = field(default_factory=dict)
    request_body: bytes = b''
    response_body: bytes = b''
    client_id: Optional[str] = None
    peer: Optional[str] = None
    tls: Optional[TlsFacts] = None
    started: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    finished: Optional[datetime] = None
    operation: Optional[str] = None
    problems: list[str] = field(default_factory=list)
    error: Optional[str] = None

    def as_dict(self) -> dict[str, Any]:
        """A JSON-serialisable envelope: bodies as hex (``request_body_hex``, ``response_body_hex``) and, when they
        are valid UTF-8, also as text (``request_body_text``, ``response_body_text``); times as ISO 8601."""
        def text(body: bytes) -> Optional[str]:
            try:
                return body.decode('utf8')
            except UnicodeDecodeError:
                return None
        return {
            'role': self.role, 'direction': self.direction, 'method': self.method, 'url': self.url,
            'path': self.path, 'query': self.query, 'status': self.status,
            'request_headers': dict(self.request_headers), 'response_headers': dict(self.response_headers),
            'request_body_hex': self.request_body.hex(), 'request_body_text': text(self.request_body),
            'response_body_hex': self.response_body.hex(), 'response_body_text': text(self.response_body),
            'client_id': self.client_id, 'peer': self.peer,
            'tls': None if self.tls is None else {'version': self.tls.version, 'cipher': self.tls.cipher,
                                                  'peer_certificate_sha256': self.tls.peer_certificate_sha256},
            'started': self.started.isoformat(), 'finished': self.finished.isoformat() if self.finished else None,
            'operation': self.operation, 'problems': list(self.problems), 'error': self.error,
        }


#: An evidence listener: a function or coroutine function taking the :class:`Exchange`.
EvidenceListener = Callable[[Exchange], Union[None, Awaitable[None]]]


def pick_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """The headers of interest present in ``headers`` (any mapping with case-insensitive or exact-case keys)."""
    lowered = {str(name).lower(): str(value) for name, value in headers.items()}
    return {name: lowered[name.lower()] for name in HEADERS_OF_INTEREST if name.lower() in lowered}


def tls_facts(transport: Any) -> Optional[TlsFacts]:
    """The TLS facts of an asyncio transport, or ``None`` when it is not a TLS connection."""
    ssl_object = transport.get_extra_info('ssl_object') if transport is not None else None
    if ssl_object is None:
        return None
    facts = TlsFacts(version=ssl_object.version())
    cipher = ssl_object.cipher()
    facts.cipher = cipher[0] if cipher else None
    try:
        certificate = ssl_object.getpeercert(binary_form=True)
    except ValueError:          # handshake not complete
        certificate = None
    if certificate:
        facts.peer_certificate_sha256 = hashlib.sha256(certificate).hexdigest()
    return facts


def peer_address(transport: Any) -> Optional[str]:
    """``host:port`` of the other end of an asyncio transport."""
    peer = transport.get_extra_info('peername') if transport is not None else None
    if isinstance(peer, (tuple, list)) and len(peer) >= 2:
        return f'{peer[0]}:{peer[1]}'
    return str(peer) if peer else None


async def emit(listener: Optional[EvidenceListener], exchange: Exchange) -> None:
    """Hand an exchange to the listener. A listener that raises is logged and otherwise ignored: recording evidence
    never changes the outcome of the exchange it records."""
    if listener is None:
        return
    if exchange.finished is None:
        exchange.finished = datetime.now(timezone.utc)
    try:
        result = listener(exchange)
        if inspect.isawaitable(result):
            await result
    except Exception as e:
        _log.warning(f'Evidence listener failed on {exchange.method} {exchange.path}: {e}')
