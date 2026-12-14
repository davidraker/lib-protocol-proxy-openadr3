"""Webhook notifications of the VTN role and the targeting rules they share with response filtering.

A subscription names object types, operations and a ``callbackUrl``; when a matching operation happens the VTN posts
a ``notification`` object to the URL (Definition, "Subscriptions"). Delivery never blocks the operation that caused
it: notifications are queued per callback URL, sent in order, retried with growing delays and dropped when the
retries are used up (Definition, "Webhooks", "Error handling and backing off"). Before a subscription is accepted the
callback URL is challenged with ``GET <callbackUrl>?echo=<random>`` and must answer 200 with the value in its body
(Definition, "Webhooks").

:class:`TargetView` implements "program and event objects - targeting" of the Definition for both the search
responses and the decision whether a subscriber is notified.
"""
from __future__ import annotations

import asyncio
import json
import logging
import secrets
from dataclasses import dataclass
from typing import Any, Optional, Sequence
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import aiohttp

from ._http import SslOption, TransportError, new_session, send
from .evidence import EvidenceListener, emit

__all__ = ['TargetView', 'WebhookNotifier', 'targets_of']

_log = logging.getLogger(__name__)


def targets_of(data: Any) -> list[str]:
    """The ``targets`` of an object as a list of strings; empty when it has none or (an object stored in lenient
    mode) they are not a list."""
    targets = data.get('targets') if isinstance(data, dict) else data
    return [target for target in targets if isinstance(target, str)] if isinstance(targets, (list, tuple)) else []


@dataclass(frozen=True)
class TargetView:
    """How one reader sees objects that carry ``targets``.

    :ivar restricted: true for a VEN client, to which object privacy applies; false for BL, which reads everything.
    :ivar granted: the targets BL granted the client through its ven and resource objects.
    :ivar requested: the ``targets`` query parameter (or a subscription's ``targets``); ``None`` when not given.

    For a VEN the Definition has the VTN "perform a logical AND of the targets in the request and of the ven object
    and associated resource objects, and use the resulting set to perform target matching on the object". As the User
    Guide's "Dynamic Targeting" example shows, a VEN that names no targets is matched on everything it was granted.
    So, for a restricted reader:

    * without requested targets, an object is admitted when it has no targets or shares one with the granted set;
    * with requested targets, the effective set is requested AND granted; nothing is admitted when it is empty, else
      objects that carry every effective target ("results must match every filter term").

    For an unrestricted reader requested targets are a plain filter: the object must carry all of them.

    Target hiding ("a VTN will only include requested targets in a response") is :meth:`shown`: a restricted reader
    sees, of a program's or event's targets, only those in its effective set.
    """
    restricted: bool
    granted: frozenset[str] = frozenset()
    requested: Optional[tuple[str, ...]] = None

    def effective(self) -> Optional[frozenset[str]]:
        """The targets used for matching; ``None`` when an unrestricted reader asked for none."""
        if self.requested is None:
            return self.granted if self.restricted else None
        requested = frozenset(self.requested)
        return requested & self.granted if self.restricted else requested

    def admits(self, targets: Any) -> bool:
        """Whether an object carrying ``targets`` (its ``targets`` property, whatever it holds) is admitted."""
        carried = set(targets_of(targets))
        effective = self.effective()
        if self.requested is None:
            return not self.restricted or not carried or bool(carried & effective)
        return bool(effective) and effective <= carried

    def shown(self, data: dict[str, Any]) -> dict[str, Any]:
        """``data`` with the targets this reader may not learn removed (a copy when anything changes)."""
        if not self.restricted or not targets_of(data):
            return data
        effective = self.effective()
        return {**data, 'targets': [target for target in targets_of(data) if target in effective]}


def _with_echo(url: str, value: str) -> str:
    parts = urlsplit(url)
    query = parse_qsl(parts.query, keep_blank_values=True) + [('echo', value)]
    return urlunsplit(parts._replace(query=urlencode(query)))


class WebhookNotifier:
    """Sends notifications to callback URLs for one VTN.

    :param evidence: the VTN's evidence listener; every delivery attempt and challenge is reported as an outbound
        exchange (``operation`` ``webhookNotification`` or ``webhookChallenge``).
    :param ssl_option: how callback URLs are verified: an ``ssl.SSLContext``, ``False`` to skip verification, or
        ``None`` for the system's default.
    :param timeout: seconds allowed per request (the Definition recommends between 10 and 30).
    :param retry_delays: the wait before each further attempt; a notification is dropped after the last.
    :param broken_after: consecutive dropped notifications after which a callback URL is considered broken: it is
        then tried once per notification, without retries, until a delivery succeeds.
    """

    def __init__(self, *, evidence: Optional[EvidenceListener] = None, ssl_option: SslOption = None,
                 timeout: float = 10.0, retry_delays: Sequence[float] = (1.0, 2.0, 4.0, 8.0), broken_after: int = 3):
        self.evidence = evidence
        self.ssl_option = ssl_option
        self.timeout = timeout
        self.retry_delays = tuple(retry_delays)
        self.broken_after = broken_after
        self.broken: set[str] = set()
        self.delivered = 0
        self.dropped = 0
        self._failures: dict[str, int] = {}
        self._queues: dict[str, asyncio.Queue] = {}
        self._workers: dict[str, asyncio.Task] = {}
        self._session: Optional[aiohttp.ClientSession] = None
        self._stopping = False

    async def start(self) -> None:
        self._stopping = False
        if self._session is None:
            self._session = new_session()

    async def stop(self) -> None:
        """Cancel what is queued and close the HTTP session."""
        self._stopping = True
        workers = list(self._workers.values())
        for worker in workers:
            worker.cancel()
        await asyncio.gather(*workers, return_exceptions=True)
        self._workers.clear()
        self._queues.clear()
        if self._session is not None:
            await self._session.close()
            self._session = None

    async def drain(self) -> None:
        """Wait until every queued notification has been delivered or dropped."""
        while self._workers:
            await asyncio.gather(*list(self._workers.values()), return_exceptions=True)

    async def challenge(self, url: str, client_id: Optional[str] = None) -> Optional[str]:
        """Verify that a callback URL is active and belongs to the requester (Definition, "Webhooks"): ``GET`` it
        with a random ``echo`` query parameter and expect 200 with that value in the body. Returns ``None`` when the
        URL passed, else why it did not."""
        if self._session is None:
            await self.start()
        value = secrets.token_urlsafe(16)
        try:
            status, _, body, exchange = await send(
                self._session, 'GET', _with_echo(url, value), role='vtn', evidence=self.evidence,
                client_id=client_id, operation='webhookChallenge', timeout=self.timeout, ssl_option=self.ssl_option)
        except TransportError as e:
            return str(e)
        problem = None
        if status != 200:
            problem = f'the callback URL answered the echo challenge with status {status}, not 200'
        elif value not in body.decode('utf8', errors='replace'):
            problem = 'the callback URL did not return the echo value in its response body'
        if exchange is not None:
            if problem:
                exchange.problems.append(problem)
            await emit(self.evidence, exchange)
        return problem

    def enqueue(self, url: str, bearer_token: Optional[str], notification: dict[str, Any],
                client_id: Optional[str] = None) -> None:
        """Queue a notification for a callback URL and return at once. ``client_id`` is the subscriber, recorded
        in the evidence of the delivery."""
        if self._stopping:
            return
        queue = self._queues.setdefault(url, asyncio.Queue())
        queue.put_nowait((bearer_token, json.dumps(notification).encode('utf8'), client_id))
        if url not in self._workers:
            self._workers[url] = asyncio.get_running_loop().create_task(self._deliver_all(url, queue))

    async def _deliver_all(self, url: str, queue: asyncio.Queue) -> None:
        try:
            if self._session is None:
                await self.start()
            while not queue.empty():
                bearer_token, body, client_id = queue.get_nowait()
                if await self._deliver(url, bearer_token, body, client_id):
                    self.delivered += 1
                    self._failures.pop(url, None)
                    self.broken.discard(url)
                else:
                    self.dropped += 1
                    self._failures[url] = self._failures.get(url, 0) + 1
                    if self._failures[url] >= self.broken_after and url not in self.broken:
                        self.broken.add(url)
                        _log.warning(f'Callback URL {url} is not accepting notifications; it is now tried once per'
                                     f' notification until it answers.')
        finally:
            if self._workers.get(url) is asyncio.current_task():
                del self._workers[url]
                if queue.empty():
                    self._queues.pop(url, None)

    async def _deliver(self, url: str, bearer_token: Optional[str], body: bytes, client_id: Optional[str]) -> bool:
        headers = {'Content-Type': 'application/json'}
        if bearer_token:
            headers['Authorization'] = f'Bearer {bearer_token}'
        delays = () if url in self.broken else self.retry_delays
        for attempt in range(len(delays) + 1):
            try:
                status, _, _, exchange = await send(
                    self._session, 'POST', url, role='vtn', headers=headers, body=body, evidence=self.evidence,
                    client_id=client_id, operation='webhookNotification', timeout=self.timeout, ssl_option=self.ssl_option)
                if exchange is not None:
                    if not 200 <= status < 300:
                        exchange.problems.append(f'the callback URL answered the notification with status {status}')
                    await emit(self.evidence, exchange)
                if 200 <= status < 300:
                    return True
                reason = f'status {status}'
            except TransportError as e:
                reason = str(e)
            if attempt < len(delays):
                _log.debug(f'Notification to {url} failed ({reason}); retrying in {delays[attempt]} s.')
                await asyncio.sleep(delays[attempt])
        _log.warning(f'Dropped a notification to {url} after {len(delays) + 1} attempt(s): {reason}')
        return False
