"""The VTN role: an OpenADR 3.1.0 resource server.

A :class:`VTN` binds its own listener, terminates TLS, authenticates clients (OAuth 2 client credentials through
``/auth/token``), and serves every path of the OpenAPI definition from a :class:`~.store.Store`. The business logic
of the embedding application is not a network client: it creates programs and events, reads reports and vens and
registers clients through the methods of the object, which go through the same store, rules and notifications as a
request over HTTP. BL clients over HTTP are served too, with the scopes the definition gives them.

What the specification leaves to the implementation, and how it is settled here:

* **Roles.** A client is registered as ``bl`` or ``ven``. Object privacy (Definition, "Object Privacy") restricts
  ``ven`` clients; ``bl`` clients read everything. The role also selects the request schema of ven and resource
  writes (``BlVenRequest``/``VenVenRequest``).
* **Privacy on single objects.** A VEN asking for, updating or deleting an object it may not see gets 404, the same
  answer as for an object that does not exist.
* **References.** An event's ``programID``, a report's ``eventID`` and a subscription's ``programID`` must name
  existing objects (409, the definition's "violation of a foreign key constraint"); a resource's ``venID`` must name
  a ven the client may see (404). ``programName``, ``venName`` and a ven's ``resourceName`` are unique (409).
* **Deletion.** Deleting a ven deletes its resources. Deleting a program leaves its events.
* **Pagination.** Without ``limit`` everything after ``skip`` is returned.
* **MQTT.** Only the webhook notifier is offered: ``/notifiers`` says so and the MQTT topic paths answer 404.

Strict and lenient modes are described on :class:`VTN`.
"""
from __future__ import annotations

import base64
import inspect
import json
import logging
import re
import ssl
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Iterable, Mapping, Optional, Union
from urllib.parse import parse_qs, unquote

import asyncio
from aiohttp import web

from . import models
from ._http import SslOption
from .auth import Authenticator, Client, SCOPES, has_scope
from .evidence import EvidenceListener, Exchange, emit, peer_address, pick_headers, tls_facts
from .models import METADATA_FIELDS, format_datetime, validate
from .notifications import TargetView, WebhookNotifier, targets_of
from .store import MemoryStore, OBJECT_KINDS, Record, Store
from .timing import event_is_active

__all__ = ['Change', 'OPERATIONS', 'Rejected', 'VTN']

_log = logging.getLogger(__name__)

#: Every operation of the OpenAPI definition: ``(method, path, operationId, required scope)``. The scope is the one
#: the YAML names under ``oAuth2ClientCredentials``; ``None`` marks the two ``/auth`` operations, which need none.
OPERATIONS: tuple[tuple[str, str, str, Optional[str]], ...] = (
    ('GET', '/programs', 'searchAllPrograms', 'read_targets'),
    ('POST', '/programs', 'createProgram', 'write_programs'),
    ('GET', '/programs/{programID}', 'searchProgramByProgramId', 'read_targets'),
    ('PUT', '/programs/{programID}', 'updateProgram', 'write_programs'),
    ('DELETE', '/programs/{programID}', 'deleteProgram', 'write_programs'),
    ('GET', '/reports', 'searchAllReports', 'read_ven_objects'),
    ('POST', '/reports', 'createReport', 'write_reports'),
    ('GET', '/reports/{reportID}', 'searchReportsByReportID', 'read_ven_objects'),
    ('PUT', '/reports/{reportID}', 'updateReport', 'write_reports'),
    ('DELETE', '/reports/{reportID}', 'deleteReport', 'write_reports'),
    ('GET', '/events', 'searchAllEvents', 'read_targets'),
    ('POST', '/events', 'createEvent', 'write_events'),
    ('GET', '/events/{eventID}', 'searchEventsByID', 'read_targets'),
    ('PUT', '/events/{eventID}', 'updateEvent', 'write_events'),
    ('DELETE', '/events/{eventID}', 'deleteEvent', 'write_events'),
    ('GET', '/subscriptions', 'searchSubscriptions', 'read_ven_objects'),
    ('POST', '/subscriptions', 'createSubscription', 'write_subscriptions'),
    ('GET', '/subscriptions/{subscriptionID}', 'searchSubscriptionByID', 'read_ven_objects'),
    ('PUT', '/subscriptions/{subscriptionID}', 'updateSubscription', 'write_subscriptions'),
    ('DELETE', '/subscriptions/{subscriptionID}', 'deleteSubscription', 'write_subscriptions'),
    ('GET', '/vens', 'searchVens', 'read_ven_objects'),
    ('POST', '/vens', 'createVen', 'write_vens'),
    ('GET', '/vens/{venID}', 'searchVenByID', 'read_ven_objects'),
    ('PUT', '/vens/{venID}', 'updateVen', 'write_vens'),
    ('DELETE', '/vens/{venID}', 'deleteVen', 'write_vens'),
    ('GET', '/resources', 'searchVenResources', 'read_ven_objects'),
    ('POST', '/resources', 'createResource', 'write_vens'),
    ('GET', '/resources/{resourceID}', 'searchVenResourceByID', 'read_ven_objects'),
    ('PUT', '/resources/{resourceID}', 'updateVenResource', 'write_vens'),
    ('DELETE', '/resources/{resourceID}', 'deleteVenResource', 'write_vens'),
    ('GET', '/auth/server', 'getAuthServerInfo', None),
    ('POST', '/auth/token', 'fetchToken', None),
    ('GET', '/notifiers', 'listAllNotifiers', 'read_all'),
    ('GET', '/notifiers/mqtt/topics/programs', 'listAllMqttNotifierTopicsPrograms', 'read_all'),
    ('GET', '/notifiers/mqtt/topics/programs/{programID}', 'listAllMqttNotifierTopicsProgram', 'read_all'),
    ('GET', '/notifiers/mqtt/topics/events', 'listAllMqttNotifierTopicsEvents', 'read_bl'),
    ('GET', '/notifiers/mqtt/topics/programs/{programID}/events', 'listAllMqttNotifierTopicsProgramEvents',
     'read_all'),
    ('GET', '/notifiers/mqtt/topics/reports', 'listAllMqttNotifierTopicsReports', 'read_bl'),
    ('GET', '/notifiers/mqtt/topics/subscriptions', 'listAllMqttNotifierTopicsSubscriptions', 'read_bl'),
    ('GET', '/notifiers/mqtt/topics/vens', 'listAllMqttNotifierTopicsVens', 'read_bl'),
    ('GET', '/notifiers/mqtt/topics/vens/{venID}', 'listAllMqttNotifierTopicsVen', 'read_ven_objects'),
    ('GET', '/notifiers/mqtt/topics/resources', 'listAllMqttNotifierTopicsResources', 'read_bl'),
    ('GET', '/notifiers/mqtt/topics/vens/{venID}/events', 'listAllMqttNotifierTopicsVenEvents', 'read_ven_objects'),
    ('GET', '/notifiers/mqtt/topics/vens/{venID}/programs', 'listAllMqttNotifierTopicsVenPrograms',
     'read_ven_objects'),
    ('GET', '/notifiers/mqtt/topics/vens/{venID}/resources', 'listAllMqttNotifierTopicsVenResources',
     'read_ven_objects'),
)

_TITLES = {400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 405: 'Method Not Allowed',
           409: 'Conflict', 500: 'Internal Server Error', 501: 'Not Implemented'}
_REQUEST_MODELS = {'program': models.ProgramRequest, 'event': models.EventRequest, 'report': models.ReportRequest,
                   'subscription': models.SubscriptionRequest}
_ROLE_MODELS = {'ven': {'bl': models.BlVenRequest, 'ven': models.VenVenRequest},
                'resource': {'bl': models.BlResourceRequest, 'ven': models.VenResourceRequest}}
#: Query parameters that select on equality of a stored property, per kind.
_EQUALITY_FILTERS = {'program': (), 'event': ('programID',), 'report': ('programID', 'eventID', 'clientName'),
                     'subscription': ('programID', 'clientName'), 'ven': ('venName',),
                     'resource': ('resourceName', 'venID')}
#: The client the local API acts as: business logic with every scope.
_LOCAL = Client(client_id=None, role='bl', scopes=frozenset(SCOPES))


class Rejected(Exception):
    """A request that is refused. Over HTTP it becomes a ``problem`` response with ``status``; the local API raises
    it to the caller.

    :ivar status: the HTTP status.
    :ivar detail: the explanation, used as the problem's ``detail``.
    :ivar problems: the individual validation problems, when the refusal is about the content of the request.
    """

    def __init__(self, status: int, detail: str, problems: Optional[list[str]] = None):
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.problems = list(problems or [])


@dataclass
class Change:
    """Something was created, updated or deleted; given to the listeners added with :meth:`VTN.add_listener`.

    :ivar kind: ``program``, ``event``, ``report``, ``subscription``, ``ven`` or ``resource``.
    :ivar operation: ``CREATE``, ``UPDATE`` or ``DELETE``.
    :ivar data: the object as stored (for a delete: as it was).
    :ivar previous: the object before an update, else ``None``.
    :ivar client_id: the client that made the request; ``None`` for the local API.
    :ivar source: ``http`` or ``local``.
    :ivar raw: the request body as received (``None`` for deletes and the local API).
    :ivar problems: validation problems of an object stored in lenient mode.
    """
    kind: str
    operation: str
    data: dict[str, Any]
    previous: Optional[dict[str, Any]] = None
    client_id: Optional[str] = None
    source: str = 'http'
    raw: Optional[dict[str, Any]] = None
    problems: list[str] = field(default_factory=list)


@dataclass
class _Call:
    """The state of one inbound request while it is handled."""
    operation: Optional[str] = None
    client: Optional[Client] = None
    client_id: Optional[str] = None
    problems: list[str] = field(default_factory=list)


Decision = Callable[..., Union[bool, str, None, Awaitable[Union[bool, str, None]]]]
ChangeListener = Callable[[Change], Union[None, Awaitable[None]]]


def _compile(path: str) -> re.Pattern:
    return re.compile('^' + re.sub(r'\{(\w+)\}', r'(?P<\1>[^/]+)', path) + '$')


_ROUTES = [(method, _compile(path), operation, scope) for method, path, operation, scope in OPERATIONS]


class VTN:
    """An OpenADR 3.1.0 VTN on one listener.

    :param host: the address to bind.
    :param port: the port to bind; 0 picks a free one (see :attr:`bound_port` after :meth:`start`).
    :param base_path: a prefix for every path (``/openadr3/3.1.0``); empty by default.
    :param store: where everything is kept; a :class:`~.store.MemoryStore` when omitted.
    :param mode: ``strict`` or ``lenient`` (below). May be changed while running.
    :param ssl_context: the server-side TLS context. Alternatively give ``cert_path`` and ``key_path`` (and
        ``ca_path`` to verify client certificates: ``client_auth`` ``optional`` or ``required``). The Definition
        ("HTTPS/TLS") requires HTTPS with TLS 1.2 or later, so starting without TLS material is an error unless
        ``allow_plain_http`` is true, which is meant for tests.
    :param public_url: the URL clients reach this VTN at (scheme, host, port and base path), used to build the
        ``tokenURL`` of ``/auth/server``; derived from each request's ``Host`` header when omitted.
    :param token_url: the token endpoint of an external authorization service. ``/auth/server`` then returns it and
        ``/auth/token`` answers 501, as the Definition ("Token endpoint discovery") allows.
    :param token_lifetime: seconds a bearer token is valid.
    :param anonymous_scopes: when given, a request without an ``Authorization`` header is served as a VEN with these
        scopes and no client ID (the Definition's "Non-Authenticating VTNs"). ``None`` requires a token.
    :param scope_overrides: ``{operationId: scope}`` replacing the YAML's required scope for an operation.
    :param evidence: a listener given every HTTP exchange (see :mod:`.evidence`).
    :param accept_object: a decision, ``(kind, operation, client_id, data) -> bool | str``, asked before an object
        written by a VEN client (ven, resource, report, subscription) is stored or deleted. ``False`` or a reason
        refuses the request with 403. Called in both modes; may be a coroutine function. Default: accept.
    :param allow_callback_url: a decision, ``(url) -> bool | str``, asked for each ``callbackUrl`` of a subscription;
        the place to refuse private or reserved addresses (Definition, "Webhooks"). Default: allow.
    :param allow_http_callbacks: accept ``http://`` callback URLs, which the Definition forbids. For tests.
    :param verify_callbacks: challenge callback URLs with the ``echo`` request before accepting a subscription.
    :param webhook_ssl: how callback URLs are verified when notifications are sent: an ``ssl.SSLContext``, ``False``
        to skip verification, ``None`` for the system's trust store.
    :param webhook_timeout: seconds allowed for a notification or challenge.
    :param webhook_retry_delays: waits between delivery attempts of one notification.
    :param clock: returns the current time as an aware datetime.
    :param id_factory: returns a new object ID (URL safe, at most 128 characters).

    **Strict mode** refuses what the specification says to refuse: a body that is not a JSON object or lacks
    required properties or violates the schema is answered 400 with a ``problem``; so are invalid query parameters.
    One deviation is tolerated in both modes, because the Definition ("Message validation") only requires rejecting
    bodies that lack required fields and clients commonly do it: an explicit ``null`` for an optional property that
    the schema does not mark nullable is reported as a problem and the property is taken as absent.

    **Lenient mode** exists for recording what a non-conforming client sends. The same checks run, but an invalid
    body is stored as received and answered as if accepted, and invalid query parameters are ignored. Every problem
    found is listed in the evidence exchange (``Exchange.problems``) and kept with the stored object
    (``Record.problems``, with the body in ``Record.raw``). Lenient mode does not relax anything that keeps the
    server consistent or secure: authentication and scopes, object privacy, unique names, the existence of the ven
    a resource belongs to, the callback decision, and bodies that are not JSON objects are handled as in strict mode.
    A dangling ``programID`` or ``eventID``, an ``http`` callback URL and a failed echo challenge are recorded as
    problems and let through.
    """

    def __init__(self, host: str = '0.0.0.0', port: int = 8443, *, base_path: str = '',
                 store: Optional[Store] = None, mode: str = 'strict', ssl_context: Optional[ssl.SSLContext] = None,
                 cert_path: Optional[str] = None, key_path: Optional[str] = None, ca_path: Optional[str] = None,
                 client_auth: str = 'optional', allow_plain_http: bool = False, public_url: Optional[str] = None,
                 token_url: Optional[str] = None, token_lifetime: float = 3600.0,
                 anonymous_scopes: Optional[Iterable[str]] = None,
                 scope_overrides: Optional[Mapping[str, Optional[str]]] = None,
                 evidence: Optional[EvidenceListener] = None, accept_object: Optional[Decision] = None,
                 allow_callback_url: Optional[Decision] = None, allow_http_callbacks: bool = False,
                 verify_callbacks: bool = True, webhook_ssl: SslOption = None, webhook_timeout: float = 10.0,
                 webhook_retry_delays: Iterable[float] = (1.0, 2.0, 4.0, 8.0),
                 clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
                 id_factory: Callable[[], str] = lambda: str(uuid.uuid4())):
        if mode not in ('strict', 'lenient'):
            raise ValueError(f'Unknown mode {mode!r}; expected strict or lenient.')
        if client_auth not in ('optional', 'required'):
            raise ValueError(f'Unknown client_auth {client_auth!r}; expected optional or required.')
        self.host = host
        self.port = port
        self.base_path = '/' + base_path.strip('/') if base_path.strip('/') else ''
        self.store = store if store is not None else MemoryStore()
        self.mode = mode
        self.ssl_context = ssl_context
        self.cert_path, self.key_path, self.ca_path, self.client_auth = cert_path, key_path, ca_path, client_auth
        self.allow_plain_http = allow_plain_http
        self.public_url = public_url.rstrip('/') if public_url else None
        self.token_url = token_url
        self.anonymous_scopes = frozenset(anonymous_scopes) if anonymous_scopes is not None else None
        self.scope_overrides = dict(scope_overrides or {})
        self.evidence = evidence
        self.accept_object = accept_object
        self.allow_callback_url = allow_callback_url
        self.allow_http_callbacks = allow_http_callbacks
        self.verify_callbacks = verify_callbacks
        self.clock = clock
        self.id_factory = id_factory
        self.auth = Authenticator(self.store, token_lifetime=token_lifetime, clock=lambda: self.clock().timestamp())
        self.notifier = WebhookNotifier(evidence=evidence, ssl_option=webhook_ssl, timeout=webhook_timeout,
                                        retry_delays=tuple(webhook_retry_delays))
        self.bound_port: Optional[int] = None
        self._listeners: list[ChangeListener] = []
        self._write_lock = asyncio.Lock()
        self._runner: Optional[web.AppRunner] = None
        self._tls: Optional[ssl.SSLContext] = None

    # ---- lifecycle -----------------------------------------------------------------------------------------------
    def _server_ssl(self) -> Optional[ssl.SSLContext]:
        context = self.ssl_context
        if context is None and self.cert_path:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(self.cert_path, self.key_path)
            if self.ca_path:
                context.load_verify_locations(cafile=self.ca_path)
                context.verify_mode = ssl.CERT_REQUIRED if self.client_auth == 'required' else ssl.CERT_OPTIONAL
        if context is None:
            if not self.allow_plain_http:
                raise ValueError('OpenADR 3 requires HTTPS: give ssl_context or cert_path and key_path, or pass'
                                 ' allow_plain_http=True to serve plain HTTP for testing.')
            return None
        if context.minimum_version not in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            raise ValueError('OpenADR 3 requires TLS 1.2 or later: set minimum_version on the ssl_context.')
        return context

    @property
    def scheme(self) -> str:
        return 'http' if self._tls is None else 'https'

    @property
    def url(self) -> str:
        """The base URL on the bound port, for clients on this machine (``public_url`` when one was given)."""
        if self.public_url:
            return self.public_url
        host = '127.0.0.1' if self.host in ('0.0.0.0', '') else ('[::1]' if self.host == '::' else self.host)
        return f'{self.scheme}://{host}:{self.bound_port}{self.base_path}'

    async def start(self) -> None:
        """Bind the listener and begin serving."""
        if self._runner is not None:
            return
        self._tls = self._server_ssl()
        application = web.Application(client_max_size=16 * 1024 * 1024)
        application.router.add_route('*', '/{tail:.*}', self._handle)
        runner = web.AppRunner(application, access_log=None, handle_signals=False)
        await runner.setup()
        site = web.TCPSite(runner, self.host, self.port, ssl_context=self._tls)
        try:
            await site.start()
        except OSError:
            await runner.cleanup()
            raise
        self._runner = runner
        self.bound_port = runner.addresses[0][1] if runner.addresses else self.port
        await self.notifier.start()
        _log.info(f'OpenADR 3 VTN serving {self.scheme} on {self.host}:{self.bound_port}{self.base_path}'
                  f' ({self.mode} mode).')

    async def stop(self) -> None:
        """Stop serving, drop queued notifications and close the store."""
        runner, self._runner = self._runner, None
        if runner is not None:
            await runner.cleanup()
        await self.notifier.stop()
        await self.store.close()

    # ---- local API -----------------------------------------------------------------------------------------------
    def add_listener(self, listener: ChangeListener) -> None:
        """Have ``listener`` called (awaited, if a coroutine function) with a :class:`Change` after every create,
        update and delete, whether it came over HTTP or through the local API."""
        self._listeners.append(listener)

    def remove_listener(self, listener: ChangeListener) -> None:
        if listener in self._listeners:
            self._listeners.remove(listener)

    async def register_client(self, client_id: str, client_secret: str, role: str = 'ven',
                              scopes: Optional[Iterable[str]] = None) -> Client:
        """Provision a client (the Definition's out-of-band step). ``role`` is ``ven`` or ``bl``; ``scopes``
        defaults to the role's. Registering an existing client ID replaces its secret, role and scopes."""
        return await self.auth.register_client(client_id, client_secret, role, scopes)

    async def remove_client(self, client_id: str) -> bool:
        """Forget a client and its tokens. Its objects stay."""
        return await self.auth.remove_client(client_id)

    async def clients(self) -> list[dict[str, Any]]:
        """The registered clients: ``clientID``, ``role`` and ``scopes`` of each."""
        return [{name: record.data.get(name) for name in ('clientID', 'role', 'scopes')}
                for record in await self.store.list('client')]

    async def create(self, kind: str, data: Mapping[str, Any] | models.Model, *, validate: bool = True) -> dict:
        """Create an object as business logic and return it as stored. ``kind`` is ``program``, ``event``, ``ven``,
        ``resource``, ``report`` or ``subscription``; vens and resources take the ``BlVenRequest`` and
        ``BlResourceRequest`` forms (``objectType`` may be omitted). Raises :class:`Rejected` when the request would
        be refused over HTTP in strict mode; ``validate=False`` stores it regardless of schema problems, which is
        how a test tool serves deliberately malformed objects."""
        return (await self._write(kind, None, self._as_json(data), _LOCAL, lenient=not validate, source='local')).data

    async def update(self, kind: str, object_id: str, data: Mapping[str, Any] | models.Model, *,
                     validate: bool = True) -> dict:
        """Replace an object's content (the semantics of PUT) and return it as stored."""
        return (await self._write(kind, object_id, self._as_json(data), _LOCAL, lenient=not validate,
                                  source='local')).data

    async def delete(self, kind: str, object_id: str) -> dict:
        """Delete an object and return it as it was. Raises :class:`Rejected` (404) when there is none."""
        return (await self._delete(kind, object_id, _LOCAL, source='local')).data

    async def get(self, kind: str, object_id: str) -> Optional[dict]:
        """The object as stored, or ``None``."""
        record = await self.store.get(self._kind(kind), object_id)
        return record.data if record is not None else None

    async def get_record(self, kind: str, object_id: str) -> Optional[Record]:
        """The stored record, with the body as received and its validation problems."""
        return await self.store.get(self._kind(kind), object_id)

    async def list(self, kind: str, **where: Any) -> list[dict]:
        """Every object of the kind whose top-level properties equal ``where``, oldest first."""
        return [record.data for record in await self.store.list(self._kind(kind), where or None)]

    async def create_program(self, data: Mapping[str, Any] | models.Model, **options: Any) -> dict:
        return await self.create('program', data, **options)

    async def update_program(self, program_id: str, data: Mapping[str, Any] | models.Model, **options: Any) -> dict:
        return await self.update('program', program_id, data, **options)

    async def delete_program(self, program_id: str) -> dict:
        return await self.delete('program', program_id)

    async def create_event(self, data: Mapping[str, Any] | models.Model, **options: Any) -> dict:
        return await self.create('event', data, **options)

    async def update_event(self, event_id: str, data: Mapping[str, Any] | models.Model, **options: Any) -> dict:
        return await self.update('event', event_id, data, **options)

    async def delete_event(self, event_id: str) -> dict:
        return await self.delete('event', event_id)

    async def programs(self, **where: Any) -> list[dict]:
        return await self.list('program', **where)

    async def events(self, **where: Any) -> list[dict]:
        return await self.list('event', **where)

    async def reports(self, **where: Any) -> list[dict]:
        return await self.list('report', **where)

    async def vens(self, **where: Any) -> list[dict]:
        return await self.list('ven', **where)

    async def resources(self, **where: Any) -> list[dict]:
        return await self.list('resource', **where)

    async def subscriptions(self, **where: Any) -> list[dict]:
        return await self.list('subscription', **where)

    @staticmethod
    def _kind(kind: str) -> str:
        if kind not in OBJECT_KINDS:
            raise ValueError(f'Unknown kind {kind!r}; expected one of {", ".join(OBJECT_KINDS)}.')
        return kind

    @staticmethod
    def _as_json(data: Mapping[str, Any] | models.Model) -> dict[str, Any]:
        return data.to_json() if isinstance(data, models.Model) else dict(data)

    # ---- the rules every write goes through ----------------------------------------------------------------------
    async def _decide(self, decision: Optional[Decision], *arguments: Any) -> Optional[str]:
        """Ask a decision callback; ``None`` when it agrees, else the reason it gave."""
        if decision is None:
            return None
        answer = decision(*arguments)
        if inspect.isawaitable(answer):
            answer = await answer
        if answer is True or answer is None:
            return None
        return answer if isinstance(answer, str) and answer else 'refused'

    def _owned(self, kind: str, record: Record, client: Client) -> bool:
        """Whether a client may address a ven, resource, report or subscription (Definition, "VEN created object
        privacy": only objects whose ``clientID`` matches the requester's)."""
        return client.is_bl or (client.client_id is not None and record.data.get('clientID') == client.client_id)

    async def _target_view(self, client: Client, requested: Optional[Iterable[str]] = None) -> TargetView:
        """The targets granted to a client through its ven objects and their resources (Definition, "program and
        event objects - targeting")."""
        requested = tuple(requested) if requested else None
        if client.is_bl:
            return TargetView(restricted=False, requested=requested)
        granted: set[str] = set()
        if client.client_id is not None:
            for kind in ('ven', 'resource'):
                for record in await self.store.list(kind, {'clientID': client.client_id}):
                    granted.update(targets_of(record.data))
        return TargetView(restricted=True, granted=frozenset(granted), requested=requested)

    async def _visible(self, kind: str, record: Record, client: Client) -> bool:
        if kind in ('program', 'event'):
            return (await self._target_view(client)).admits(record.data.get('targets'))
        return self._owned(kind, record, client)

    async def _write(self, kind: str, object_id: Optional[str], raw: Any, client: Client, *, lenient: bool,
                     source: str, call: Optional[_Call] = None) -> Record:
        """Create (``object_id`` is ``None``) or replace an object from a request body."""
        self._kind(kind)
        async with self._write_lock:
            record, previous = await self._prepare(kind, object_id, raw, client, lenient, source, call)
            await self.store.put(record)
        operation = 'UPDATE' if previous is not None else 'CREATE'
        await self._changed(Change(kind, operation, record.data, previous.data if previous else None,
                                   client.client_id, source, record.raw, list(record.problems)))
        return record

    async def _prepare(self, kind: str, object_id: Optional[str], raw: Any, client: Client, lenient: bool,
                       source: str, call: Optional[_Call]) -> tuple[Record, Optional[Record]]:
        problems: list[str] = call.problems if call is not None else []

        def found(status: int, problem: str, *, always: bool = False) -> None:
            """Record a problem; refuse the request unless the mode lets it through."""
            problems.append(problem)
            if always or not lenient:
                raise Rejected(status, problem, [problem])

        previous = None
        if object_id is not None:
            previous = await self.store.get(kind, object_id)
            if previous is None or not await self._visible(kind, previous, client):
                raise Rejected(404, f'No {kind} with id {object_id}.')
        if not isinstance(raw, dict):
            found(400, 'The request body is not a JSON object.', always=True)

        # Definition, "POST and PUT": the VTN ignores id, createdDateTime, modificationDateTime and objectType in
        # request bodies. The ven and resource requests carry their discriminator in objectType.
        body = {name: value for name, value in raw.items() if name not in METADATA_FIELDS}
        if kind in _ROLE_MODELS:
            if source == 'local':
                body.setdefault('objectType', f'BL_{kind.upper()}_REQUEST')
            if not client.is_bl and body.get('objectType') == f'BL_{kind.upper()}_REQUEST':
                found(403, f'Only business logic may send a BL_{kind.upper()}_REQUEST: a VEN writes its {kind} with'
                           f' VEN_{kind.upper()}_REQUEST and cannot set clientID or targets.')
            model = _ROLE_MODELS[kind][client.role]
        else:
            body.pop('objectType', None)
            model = _REQUEST_MODELS[kind]
        instance, invalid = validate(model, body, notes=problems)
        if invalid:
            problems.extend(invalid)
            if not lenient:
                raise Rejected(400, f'The {kind} is not valid: ' + '; '.join(invalid), invalid)
        data = instance.to_json() if instance is not None else dict(body)

        # Ownership: the Definition has the VTN write the requester's client ID into what a VEN creates; only BL
        # chooses a ven's or resource's clientID and targets.
        if kind in _ROLE_MODELS:
            data.pop('objectType', None)
            if not client.is_bl:
                data.pop('targets', None)
                data['clientID'] = previous.data.get('clientID') if previous is not None else client.client_id
                if previous is not None and previous.data.get('targets') is not None:
                    data['targets'] = previous.data['targets']
        elif kind in ('report', 'subscription'):
            if previous is not None:
                data['clientID'] = previous.data.get('clientID')
            elif source == 'http' or 'clientID' not in data:
                data['clientID'] = client.client_id

        await self._check_references(kind, object_id, data, client, found)
        if kind == 'subscription':
            await self._check_callbacks(data, found)
        if source == 'http' and not client.is_bl:
            refusal = await self._decide(self.accept_object, kind, 'UPDATE' if previous else 'CREATE',
                                         client.client_id, data)
            if refusal is not None:
                raise Rejected(403, f'The {kind} was not accepted: {refusal}.')

        now = format_datetime(self.clock())
        data['id'] = previous.id if previous is not None else self.id_factory()
        data['createdDateTime'] = previous.data.get('createdDateTime', now) if previous is not None else now
        data['modificationDateTime'] = now
        data['objectType'] = kind.upper()
        return Record(kind, data['id'], data, raw if source == 'http' else None, list(problems)), previous

    async def _check_references(self, kind: str, object_id: Optional[str], data: dict, client: Client,
                                found: Callable[..., None]) -> None:
        """Unique names (Definition, "Object names") and references to other objects."""
        async def taken(where: dict) -> bool:
            return any(record.id != object_id for record in await self.store.list(kind, where))

        if kind == 'program':
            name = data.get('programName')
            if name is not None and await taken({'programName': name}):
                found(409, f'A program named {name!r} already exists.', always=True)
        elif kind == 'ven':
            name = data.get('venName')
            if name is not None and await taken({'venName': name}):
                found(409, f'A ven named {name!r} already exists.', always=True)
        elif kind == 'resource':
            ven_id = data.get('venID')
            ven = await self.store.get('ven', ven_id) if isinstance(ven_id, str) else None
            if ven is None or not self._owned('ven', ven, client):
                found(404, f'No ven with id {ven_id}.', always=True)
            name = data.get('resourceName')
            if name is not None and await taken({'resourceName': name, 'venID': ven_id}):
                found(409, f'The ven already has a resource named {name!r}.', always=True)
        elif kind in ('event', 'subscription'):
            program_id = data.get('programID')
            if isinstance(program_id, str) and await self.store.get('program', program_id) is None:
                found(409, f'programID {program_id} does not name an existing program.')
        elif kind == 'report':
            event_id = data.get('eventID')
            if isinstance(event_id, str) and await self.store.get('event', event_id) is None:
                found(409, f'eventID {event_id} does not name an existing event.')

    async def _check_callbacks(self, data: dict, found: Callable[..., None]) -> None:
        """Definition, "Webhooks": a callback URL must use HTTPS and must answer the echo challenge."""
        operations = data.get('objectOperations')
        urls = []
        for item in operations if isinstance(operations, list) else []:
            url = item.get('callbackUrl') if isinstance(item, dict) else None
            if isinstance(url, str) and url not in urls:
                urls.append(url)
        for url in urls:
            scheme = url.split(':', 1)[0].lower()
            if scheme != 'https' and not (scheme == 'http' and self.allow_http_callbacks):
                found(400, f'callbackUrl {url} does not use HTTPS.')
                continue
            refusal = await self._decide(self.allow_callback_url, url)
            if refusal is not None:
                found(403, f'callbackUrl {url} is not allowed: {refusal}.', always=True)
            if self.verify_callbacks:
                failure = await self.notifier.challenge(url, data.get('clientID'))
                if failure is not None:
                    found(400, f'callbackUrl {url} failed verification: {failure}.')

    async def _delete(self, kind: str, object_id: str, client: Client, *, source: str) -> Record:
        self._kind(kind)
        removed: list[Record] = []
        async with self._write_lock:
            record = await self.store.get(kind, object_id)
            if record is None or not await self._visible(kind, record, client):
                raise Rejected(404, f'No {kind} with id {object_id}.')
            if source == 'http' and not client.is_bl:
                refusal = await self._decide(self.accept_object, kind, 'DELETE', client.client_id, record.data)
                if refusal is not None:
                    raise Rejected(403, f'The {kind} may not be deleted: {refusal}.')
            if kind == 'ven':
                for resource in await self.store.list('resource', {'venID': object_id}):
                    await self.store.delete('resource', resource.id)
                    removed.append(resource)
            await self.store.delete(kind, object_id)
            removed.append(record)
        for item in removed:
            await self._changed(Change(item.kind, 'DELETE', item.data, None, client.client_id, source))
        return record

    async def _changed(self, change: Change) -> None:
        """Tell the subscribers and the local listeners."""
        try:
            await self._notify(change)
        except Exception as e:      # a malformed subscription stored in lenient mode must not fail the operation
            _log.warning(f'Could not queue notifications for {change.operation} {change.kind}: {e}')
        for listener in list(self._listeners):
            try:
                result = listener(change)
                if inspect.isawaitable(result):
                    await result
            except Exception as e:
                _log.warning(f'Change listener failed on {change.operation} {change.kind}: {e}')

    async def _notify(self, change: Change) -> None:
        """Queue a notification for every subscription that asked for this operation on this object type and whose
        client may see the object (Definition, "Subscriptions" and "Object Privacy")."""
        object_type = change.kind.upper()
        program_id = await self._program_of(change.kind, change.data)
        for subscription in await self.store.list('subscription'):
            wanted = [item for item in subscription.data.get('objectOperations') or []
                      if isinstance(item, dict) and isinstance(item.get('callbackUrl'), str)
                      and object_type in (item.get('objects') or ()) and change.operation in (item.get('operations') or ())]
            if not wanted:
                continue
            scoped = subscription.data.get('programID')
            if scoped is not None and program_id is not None and scoped != program_id:
                continue
            subscriber = await self.auth.client(subscription.data.get('clientID'))
            if subscriber is None:
                continue
            requested = targets_of(subscription.data) or None
            view = await self._target_view(subscriber, requested)
            data = change.data
            if change.kind in ('program', 'event'):
                if not view.admits(data.get('targets')):
                    continue
                data = view.shown(data)
            else:
                if not subscriber.is_bl and data.get('clientID') != subscriber.client_id:
                    continue
                if requested and not set(requested) <= set(targets_of(data)):
                    continue
            notification = {'objectType': object_type, 'operation': change.operation, 'object': data}
            if targets_of(data):
                notification['targets'] = targets_of(data)
            for item in wanted:
                self.notifier.enqueue(item['callbackUrl'], item.get('bearerToken'), notification,
                                      subscriber.client_id)

    async def _program_of(self, kind: str, data: dict) -> Optional[str]:
        """The program an object belongs to, for a subscription's ``programID``; ``None`` when it has none."""
        if kind == 'program':
            return data.get('id')
        if kind == 'event':
            return data.get('programID')
        if kind == 'report' and isinstance(data.get('eventID'), str):
            event = await self.store.get('event', data['eventID'])
            return event.data.get('programID') if event is not None else None
        return None

    # ---- HTTP ----------------------------------------------------------------------------------------------------
    @staticmethod
    def _json(status: int, body: Any, headers: Optional[Mapping[str, str]] = None) -> web.Response:
        return web.Response(status=status, body=json.dumps(body).encode('utf8'), content_type='application/json',
                            headers=headers)

    def _problem(self, status: int, detail: str, headers: Optional[Mapping[str, str]] = None,
                 extra: Optional[Mapping[str, Any]] = None) -> web.Response:
        """A ``problem`` response (Definition, "Problem")."""
        body = {'type': 'about:blank', 'title': _TITLES.get(status, 'Error'), 'status': status, 'detail': detail}
        return self._json(status, {**body, **(extra or {})}, headers)

    async def _handle(self, request: web.Request) -> web.StreamResponse:
        started = datetime.now(timezone.utc)
        call = _Call()
        raw = b''
        try:
            raw = await request.read()
            response = await self._dispatch(request, raw, call)
        except Rejected as refusal:
            for problem in refusal.problems or [refusal.detail]:
                if problem not in call.problems:
                    call.problems.append(problem)
            headers = {'WWW-Authenticate': 'Bearer'} if refusal.status == 401 else None
            response = self._problem(refusal.status, refusal.detail, headers)
        except web.HTTPException as e:      # raised by aiohttp itself, e.g. a body over the size limit
            response = self._problem(e.status, e.reason or 'Error')
        except Exception as e:
            _log.exception(f'Unhandled error serving {request.method} {request.path}')
            response = self._problem(500, f'{type(e).__name__}: {e}')
        if self.evidence is not None:
            await emit(self.evidence, Exchange(
                role='vtn', direction='inbound', method=request.method, url=str(request.url),
                path=request.raw_path.partition('?')[0], query=request.raw_path.partition('?')[2], status=response.status, request_headers=pick_headers(request.headers),
                response_headers=pick_headers(response.headers), request_body=raw,
                response_body=response.body if isinstance(response.body, (bytes, bytearray)) else b'',
                client_id=call.client_id, peer=peer_address(request.transport), tls=tls_facts(request.transport),
                started=started, finished=datetime.now(timezone.utc), operation=call.operation,
                problems=list(call.problems)))
        return response

    async def _dispatch(self, request: web.Request, raw: bytes, call: _Call) -> web.Response:
        path = request.path
        if self.base_path:
            if path != self.base_path and not path.startswith(self.base_path + '/'):
                raise Rejected(404, 'Unrecognized URL')
            path = path[len(self.base_path):]
        path = path.rstrip('/') or '/'
        allowed, match = [], None
        for method, pattern, operation, scope in _ROUTES:
            found = pattern.match(path)
            if found is None:
                continue
            allowed.append(method)
            if method == request.method:
                match = (operation, scope, {name: unquote(value) for name, value in found.groupdict().items()})
        if not allowed:
            raise Rejected(404, 'Unrecognized URL')
        if match is None:
            return self._problem(405, f'{request.method} is not defined for {path}.', {'Allow': ', '.join(allowed)})
        operation, scope, parameters = match
        call.operation = operation
        scope = self.scope_overrides.get(operation, scope)
        if operation == 'getAuthServerInfo':
            return self._json(200, {'tokenURL': self.token_url or f'{self._public_base(request)}/auth/token'})
        if operation == 'fetchToken':
            return await self._token(request, raw, call)
        client = await self._authenticate(request, call)
        if scope is not None and not has_scope(client.scopes, scope):
            raise Rejected(403, f'{operation} requires the {scope} scope.')
        if operation == 'listAllNotifiers':
            return self._json(200, {'WEBHOOK': True})
        if operation.startswith('listAllMqttNotifierTopics'):
            raise Rejected(404, 'This VTN does not offer the MQTT notifier binding; see /notifiers.')
        kind = path.split('/')[1][:-1]
        object_id = next(iter(parameters.values()), None)
        if request.method == 'GET':
            if object_id is None:
                return await self._search(kind, request, client, call)
            record = await self.store.get(kind, object_id)
            if record is None or not await self._visible(kind, record, client):
                raise Rejected(404, f'No {kind} with id {object_id}.')
            return self._json(200, await self._shown(kind, record, client))
        if request.method == 'DELETE':
            record = await self._delete(kind, object_id, client, source='http')
            return self._json(200, await self._shown(kind, record, client))
        body = self._body(request, raw, call)
        record = await self._write(kind, object_id, body, client, lenient=self.mode == 'lenient', source='http',
                                   call=call)
        return self._json(201 if request.method == 'POST' else 200, await self._shown(kind, record, client))

    def _public_base(self, request: web.Request) -> str:
        return self.public_url or f'{request.scheme}://{request.host}{self.base_path}'

    async def _shown(self, kind: str, record: Record, client: Client) -> dict:
        """The representation a client gets: programs and events with target hiding applied."""
        if kind in ('program', 'event') and not client.is_bl:
            return (await self._target_view(client)).shown(record.data)
        return record.data

    def _body(self, request: web.Request, raw: bytes, call: _Call) -> Any:
        """The decoded JSON body of a POST or PUT. Undecodable bodies are refused in both modes: there is nothing
        that could be stored."""
        content_type = request.headers.get('Content-Type', '')
        if content_type.split(';')[0].strip().lower() != 'application/json':
            problem = f'Content-Type is {content_type or "absent"}, not application/json.'
            call.problems.append(problem)
            if self.mode != 'lenient':
                raise Rejected(400, problem, [problem])
        try:
            return json.loads(raw.decode('utf8'))
        except (UnicodeDecodeError, ValueError) as e:
            raise Rejected(400, f'The request body is not JSON: {e}')

    async def _authenticate(self, request: web.Request, call: _Call) -> Client:
        """Resolve the bearer token (Definition, "OAuth 2.0 client credential flow": "The VTN verifies the token and
        returns an Unauthorized response if invalid or expired")."""
        header = request.headers.get('Authorization')
        if header is None:
            if self.anonymous_scopes is not None:
                call.client = Client(None, 'ven', self.anonymous_scopes)
                return call.client
            raise Rejected(401, 'A bearer token is required.')
        scheme, _, token = header.partition(' ')
        if scheme.lower() != 'bearer' or not token.strip():
            raise Rejected(401, 'The Authorization header does not carry a bearer token.')
        client = await self.auth.resolve(token.strip())
        if client is None:
            raise Rejected(401, 'The bearer token is unknown or has expired.')
        call.client, call.client_id = client, client.client_id
        return client

    # ---- /auth/token ---------------------------------------------------------------------------------------------
    def _auth_error(self, status: int, error: str, description: str) -> web.Response:
        """An error from the token endpoint: the ``authError`` properties of RFC 6749 and the ``problem`` properties
        in one object, since the YAML references ``problem`` for these responses and defines ``authError`` for
        them."""
        headers = {'WWW-Authenticate': 'Basic'} if status == 401 else None
        return self._problem(status, description, headers, {'error': error, 'error_description': description})

    async def _token(self, request: web.Request, raw: bytes, call: _Call) -> web.Response:
        """``POST /auth/token``: the OAuth 2 client-credentials grant. Credentials are taken from the form body, as
        the YAML's ``clientCredentialRequest`` describes, or from HTTP Basic authentication, as RFC 6749 section
        2.3.1 prefers."""
        if self.token_url is not None:
            return self._problem(501, 'This endpoint is not supported. Please use /auth/server to look up the'
                                      ' authentication server.')
        content_type = request.headers.get('Content-Type', '').split(';')[0].strip().lower()
        form: dict[str, Any] = {}
        try:
            text = raw.decode('utf8')
            if content_type == 'application/json':
                decoded = json.loads(text)
                form = decoded if isinstance(decoded, dict) else {}
            else:
                form = {name: values[-1] for name, values in parse_qs(text, keep_blank_values=True).items()}
        except (UnicodeDecodeError, ValueError):
            pass
        if content_type != 'application/x-www-form-urlencoded':
            problem = f'Content-Type is {content_type or "absent"}, not application/x-www-form-urlencoded.'
            call.problems.append(problem)
            if self.mode != 'lenient':
                return self._auth_error(400, 'invalid_request', problem)
        basic = request.headers.get('Authorization', '')
        if basic.lower().startswith('basic '):
            try:
                user, _, password = base64.b64decode(basic[6:].strip()).decode('utf8').partition(':')
                form.setdefault('client_id', unquote(user))
                form.setdefault('client_secret', unquote(password))
            except (ValueError, UnicodeDecodeError):
                call.problems.append('The Basic Authorization header could not be decoded.')
        call.client_id = form.get('client_id') if isinstance(form.get('client_id'), str) else None
        if form.get('grant_type') is not None and form.get('grant_type') != 'client_credentials':
            call.problems.append(f"grant_type: {form.get('grant_type')!r} is not client_credentials")
            return self._auth_error(400, 'unsupported_grant_type', "grant_type must be 'client_credentials'.")
        _, invalid = validate(models.ClientCredentialRequest, form)
        if invalid:
            call.problems.extend(invalid)
            missing = [name for name in ('grant_type', 'client_id', 'client_secret') if not form.get(name)]
            if missing or self.mode != 'lenient':
                return self._auth_error(400, 'invalid_request', 'The token request is not valid: ' + '; '.join(invalid))
        client = await self.auth.check_secret(str(form['client_id']), str(form['client_secret']))
        if client is None:
            call.problems.append('Client authentication failed.')
            return self._auth_error(401, 'invalid_client', 'Client authentication failed.')
        requested = str(form['scope']).split() if form.get('scope') else None
        if requested is not None and not set(requested) <= client.scopes:
            refused = ' '.join(sorted(set(requested) - client.scopes))
            call.problems.append(f'scope: {refused} not granted to the client')
            return self._auth_error(400, 'invalid_scope', f'The client is not granted: {refused}.')
        token, expires_in, scopes = await self.auth.issue_token(client, requested)
        return self._json(200, {'access_token': token, 'token_type': 'Bearer', 'expires_in': expires_in,
                                'scope': ' '.join(scopes)},
                          {'Cache-Control': 'no-store'})

    # ---- searches ------------------------------------------------------------------------------------------------
    def _query(self, request: web.Request, kind: str, call: _Call) -> dict[str, Any]:
        """The query parameters of a search, checked against the YAML: ``skip`` at least 0, ``limit`` 0 to 50,
        ``active`` a boolean. Invalid values are refused in strict mode and ignored in lenient mode."""
        query = request.query
        result: dict[str, Any] = {'skip': 0, 'limit': None, 'where': {}}

        def invalid(problem: str) -> None:
            call.problems.append(problem)
            if self.mode != 'lenient':
                raise Rejected(400, problem, [problem])

        for name, low, high in (('skip', 0, None), ('limit', 0, 50)):
            if name in query:
                try:
                    value = int(query[name])
                except ValueError:
                    invalid(f'{name}: {query[name]!r} is not an integer')
                    continue
                if value < low or (high is not None and value > high):
                    invalid(f'{name}: {value} is outside {low}..{"" if high is None else high}')
                    continue
                result[name] = value
        for name in _EQUALITY_FILTERS[kind]:
            if name in query:
                result['where'][name] = query[name]
        if kind in ('program', 'event', 'ven', 'resource') and 'targets' in query:
            result['targets'] = [target for target in query.getall('targets') if target]
        if kind == 'subscription' and 'objects' in query:
            result['objects'] = query.getall('objects')
            unknown = [name for name in result['objects'] if name not in models.ObjectTypes.__members__]
            if unknown:
                invalid(f"objects: {', '.join(unknown)} not one of the objectTypes")
        if kind == 'event' and 'active' in query:
            if query['active'].lower() in ('true', 'false'):
                result['active'] = query['active'].lower() == 'true'
            else:
                invalid(f"active: {query['active']!r} is not a boolean")
        return result

    async def _search(self, kind: str, request: web.Request, client: Client, call: _Call) -> web.Response:
        """A search: every filter must match (Definition, "Response Filtering": "results must match every filter
        term"), privacy decides what the client may see, then ``skip`` and ``limit`` page the result."""
        query = self._query(request, kind, call)
        where = dict(query['where'])
        program_id = where.pop('programID', None) if kind == 'report' else None
        if kind not in ('program', 'event') and not client.is_bl:
            if client.client_id is None:
                return self._json(200, [])
            where['clientID'] = client.client_id
        records = await self.store.list(kind, where or None)
        found: list[dict] = []
        if kind in ('program', 'event'):
            view = await self._target_view(client, query.get('targets'))
            now = self.clock()
            for record in records:
                if not view.admits(record.data.get('targets')):
                    continue
                if query.get('active') and not event_is_active(record.data, now):
                    continue
                found.append(view.shown(record.data))
        else:
            targets = set(query.get('targets') or ())
            objects = query.get('objects')
            for record in records:
                data = record.data
                if targets and not targets <= set(targets_of(data)):
                    continue
                if objects and not self._subscribes_to(data, objects):
                    continue
                if program_id is not None and await self._program_of('report', data) != program_id:
                    continue
                found.append(data)
        found = found[query['skip']:]
        if query['limit'] is not None:
            found = found[:query['limit']]
        return self._json(200, found)

    @staticmethod
    def _subscribes_to(subscription: dict, objects: list[str]) -> bool:
        subscribed: set[str] = set()
        for item in subscription.get('objectOperations') or []:
            if isinstance(item, dict) and isinstance(item.get('objects'), list):
                subscribed.update(name for name in item['objects'] if isinstance(name, str))
        return set(objects) <= subscribed
