"""The VEN role: a client of an OpenADR 3.1.0 VTN.

A :class:`VEN` obtains a bearer token (discovering the token endpoint through ``/auth/server`` unless told), keeps
its ven and resource objects on the VTN in line with what it was configured with, follows the programs and events it
may see, by polling, by webhook subscription or both, hands every new, changed and deleted program and event to
callbacks, and posts reports. It is a thin, explicit client: the caller decides what the events mean.

The Definition ("VEN enrollment") has a VEN configured with the VTN URL and, for the OAuth 2 client-credentials flow,
a client ID and secret; without them the VEN makes its requests without a token ("Non-Authenticating VTNs").
"""
from __future__ import annotations

import asyncio
import hmac
import inspect
import json
import logging
import secrets
import ssl
import time
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Iterable, Mapping, Optional, Sequence, Union
from urllib.parse import urlencode, urljoin

import aiohttp
from aiohttp import web

from . import models
from ._http import TransportError, client_ssl, send
from .evidence import EvidenceListener, Exchange, emit, peer_address, pick_headers, tls_facts
from .models import validate

__all__ = ['VEN', 'VtnError']

_log = logging.getLogger(__name__)

#: The largest page the YAML allows (``limit`` maximum).
PAGE = 50
_SERVED_MODELS = {'programs': models.Program, 'events': models.Event, 'reports': models.Report,
                  'subscriptions': models.Subscription, 'vens': models.Ven, 'resources': models.Resource}

ObjectCallback = Callable[[str, dict[str, Any]], Union[None, Awaitable[None]]]


class VtnError(Exception):
    """The VTN answered a request with an error status.

    :ivar status: the HTTP status.
    :ivar problem: the decoded ``problem`` body, or the body text when it was not JSON.
    """

    def __init__(self, method: str, path: str, status: int, problem: Any):
        detail = problem.get('detail') or problem.get('title') if isinstance(problem, dict) else problem
        super().__init__(f'{method} {path} answered {status}: {detail}')
        self.status = status
        self.problem = problem


class VEN:
    """One VEN towards one VTN.

    :param vtn_url: the VTN's base URL, including any base path.
    :param client_id: the OAuth 2 client ID; with ``client_secret``, a token is obtained and renewed as needed.
    :param token_url: the token endpoint; discovered through ``GET /auth/server`` when omitted.
    :param scope: the ``scope`` to ask for in the token request (space separated); omitted by default.
    :param ven_name: the ``venName`` of this VEN's ven object. When given, :meth:`start` creates the ven object or
        updates the existing one of that name, and likewise each of ``resources``.
    :param attributes: the ven object's ``attributes`` (a list of valuesMaps), whatever the program calls for.
    :param resources: the VEN's resources, each ``{'resourceName': ..., 'attributes': [...]}``.
    :param client_name: the ``clientName`` written into reports and subscriptions; ``ven_name`` or ``client_id``
        when omitted.
    :param poll_interval: seconds between polls of programs and events; ``None`` or 0 disables polling.
    :param event_filters: query parameters for the event search (``programID``, ``targets``, ``active``).
    :param program_filters: query parameters for the program search (``targets``).
    :param webhook: subscribe to notifications of programs and events. The VEN then runs a small listener on
        ``webhook_host``:``webhook_port`` (TLS with ``webhook_cert_path``/``webhook_key_path`` or
        ``webhook_ssl_context``; the Definition requires callback URLs to be HTTPS) and creates a subscription whose
        ``callbackUrl`` is ``webhook_url``, or the listener's own address when that is omitted.
    :param webhook_objects: the object types to subscribe to.
    :param webhook_program_id: limit the subscription to one program.
    :param ca_path: a CA bundle to verify the VTN with; the system's trust store when omitted.
    :param verify: verify the VTN's certificate (Definition, "HTTPS/TLS": a VEN should default to verifying and
        should allow it to be turned off).
    :param cert_path: a client certificate to present, with ``key_path``.
    :param ssl_context: a ready ``ssl.SSLContext`` for requests to the VTN, instead of the four options above.
    :param evidence: a listener given every HTTP exchange (see :mod:`.evidence`).
    :param on_event: called as ``on_event(operation, event)`` with ``CREATE``, ``UPDATE`` or ``DELETE`` whenever an
        event appears, changes or disappears; a function or coroutine function.
    :param on_program: the same for programs.
    :param on_error: called with the exception when a background poll fails; failures are logged either way.
    :param request_timeout: seconds allowed per request.
    """

    def __init__(self, vtn_url: str, *, client_id: Optional[str] = None, client_secret: Optional[str] = None,
                 token_url: Optional[str] = None, scope: Optional[str] = None, ven_name: Optional[str] = None,
                 attributes: Optional[list[dict[str, Any]]] = None,
                 resources: Optional[Iterable[Mapping[str, Any]]] = None, client_name: Optional[str] = None,
                 poll_interval: Optional[float] = 30.0, event_filters: Optional[Mapping[str, Any]] = None,
                 program_filters: Optional[Mapping[str, Any]] = None, webhook: bool = False,
                 webhook_host: str = '0.0.0.0', webhook_port: int = 0, webhook_url: Optional[str] = None,
                 webhook_cert_path: Optional[str] = None, webhook_key_path: Optional[str] = None,
                 webhook_ssl_context: Optional[ssl.SSLContext] = None,
                 webhook_objects: Sequence[str] = ('PROGRAM', 'EVENT'), webhook_program_id: Optional[str] = None,
                 ca_path: Optional[str] = None, verify: bool = True, cert_path: Optional[str] = None,
                 key_path: Optional[str] = None, ssl_context: Optional[ssl.SSLContext] = None,
                 evidence: Optional[EvidenceListener] = None, on_event: Optional[ObjectCallback] = None,
                 on_program: Optional[ObjectCallback] = None,
                 on_error: Optional[Callable[[Exception], Any]] = None, request_timeout: float = 30.0):
        self.vtn_url = vtn_url.rstrip('/')
        self.client_id, self.client_secret = client_id, client_secret
        self.token_url, self.scope = token_url, scope
        self.ven_name = ven_name
        self.attributes = attributes
        self.resource_settings = [dict(resource) for resource in resources or []]
        self.client_name = client_name or ven_name or client_id or 'ven'
        self.poll_interval = poll_interval
        self.event_filters = dict(event_filters or {})
        self.program_filters = dict(program_filters or {})
        self.webhook = webhook
        self.webhook_host, self.webhook_port, self.webhook_url = webhook_host, webhook_port, webhook_url
        self.webhook_cert_path, self.webhook_key_path = webhook_cert_path, webhook_key_path
        self.webhook_ssl_context = webhook_ssl_context
        self.webhook_objects = tuple(webhook_objects)
        self.webhook_program_id = webhook_program_id
        self.ssl_option = ssl_context if ssl_context is not None else client_ssl(ca_path, verify, cert_path, key_path)
        self.evidence = evidence
        self.on_event, self.on_program, self.on_error = on_event, on_program, on_error
        self.request_timeout = request_timeout

        self.ven: Optional[dict[str, Any]] = None                    # this VEN's ven object, as the VTN holds it
        self.resources: dict[str, dict[str, Any]] = {}               # its resource objects, by resourceName
        self.programs: dict[str, dict[str, Any]] = {}                # the programs last seen, by id
        self.events: dict[str, dict[str, Any]] = {}                  # the events last seen, by id
        self.subscription: Optional[dict[str, Any]] = None           # the webhook subscription, as the VTN holds it
        self.webhook_bound_port: Optional[int] = None
        self.last_poll: Optional[datetime] = None
        self.last_error: Optional[str] = None
        self._token: Optional[str] = None
        self._token_expires = 0.0
        self._token_lock = asyncio.Lock()
        self._webhook_token = secrets.token_urlsafe(24)
        self._session: Optional[aiohttp.ClientSession] = None
        self._tls_cache: dict[str, Any] = {}
        self._poller: Optional[asyncio.Task] = None
        self._runner: Optional[web.AppRunner] = None

    # ---- lifecycle -----------------------------------------------------------------------------------------------
    async def start(self) -> None:
        """Open the session, obtain a token, register the ven and resources, subscribe, read the programs and events
        once and begin polling. An error in any of these steps is raised after the VEN has been stopped again."""
        if self._session is not None:
            return
        self._session = aiohttp.ClientSession()
        try:
            if self.client_id is not None and self.client_secret is not None:
                await self.token()
            if self.ven_name:
                await self.register()
            if self.webhook:
                await self._start_listener()
                await self.subscribe()
            await self.poll()
        except BaseException:
            await self.stop()
            raise
        if self.poll_interval:
            self._poller = asyncio.get_running_loop().create_task(self._poll_forever())

    async def stop(self) -> None:
        """Stop polling, remove the webhook subscription, stop the listener and close the session."""
        poller, self._poller = self._poller, None
        if poller is not None:
            poller.cancel()
            await asyncio.gather(poller, return_exceptions=True)
        if self.subscription is not None and self._session is not None:
            try:
                await self.unsubscribe()
            except (VtnError, TransportError) as e:
                _log.warning(f'Could not remove the subscription while stopping: {e}')
        runner, self._runner = self._runner, None
        if runner is not None:
            await runner.cleanup()
        session, self._session = self._session, None
        if session is not None:
            await session.close()

    async def _poll_forever(self) -> None:
        while True:
            await asyncio.sleep(self.poll_interval)
            try:
                await self.poll()
            except asyncio.CancelledError:
                raise
            except Exception as e:
                self.last_error = str(e)
                _log.warning(f'Polling {self.vtn_url} failed: {e}')
                if self.on_error is not None:
                    try:
                        result = self.on_error(e)
                        if inspect.isawaitable(result):
                            await result
                    except Exception as inner:
                        _log.warning(f'on_error callback failed: {inner}')

    # ---- token ---------------------------------------------------------------------------------------------------
    async def token(self, force: bool = False) -> Optional[str]:
        """The bearer token, fetched or renewed when missing, about to expire or ``force`` is set. ``None`` when the
        VEN has no credentials."""
        if self.client_id is None or self.client_secret is None:
            return None
        async with self._token_lock:
            if force or self._token is None or time.monotonic() >= self._token_expires:
                await self._fetch_token()
            return self._token

    async def _fetch_token(self) -> None:
        """Definition, "Token endpoint discovery" and "OAuth 2.0 client credential flow"."""
        if self.token_url is None:
            status, _, body, exchange = await self._send('GET', f'{self.vtn_url}/auth/server',
                                                         operation='getAuthServerInfo')
            info, problems = self._decoded(status, body, models.AuthServerInfo)
            await self._emit(exchange, problems)
            if status != 200 or not isinstance(info, dict) or not isinstance(info.get('tokenURL'), str):
                raise VtnError('GET', '/auth/server', status, info)
            self.token_url = urljoin(f'{self.vtn_url}/', info['tokenURL'])
        form = {'grant_type': 'client_credentials', 'client_id': self.client_id, 'client_secret': self.client_secret}
        if self.scope:
            form['scope'] = self.scope
        status, _, body, exchange = await self._send(
            'POST', self.token_url, headers={'Content-Type': 'application/x-www-form-urlencoded'},
            body=urlencode(form).encode('utf8'), operation='fetchToken')
        granted, problems = self._decoded(status, body, models.ClientCredentialResponse)
        await self._emit(exchange, problems)
        if status != 200 or not isinstance(granted, dict) or not granted.get('access_token'):
            raise VtnError('POST', self.token_url, status, granted)
        self._token = granted['access_token']
        lifetime = granted.get('expires_in')
        lifetime = float(lifetime) if isinstance(lifetime, (int, float)) and lifetime > 0 else 3600.0
        self._token_expires = time.monotonic() + max(lifetime - min(30.0, lifetime / 10), 0.0)

    # ---- requests ------------------------------------------------------------------------------------------------
    async def _send(self, method: str, url: str, *, headers: Optional[Mapping[str, str]] = None,
                    body: Optional[bytes] = None, operation: Optional[str] = None):
        if self._session is None:
            raise RuntimeError('The VEN is not started.')
        return await send(self._session, method, url, role='ven', headers=headers, body=body, evidence=self.evidence,
                          client_id=self.client_id, operation=operation, timeout=self.request_timeout,
                          ssl_option=self.ssl_option, tls_cache=self._tls_cache)

    @staticmethod
    def _decoded(status: int, body: bytes, model: Any = None) -> tuple[Any, list[str]]:
        """The JSON of a response and what is wrong with it: not JSON, or (for a 2xx answer with a model) not valid
        against the schema; a list is checked item by item."""
        if not body:
            return None, []
        try:
            decoded = json.loads(body.decode('utf8'))
        except (UnicodeDecodeError, ValueError) as e:
            return body.decode('utf8', errors='replace'), [f'The response body is not JSON: {e}']
        problems: list[str] = []
        if 200 <= status < 300 and model is not None:
            for index, item in enumerate(decoded if isinstance(decoded, list) else [decoded]):
                problems += [f'{index}.{problem}' if isinstance(decoded, list) else problem
                             for problem in validate(model, item)[1]]
        elif status >= 400:
            problems += [f'problem.{problem}' for problem in validate(models.Problem, decoded)[1]]
        return decoded, problems

    async def _emit(self, exchange: Optional[Exchange], problems: list[str]) -> None:
        if exchange is not None:
            exchange.problems.extend(problems)
            await emit(self.evidence, exchange)
        for problem in problems:
            _log.debug(f'Response problem: {problem}')

    async def request(self, method: str, path: str, *, params: Optional[Mapping[str, Any]] = None,
                      json_body: Any = None, operation: Optional[str] = None) -> tuple[int, Any]:
        """Make one API request and return ``(status, decoded body)``. The bearer token is added; an answer of 401
        makes the VEN fetch a new token and try once more (Definition: "The VTN verifies the token and returns an
        Unauthorized response if invalid or expired"). ``params`` values that are lists are sent as repeated
        parameters, booleans as ``true``/``false``."""
        pairs: list[tuple[str, str]] = []
        for name, value in (params or {}).items():
            for item in value if isinstance(value, (list, tuple)) else [value]:
                if item is not None:
                    pairs.append((name, str(item).lower() if isinstance(item, bool) else str(item)))
        url = f'{self.vtn_url}{path}' + (f'?{urlencode(pairs)}' if pairs else '')
        body = json.dumps(json_body).encode('utf8') if json_body is not None else None
        model = _SERVED_MODELS.get(path.strip('/').split('/')[0])
        for attempt in (1, 2):
            headers = {'Accept': 'application/json'}
            if body is not None:
                headers['Content-Type'] = 'application/json'
            token = await self.token()
            if token:
                headers['Authorization'] = f'Bearer {token}'
            status, _, content, exchange = await self._send(method, url, headers=headers, body=body,
                                                            operation=operation)
            decoded, problems = self._decoded(status, content, model)
            await self._emit(exchange, problems)
            if status == 401 and attempt == 1 and token:
                await self.token(force=True)
                continue
            return status, decoded
        raise AssertionError('unreachable')     # pragma: no cover

    async def call(self, method: str, path: str, **options: Any) -> Any:
        """:meth:`request`, raising :class:`VtnError` on a status of 400 or above and returning the body."""
        status, decoded = await self.request(method, path, **options)
        if status >= 400:
            raise VtnError(method, path, status, decoded)
        return decoded

    async def search(self, path: str, **filters: Any) -> list[dict[str, Any]]:
        """Every object a search returns, read page by page with ``skip`` and ``limit`` (Definition, "Response
        Filtering")."""
        found: list[dict[str, Any]] = []
        while True:
            page = await self.call('GET', path, params={**filters, 'skip': len(found), 'limit': PAGE})
            if not isinstance(page, list):
                raise VtnError('GET', path, 200, 'The response is not a list.')
            found.extend(item for item in page if isinstance(item, dict))
            if len(page) < PAGE:
                return found

    async def get_programs(self, **filters: Any) -> list[dict[str, Any]]:
        return await self.search('/programs', **filters)

    async def get_events(self, **filters: Any) -> list[dict[str, Any]]:
        return await self.search('/events', **filters)

    async def get_reports(self, **filters: Any) -> list[dict[str, Any]]:
        return await self.search('/reports', **filters)

    async def get_vens(self, **filters: Any) -> list[dict[str, Any]]:
        return await self.search('/vens', **filters)

    async def get_resources(self, **filters: Any) -> list[dict[str, Any]]:
        return await self.search('/resources', **filters)

    async def get_subscriptions(self, **filters: Any) -> list[dict[str, Any]]:
        return await self.search('/subscriptions', **filters)

    # ---- ven and resources ---------------------------------------------------------------------------------------
    async def register(self) -> dict[str, Any]:
        """Bring the VTN's ven and resource objects in line with this VEN's settings: create the ven object, or
        update the one that already carries ``ven_name``; then the same for each configured resource. Returns the
        ven object."""
        if not self.ven_name:
            raise ValueError('A ven_name is needed to register.')
        request = {'objectType': 'VEN_VEN_REQUEST', 'venName': self.ven_name}
        if self.attributes is not None:
            request['attributes'] = self.attributes
        existing = await self.get_vens(venName=self.ven_name)
        if existing:
            self.ven = existing[0]
            if self.ven.get('attributes') != self.attributes and self.attributes is not None:
                self.ven = await self.call('PUT', f"/vens/{self.ven['id']}", json_body=request)
        else:
            self.ven = await self.call('POST', '/vens', json_body=request)
        self.resources = {resource.get('resourceName'): resource
                          for resource in await self.get_resources(venID=self.ven['id'])}
        for settings in self.resource_settings:
            await self.set_resource(settings['resourceName'], settings.get('attributes'))
        return self.ven

    async def update_ven(self, attributes: Optional[list[dict[str, Any]]]) -> dict[str, Any]:
        """Replace the ven object's attributes."""
        if self.ven is None:
            raise RuntimeError('The VEN has no ven object; call register() first.')
        self.attributes = attributes
        request = {'objectType': 'VEN_VEN_REQUEST', 'venName': self.ven_name}
        if attributes is not None:
            request['attributes'] = attributes
        self.ven = await self.call('PUT', f"/vens/{self.ven['id']}", json_body=request)
        return self.ven

    async def set_resource(self, resource_name: str, attributes: Optional[list[dict[str, Any]]] = None) -> dict:
        """Create the resource of that name under this VEN's ven object, or update its attributes."""
        if self.ven is None:
            raise RuntimeError('The VEN has no ven object; call register() first.')
        request = {'objectType': 'VEN_RESOURCE_REQUEST', 'resourceName': resource_name, 'venID': self.ven['id']}
        if attributes is not None:
            request['attributes'] = attributes
        existing = self.resources.get(resource_name)
        if existing is None:
            self.resources[resource_name] = await self.call('POST', '/resources', json_body=request)
        elif attributes is not None and existing.get('attributes') != attributes:
            self.resources[resource_name] = await self.call('PUT', f"/resources/{existing['id']}", json_body=request)
        return self.resources[resource_name]

    async def delete_resource(self, resource_name: str) -> Optional[dict[str, Any]]:
        existing = self.resources.pop(resource_name, None)
        if existing is None:
            return None
        return await self.call('DELETE', f"/resources/{existing['id']}")

    # ---- reports -------------------------------------------------------------------------------------------------
    async def create_report(self, report: Mapping[str, Any] | models.Model) -> dict[str, Any]:
        """``POST /reports``. ``clientName`` is filled in from the VEN's when absent. See
        :func:`.reports.build_report` for making the report from an event's reportDescriptors."""
        return await self.call('POST', '/reports', json_body=self._report(report))

    async def update_report(self, report_id: str, report: Mapping[str, Any] | models.Model) -> dict[str, Any]:
        return await self.call('PUT', f'/reports/{report_id}', json_body=self._report(report))

    async def delete_report(self, report_id: str) -> dict[str, Any]:
        return await self.call('DELETE', f'/reports/{report_id}')

    def _report(self, report: Mapping[str, Any] | models.Model) -> dict[str, Any]:
        body = report.to_json() if isinstance(report, models.Model) else dict(report)
        body.setdefault('clientName', self.client_name)
        return body

    # ---- programs and events -------------------------------------------------------------------------------------
    async def poll(self) -> None:
        """Read the programs and events and report what changed since they were last seen."""
        programs = await self.get_programs(**self.program_filters)
        events = await self.get_events(**self.event_filters)
        await self._reconcile('PROGRAM', programs)
        await self._reconcile('EVENT', events)
        self.last_poll, self.last_error = datetime.now(timezone.utc), None

    async def _reconcile(self, object_type: str, current: list[dict[str, Any]]) -> None:
        cache = self.programs if object_type == 'PROGRAM' else self.events
        seen = {item['id'] for item in current if isinstance(item.get('id'), str)}
        for item in current:
            if isinstance(item.get('id'), str):
                await self._apply(object_type, 'UPDATE', item)
        for object_id in [object_id for object_id in cache if object_id not in seen]:
            await self._apply(object_type, 'DELETE', cache[object_id])

    async def _apply(self, object_type: str, operation: str, item: dict[str, Any]) -> None:
        """Bring the cache in line with one object and tell the callback if that changed anything, so an event
        learned from a notification is not announced again by the next poll."""
        if object_type not in ('PROGRAM', 'EVENT') or not isinstance(item.get('id'), str):
            return
        cache = self.programs if object_type == 'PROGRAM' else self.events
        callback = self.on_program if object_type == 'PROGRAM' else self.on_event
        known = cache.get(item['id'])
        if operation == 'DELETE':
            if known is None:
                return
            del cache[item['id']]
            effective = 'DELETE'
        else:
            stamp = item.get('modificationDateTime')
            if known is not None and (known == item or (stamp is not None and known.get('modificationDateTime') == stamp)):
                return
            cache[item['id']] = item
            effective = 'CREATE' if known is None else 'UPDATE'
        if callback is not None:
            try:
                result = callback(effective, item)
                if inspect.isawaitable(result):
                    await result
            except Exception as e:
                _log.warning(f'{object_type.lower()} callback failed on {effective} {item.get("id")}: {e}')

    # ---- webhook -------------------------------------------------------------------------------------------------
    @property
    def callback_url(self) -> Optional[str]:
        """The ``callbackUrl`` this VEN subscribes with."""
        if self.webhook_url:
            return self.webhook_url
        if self.webhook_bound_port is None:
            return None
        secure = self.webhook_ssl_context is not None or self.webhook_cert_path is not None
        host = '127.0.0.1' if self.webhook_host in ('0.0.0.0', '') else self.webhook_host
        return f"{'https' if secure else 'http'}://{host}:{self.webhook_bound_port}/notifications"

    async def _start_listener(self) -> None:
        context = self.webhook_ssl_context
        if context is None and self.webhook_cert_path:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(self.webhook_cert_path, self.webhook_key_path)
        application = web.Application()
        application.router.add_route('*', '/{tail:.*}', self._receive)
        runner = web.AppRunner(application, access_log=None, handle_signals=False)
        await runner.setup()
        site = web.TCPSite(runner, self.webhook_host, self.webhook_port, ssl_context=context)
        try:
            await site.start()
        except OSError:
            await runner.cleanup()
            raise
        self._runner = runner
        self.webhook_bound_port = runner.addresses[0][1] if runner.addresses else self.webhook_port

    async def _receive(self, request: web.Request) -> web.Response:
        """The callback endpoint. A ``GET`` carrying ``echo`` is the VTN's challenge and is answered 200 with the
        value in the body; a ``POST`` is a notification and must carry the bearer token the subscription named
        (Definition, "Webhooks")."""
        started = datetime.now(timezone.utc)
        raw = await request.read()
        problems: list[str] = []
        operation = 'webhookNotification'
        if request.method == 'GET' and 'echo' in request.query:
            operation = 'webhookChallenge'
            response = web.Response(status=200, text=request.query['echo'])
        elif request.method != 'POST':
            response = web.Response(status=405, headers={'Allow': 'GET, POST'})
        elif not hmac.compare_digest(request.headers.get('Authorization', ''), f'Bearer {self._webhook_token}'):
            problems.append('The notification does not carry the bearer token of the subscription.')
            response = web.Response(status=401, headers={'WWW-Authenticate': 'Bearer'})
        else:
            notification = None
            try:
                notification = json.loads(raw.decode('utf8'))
            except (UnicodeDecodeError, ValueError) as e:
                problems.append(f'The notification is not JSON: {e}')
            if notification is not None:
                problems += validate(models.Notification, notification)[1]
            if isinstance(notification, dict) and isinstance(notification.get('object'), dict):
                model = _SERVED_MODELS.get(f"{str(notification.get('objectType')).lower()}s")
                if model is not None:
                    problems += [f'object.{problem}' for problem in validate(model, notification['object'])[1]]
                await self._apply(str(notification.get('objectType')), str(notification.get('operation')),
                                  notification['object'])
                response = web.Response(status=200)
            else:
                response = web.Response(status=400)
        if self.evidence is not None:
            await emit(self.evidence, Exchange(
                role='ven', direction='inbound', method=request.method, url=str(request.url),
                path=request.raw_path.partition('?')[0], query=request.raw_path.partition('?')[2], status=response.status, request_headers=pick_headers(request.headers),
                response_headers=pick_headers(response.headers), request_body=raw,
                response_body=response.body if isinstance(response.body, (bytes, bytearray)) else b'',
                peer=peer_address(request.transport), tls=tls_facts(request.transport), started=started,
                finished=datetime.now(timezone.utc), operation=operation, problems=problems))
        return response

    async def subscribe(self) -> dict[str, Any]:
        """Create the webhook subscription (replacing any this client left behind for the same callback URL) and
        return it."""
        url = self.callback_url
        if url is None:
            raise RuntimeError('The webhook listener is not running and no webhook_url was given.')
        for stale in await self.get_subscriptions(clientName=self.client_name):
            operations = stale.get('objectOperations') or []
            if any(isinstance(item, dict) and item.get('callbackUrl') == url for item in operations):
                await self.call('DELETE', f"/subscriptions/{stale['id']}")
        request: dict[str, Any] = {'clientName': self.client_name, 'objectOperations': [{
            'objects': list(self.webhook_objects), 'operations': ['CREATE', 'UPDATE', 'DELETE'], 'callbackUrl': url,
            'bearerToken': self._webhook_token}]}
        if self.webhook_program_id is not None:
            request['programID'] = self.webhook_program_id
        self.subscription = await self.call('POST', '/subscriptions', json_body=request)
        return self.subscription

    async def unsubscribe(self) -> None:
        subscription, self.subscription = self.subscription, None
        if subscription is not None:
            status, decoded = await self.request('DELETE', f"/subscriptions/{subscription['id']}")
            if status >= 400 and status != 404:
                raise VtnError('DELETE', f"/subscriptions/{subscription['id']}", status, decoded)

    def describe(self) -> dict[str, Any]:
        """What the VEN currently knows, for diagnostics."""
        return {'vtn_url': self.vtn_url, 'client_id': self.client_id, 'ven': self.ven,
                'resources': sorted(self.resources), 'programs': len(self.programs), 'events': len(self.events),
                'subscription': self.subscription.get('id') if self.subscription else None,
                'callback_url': self.callback_url if self.webhook else None,
                'last_poll': self.last_poll.isoformat() if self.last_poll else None, 'last_error': self.last_error}
