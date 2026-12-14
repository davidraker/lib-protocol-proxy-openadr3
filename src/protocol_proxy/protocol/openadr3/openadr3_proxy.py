"""The OpenADR 3 protocol proxy: a process hosting VTNs and VENs for a Protocol Proxy Manager.

Everything about a remote arrives in ``REGISTER_REMOTE``, so the proxy takes no launch options. ``role`` is ``vtn``
to serve a VTN on a listener, or ``ven`` to act as a VEN towards a VTN. The registering caller's remote id (header
version 2) identifies the remote in every later message. Objects are read and written whole, as the JSON objects of
the OpenADR 3.1.0 definition, under topics named after the API's paths (``events``, ``events/<id>``). What happens
unprompted is pushed to the manager as ``RECEIVE_OBJECTS``, tagged with the remote id: programs and events arriving
at a VEN; vens, resources, reports and subscriptions written to a VTN by its clients. With ``evidence`` set in the
registration every HTTP exchange is pushed as ``RECEIVE_EVIDENCE``.

The proxy is deliberately thin: the protocol is in :mod:`.vtn` and :mod:`.ven`.
"""
import asyncio
import json
import logging
from functools import partial
from typing import Any, Optional, Union
from uuid import UUID

from protocol_proxy.ipc import ProtocolProxyMessage, callback
from protocol_proxy.proxy.asyncio import AsyncioProtocolProxy

from .evidence import Exchange
from .serialize import serialize
from .store import MemoryStore, OBJECT_KINDS
from .ven import VEN
from .vtn import VTN, Change, Rejected

_log = logging.getLogger(__name__)

ROLES = ('vtn', 'ven')
#: Registration fields passed to :class:`~.vtn.VTN` as they are.
VTN_FIELDS = ('base_path', 'mode', 'cert_path', 'key_path', 'ca_path', 'client_auth', 'allow_plain_http', 'public_url',
              'token_url', 'token_lifetime', 'anonymous_scopes', 'scope_overrides', 'allow_http_callbacks',
              'verify_callbacks', 'webhook_timeout', 'webhook_retry_delays')
#: Registration fields passed to :class:`~.ven.VEN` as they are.
VEN_FIELDS = ('client_id', 'client_secret', 'token_url', 'scope', 'ven_name', 'attributes', 'resources', 'client_name',
              'poll_interval', 'event_filters', 'program_filters', 'webhook', 'webhook_host', 'webhook_port',
              'webhook_url', 'webhook_cert_path', 'webhook_key_path', 'webhook_objects', 'webhook_program_id',
              'ca_path', 'verify', 'cert_path', 'key_path', 'request_timeout')
PLURALS = {f'{kind}s': kind for kind in OBJECT_KINDS}
Remote = Union[VTN, VEN]
NOT_REGISTERED = {'remote': 'Remote not registered.'}


class Openadr3Proxy(AsyncioProtocolProxy):
    """One proxy process hosts any number of VTN listeners and VEN clients."""

    DEFAULT_CALLBACK_TIMEOUT = 120.0

    def __init__(self, callback_timeout: float = DEFAULT_CALLBACK_TIMEOUT, **kwargs):
        super(Openadr3Proxy, self).__init__(**kwargs)
        self.keys: dict[str, Remote] = {}                   # every remote, by listener (vtn) or VTN and identity (ven)
        self.remotes: dict[UUID, Remote] = {}               # the same, by the caller's remote id (header version 2)
        self.remote_ids: dict[int, UUID] = {}               # the remote id of each remote object
        for name, endpoint in (('REGISTER_REMOTE', self.register_remote_endpoint),
                               ('READ_RESOURCES', self.read_resources_endpoint),
                               ('WRITE_RESOURCES', self.write_resources_endpoint),
                               ('DESCRIBE_REMOTE', self.describe_remote_endpoint),
                               ('CLOSE_REMOTE', self.close_remote_endpoint)):
            self.register_callback(endpoint, name, provides_response=True, timeout=callback_timeout)

    # ---- helpers -------------------------------------------------------------------------------------------------
    @staticmethod
    def remote_key(role: str, message: dict) -> str:
        if role == 'vtn':
            return f"vtn|{message.get('bind_host', '0.0.0.0')}:{message.get('port', 8443)}"
        return f"ven|{message.get('vtn_url')}|{message.get('client_id') or message.get('ven_name')}"

    @staticmethod
    def _decode(raw_message: bytes) -> Optional[dict]:
        try:
            message = json.loads(raw_message.decode('utf8'))
        except (UnicodeDecodeError, json.JSONDecodeError) as e:
            _log.warning(f'Received undecodable request: {e}')
            return None
        return message if isinstance(message, dict) else None

    def _remote(self, headers, action: str) -> Optional[Remote]:
        """The remote a request concerns, by the remote id in its header."""
        remote_id = getattr(headers, 'remote_id', None)
        remote = self.remotes.get(remote_id) if remote_id else None
        if remote is None:
            _log.warning(f'Failed to {action}: remote {remote_id} is not registered.')
        return remote

    async def _push(self, remote: Remote, method_name: str, values: Any):
        """Send something the other side produced to the manager, fire-and-forget, tagged with the remote's id so
        the manager routes it to the caller that registered the remote."""
        peer = self.peers.get(self.manager)
        remote_id = self.remote_ids.get(id(remote))
        if peer is None or remote_id is None:
            return
        try:
            await self.send(peer, ProtocolProxyMessage(method_name=method_name, payload=serialize(values),
                                                       remote_id=remote_id))
        except Exception as e:
            _log.warning(f'{self.proxy_name}: could not push {method_name}: {e}')

    async def _push_object(self, remote: Remote, plural: str, operation: str, data: dict, **details: Any):
        await self._push(remote, 'RECEIVE_OBJECTS',
                         {f"{plural}/{data.get('id')}": {'operation': operation, 'object': data, **details}})

    async def _close(self, remote: Remote):
        self.keys = {k: r for k, r in self.keys.items() if r is not remote}
        self.remotes = {k: r for k, r in self.remotes.items() if r is not remote}
        try:
            await remote.stop()
        finally:
            self.remote_ids.pop(id(remote), None)

    # ---- endpoints -----------------------------------------------------------------------------------------------
    @callback
    async def register_remote_endpoint(self, headers, raw_message: bytes):
        """Create (or replace) a VTN or a VEN.

        Payload for ``role: vtn``: ``bind_host``, ``port`` and the :class:`~.vtn.VTN` settings (``base_path``,
        ``mode``, ``cert_path``, ``key_path``, ``ca_path``, ``client_auth``, ``allow_plain_http``, ``public_url``,
        ``token_lifetime``, ``allow_http_callbacks``, ``verify_callbacks``, ...); ``state_dir`` to keep the store on
        disk; ``webhook_verify`` (false to skip certificate verification of callback URLs); ``clients``, a list of
        ``{client_id, client_secret, role, scopes}`` to provision. Reply: ``{role, key, port, url}``.

        Payload for ``role: ven``: ``vtn_url`` and the :class:`~.ven.VEN` settings (``client_id``, ``client_secret``,
        ``ven_name``, ``attributes``, ``resources``, ``poll_interval``, ``webhook``, ``ca_path``, ``verify``, ...).
        Reply: ``{role, key, ven, programs, events, callback_url}`` once the VEN has a token, has registered and has
        read its programs and events.

        Either role: ``evidence`` true pushes every HTTP exchange as ``RECEIVE_EVIDENCE``.
        """
        message = self._decode(raw_message)
        if message is None:
            return serialize({}, {'remote': 'Undecodable registration.'})
        role = str(message.get('role') or '').lower()
        if role not in ROLES:
            return serialize({}, {'remote': f"Unknown role {message.get('role')!r}; expected vtn or ven."})
        remote_id = getattr(headers, 'remote_id', None)
        if remote_id is None:
            return serialize({}, {'remote': 'Registration needs the remote id in its header (version 2).'})
        if role == 'ven' and not message.get('vtn_url'):
            return serialize({}, {'remote': 'Registering a VEN needs at least a vtn_url.'})
        key = self.remote_key(role, message)
        for stale in {self.keys.get(key), self.remotes.get(remote_id)} - {None}:
            await self._close(stale)
        remote = None
        try:
            if role == 'vtn':
                remote, result = await self._start_vtn(remote_id, message)
            else:
                remote, result = await self._start_ven(remote_id, message)
        except Exception as e:      # a bad setting, a certificate that does not load, a port in use, a VTN that refuses
            _log.warning(f'Failed to register {key}: {e}')
            self.remote_ids = {k: v for k, v in self.remote_ids.items() if v != remote_id}
            return serialize({}, {'remote': str(e)})
        self.keys[key] = remote
        self.remotes[remote_id] = remote
        return serialize({'role': role, 'key': key, **result})

    async def _start_vtn(self, remote_id: UUID, message: dict) -> tuple[VTN, dict]:
        settings = {name: message[name] for name in VTN_FIELDS if message.get(name) is not None}
        if message.get('webhook_verify') is False:
            settings['webhook_ssl'] = False
        vtn = VTN(message.get('bind_host', '0.0.0.0'), int(message.get('port', 8443)),
                  store=MemoryStore(message.get('state_dir')), **settings)
        self.remote_ids[id(vtn)] = remote_id
        if message.get('evidence'):
            vtn.evidence = vtn.notifier.evidence = partial(self._push_evidence, vtn)
        vtn.add_listener(partial(self._vtn_changed, vtn))
        await vtn.start()
        try:
            for client in message.get('clients') or []:
                await vtn.register_client(client['client_id'], client['client_secret'], client.get('role', 'ven'),
                                          client.get('scopes'))
        except Exception:
            await vtn.stop()
            raise
        return vtn, {'port': vtn.bound_port, 'url': vtn.url}

    async def _start_ven(self, remote_id: UUID, message: dict) -> tuple[VEN, dict]:
        settings = {name: message[name] for name in VEN_FIELDS if message.get(name) is not None}
        ven = VEN(message['vtn_url'], **settings)
        self.remote_ids[id(ven)] = remote_id
        if message.get('evidence'):
            ven.evidence = partial(self._push_evidence, ven)
        ven.on_event = partial(self._push_object, ven, 'events')
        ven.on_program = partial(self._push_object, ven, 'programs')
        await ven.start()
        return ven, {'ven': ven.ven, 'programs': len(ven.programs), 'events': len(ven.events),
                     'callback_url': ven.callback_url if ven.webhook else None}

    async def _vtn_changed(self, vtn: VTN, change: Change):
        """Push what a VTN's clients wrote; what the caller wrote itself through WRITE_RESOURCES is not echoed."""
        if change.source == 'http':
            await self._push_object(vtn, f'{change.kind}s', change.operation, change.data, client_id=change.client_id,
                                    problems=change.problems, raw=change.raw)

    async def _push_evidence(self, remote: Remote, exchange: Exchange):
        await self._push(remote, 'RECEIVE_EVIDENCE', exchange.as_dict())

    @callback
    async def read_resources_endpoint(self, headers, raw_message: bytes):
        """Reply with the values of ``topics``.

        Topics of a VTN: ``programs``, ``events``, ``reports``, ``vens``, ``resources``, ``subscriptions`` (lists of
        objects as stored), ``<those>/<id>`` (one object), ``records/<those>/<id>`` (``{data, raw, problems}``: the
        object with the body as received and its validation problems), ``clients`` and ``status``.

        Topics of a VEN: ``programs`` and ``events`` (as last seen; ``refresh`` true polls the VTN first), ``reports``,
        ``vens``, ``resources`` and ``subscriptions`` (read from the VTN), ``<those>/<id>``, ``ven`` and ``status``.
        """
        message = self._decode(raw_message)
        if message is None or (remote := self._remote(headers, 'read resources')) is None:
            return serialize({}, NOT_REGISTERED)
        results, errors = {}, {}
        if isinstance(remote, VEN) and message.get('refresh'):
            try:
                await remote.poll()
            except Exception as e:
                errors['refresh'] = str(e)
        for topic in message.get('topics') or []:
            try:
                reader = self._read_vtn if isinstance(remote, VTN) else self._read_ven
                results[topic] = await reader(remote, str(topic))
            except Exception as e:
                errors[topic] = str(e)
        return serialize(results, errors)

    @staticmethod
    def _split(topic: str) -> tuple[str, Optional[str]]:
        plural, _, object_id = topic.strip('/').partition('/')
        return plural, object_id or None

    async def _read_vtn(self, vtn: VTN, topic: str) -> Any:
        if topic == 'status':
            return {'url': vtn.url, 'port': vtn.bound_port, 'mode': vtn.mode,
                    'notifications': {'delivered': vtn.notifier.delivered, 'dropped': vtn.notifier.dropped,
                                      'broken': sorted(vtn.notifier.broken)}}
        if topic == 'clients':
            return await vtn.clients()
        plural, object_id = self._split(topic)
        if plural == 'records' and object_id:
            plural, object_id = self._split(object_id)
            record = await vtn.get_record(PLURALS[plural], object_id) if plural in PLURALS and object_id else None
            if record is None:
                raise KeyError('no such object')
            return {'data': record.data, 'raw': record.raw, 'problems': record.problems}
        if plural not in PLURALS:
            raise KeyError('unknown topic')
        if object_id is None:
            return await vtn.list(PLURALS[plural])
        found = await vtn.get(PLURALS[plural], object_id)
        if found is None:
            raise KeyError('no such object')
        return found

    async def _read_ven(self, ven: VEN, topic: str) -> Any:
        if topic == 'status':
            return ven.describe()
        if topic == 'ven':
            return ven.ven
        plural, object_id = self._split(topic)
        if plural not in PLURALS:
            raise KeyError('unknown topic')
        if plural in ('programs', 'events'):
            cache = ven.programs if plural == 'programs' else ven.events
            if object_id is None:
                return list(cache.values())
            if object_id not in cache:
                raise KeyError('no such object')
            return cache[object_id]
        if object_id is None:
            return await ven.search(f'/{plural}')
        return await ven.call('GET', f'/{plural}/{object_id}')

    @callback
    async def write_resources_endpoint(self, headers, raw_message: bytes):
        """Apply ``values`` (``{topic: value}``) and reply with what resulted per topic.

        Topics of a VTN, acting as its business logic: ``<plural>`` with an object (or a list of objects) creates;
        ``<plural>/<id>`` with an object replaces and with ``null`` deletes; ``clients/<client id>`` with
        ``{client_secret, role, scopes}`` provisions a client and with ``null`` removes it; ``mode`` switches between
        ``strict`` and ``lenient``. ``validate`` false in the message stores objects that do not satisfy the schema.

        Topics of a VEN: ``reports`` with a report creates it, ``reports/<id>`` replaces or (``null``) deletes;
        ``ven`` with ``{attributes}`` updates the ven object; ``resources/<resourceName>`` with ``{attributes}``
        creates or updates a resource and with ``null`` deletes it.
        """
        message = self._decode(raw_message)
        if message is None or (remote := self._remote(headers, 'write resources')) is None:
            return serialize({}, NOT_REGISTERED)
        results, errors = {}, {}
        for topic, value in (message.get('values') or {}).items():
            try:
                if isinstance(remote, VTN):
                    results[topic] = await self._write_vtn(remote, str(topic), value, message.get('validate', True))
                else:
                    results[topic] = await self._write_ven(remote, str(topic), value)
            except Rejected as e:
                errors[topic] = f'{e.status}: {e.detail}'
            except Exception as e:
                errors[topic] = str(e) or type(e).__name__
        return serialize(results, errors)

    async def _write_vtn(self, vtn: VTN, topic: str, value: Any, validate: bool) -> Any:
        if topic == 'mode':
            if value not in ('strict', 'lenient'):
                raise ValueError('mode is strict or lenient')
            vtn.mode = value
            return value
        plural, object_id = self._split(topic)
        if plural == 'clients' and object_id:
            if value is None:
                return {'removed': await vtn.remove_client(object_id)}
            client = await vtn.register_client(object_id, value['client_secret'], value.get('role', 'ven'),
                                               value.get('scopes'))
            return {'clientID': client.client_id, 'role': client.role, 'scopes': sorted(client.scopes)}
        if plural not in PLURALS:
            raise KeyError('unknown topic')
        kind = PLURALS[plural]
        if object_id is None:
            if isinstance(value, list):
                return [await vtn.create(kind, item, validate=validate) for item in value]
            return await vtn.create(kind, value, validate=validate)
        if value is None:
            return await vtn.delete(kind, object_id)
        return await vtn.update(kind, object_id, value, validate=validate)

    async def _write_ven(self, ven: VEN, topic: str, value: Any) -> Any:
        plural, object_id = self._split(topic)
        if plural == 'ven' and object_id is None:
            return await ven.update_ven((value or {}).get('attributes'))
        if plural == 'resources' and object_id:
            if value is None:
                return await ven.delete_resource(object_id)
            return await ven.set_resource(object_id, value.get('attributes'))
        if plural == 'reports':
            if object_id is None:
                return await ven.create_report(value)
            if value is None:
                return await ven.delete_report(object_id)
            return await ven.update_report(object_id, value)
        raise KeyError('unknown or read-only topic')

    @callback
    async def describe_remote_endpoint(self, headers, raw_message: bytes):
        """The remote's ``status`` topic."""
        if (remote := self._remote(headers, 'describe remote')) is None:
            return serialize({}, NOT_REGISTERED)
        reader = self._read_vtn if isinstance(remote, VTN) else self._read_ven
        return serialize(await reader(remote, 'status'))

    @callback
    async def close_remote_endpoint(self, headers, raw_message: bytes):
        """Stop the VTN's listener or the VEN's session and forget the remote."""
        remote = self._remote(headers, 'close remote')
        if remote is not None:
            await self._close(remote)
        return serialize({'closed': remote is not None})

    async def stop(self):
        """Stop every VTN and VEN before the IPC server."""
        remotes = list(dict.fromkeys(self.keys.values()))
        self.keys, self.remotes = {}, {}
        for remote in remotes:
            try:
                await remote.stop()
            except Exception as e:
                _log.warning(f'{self.proxy_name}: error stopping {type(remote).__name__}: {e}')
        self.remote_ids = {}
        await super(Openadr3Proxy, self).stop()
