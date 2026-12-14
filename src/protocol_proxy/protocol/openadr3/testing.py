"""Helpers for testing code that uses this package, and the conformance checks a :class:`~.store.Store` must pass.

* :func:`run_store_checks` holds a store implementation to the contract of :class:`~.store.Store`.
* :class:`EvidenceLog` is an evidence listener that keeps what it is given.
* :class:`WebhookSink` is a callback endpoint for subscriptions: it answers the echo challenge and keeps the
  notifications it receives.
* :func:`loopback_vtn` starts a plain-HTTP VTN on a free loopback port with a BL and a VEN client registered.
* :func:`self_signed_certificate` writes a throw-away CA-less certificate for TLS tests (needs ``cryptography``).

Nothing here is used by the roles themselves.
"""
from __future__ import annotations

import asyncio
import datetime
import ipaddress
import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Awaitable, Callable, Optional, Union

from aiohttp import web

from .evidence import Exchange
from .store import KINDS, Record, Store
from .vtn import VTN

__all__ = ['BL_CLIENT', 'EvidenceLog', 'VEN_CLIENT', 'WebhookSink', 'loopback_vtn', 'run_store_checks',
           'self_signed_certificate']

#: The clients :func:`loopback_vtn` registers: ``(client ID, client secret)``.
BL_CLIENT = ('bl-client', 'bl-secret')
VEN_CLIENT = ('ven-client', 'ven-secret')

StoreFactory = Callable[[], Union[Store, Awaitable[Store]]]


async def run_store_checks(store_factory: StoreFactory) -> None:
    """Check a :class:`~.store.Store` implementation against the interface's contract.

    ``store_factory`` returns (or awaits to) a fresh, empty store each time it is called. An ``AssertionError``
    names the rule that was broken. Use it from a test::

        async def test_my_store():
            await run_store_checks(lambda: MyStore(database))
    """
    async def fresh() -> Store:
        store = store_factory()
        return await store if asyncio.iscoroutine(store) or isinstance(store, Awaitable) else store

    store = await fresh()
    try:
        for kind in KINDS:
            assert await store.list(kind) == [], f'a fresh store lists nothing ({kind})'
            assert await store.get(kind, 'missing') is None, f'get of an unknown id is None ({kind})'
            assert await store.delete(kind, 'missing') is None, f'delete of an unknown id is None ({kind})'

        # put, get and replacement
        record = Record('program', 'p1', {'id': 'p1', 'programName': 'one', 'nested': {'list': [1, 2.5, 'x', None, True]}},
                        raw={'programName': 'one', 'extra': {'a': [1]}}, problems=['first', 'second'])
        await store.put(record)
        fetched = await store.get('program', 'p1')
        assert fetched == record, 'get returns what was put: kind, id, data, raw and problems'
        assert fetched is not record, 'get returns a copy'
        await store.put(Record('program', 'p1', {'id': 'p1', 'programName': 'renamed'}))
        replaced = await store.get('program', 'p1')
        assert replaced.data == {'id': 'p1', 'programName': 'renamed'}, 'put on an existing id replaces the data'
        assert replaced.raw is None and replaced.problems == [], 'put on an existing id replaces raw and problems'
        assert len(await store.list('program')) == 1, 'replacing does not add a record'

        # isolation from the caller
        mutable = Record('event', 'e1', {'id': 'e1', 'programID': 'p1', 'intervals': [{'id': 0}]}, raw={'a': [1]})
        await store.put(mutable)
        mutable.data['intervals'].append({'id': 1})
        mutable.raw['a'].append(2)
        held = await store.get('event', 'e1')
        assert held.data['intervals'] == [{'id': 0}] and held.raw == {'a': [1]}, \
            'changing a record after put does not change the store'
        held.data['programID'] = 'changed'
        (await store.list('event'))[0].data['programID'] = 'changed'
        assert (await store.get('event', 'e1')).data['programID'] == 'p1', \
            'changing a record returned by get or list does not change the store'

        # kinds are separate namespaces
        await store.put(Record('ven', 'p1', {'id': 'p1', 'venName': 'same id, other kind'}))
        assert (await store.get('program', 'p1')).data['programName'] == 'renamed', 'kinds do not share ids'
        assert (await store.get('ven', 'p1')).data['venName'] == 'same id, other kind', 'kinds do not share ids'
        for call in (store.get('nonsense', 'x'), store.list('nonsense'), store.delete('nonsense', 'x'),
                     store.put(Record('nonsense', 'x', {}))):
            try:
                await call
            except ValueError:
                pass
            else:
                raise AssertionError('an unknown kind raises ValueError')

        # insertion order, kept across updates; a deleted id that returns goes to the end
        for name in ('b', 'a', 'c'):
            await store.put(Record('report', name, {'id': name, 'eventID': 'e1', 'clientName': f'client-{name}'}))
        await store.put(Record('report', 'b', {'id': 'b', 'eventID': 'e2', 'clientName': 'client-b'}))
        assert [r.id for r in await store.list('report')] == ['b', 'a', 'c'], 'list is in insertion order; an update keeps the position'
        deleted = await store.delete('report', 'b')
        assert deleted is not None and deleted.data['eventID'] == 'e2', 'delete returns the record'
        assert await store.get('report', 'b') is None, 'a deleted record is gone'
        await store.put(Record('report', 'b', {'id': 'b', 'eventID': 'e1', 'clientName': 'client-b'}))
        assert [r.id for r in await store.list('report')] == ['a', 'c', 'b'], 'a deleted id that is put again goes to the end'

        # where: equality on top-level data properties, all of them
        await store.put(Record('report', 'd', {'id': 'd', 'eventID': 'e2', 'clientName': 'client-a'}))
        await store.put(Record('report', 'n', {'id': 'n', 'clientName': 'client-a', 'flag': None}))
        assert [r.id for r in await store.list('report', {'eventID': 'e1'})] == ['a', 'c', 'b'], 'where selects on equality'
        assert [r.id for r in await store.list('report', {'eventID': 'e2', 'clientName': 'client-a'})] == ['d'], \
            'where must match on every property'
        assert await store.list('report', {'eventID': 'none'}) == [], 'where with no match lists nothing'
        assert [r.id for r in await store.list('report', {'flag': None})] == ['n'], \
            'a record lacking the property does not match, even against None'
        assert len(await store.list('report', {})) == 5 and len(await store.list('report', None)) == 5, \
            'an empty where selects everything'

        # the credential kinds behave like any other
        await store.put(Record('client', 'ven-1', {'clientID': 'ven-1', 'role': 'ven', 'scopes': ['read_targets'],
                                                    'salt': '00', 'secretHash': 'ff'}))
        await store.put(Record('token', 'digest-1', {'clientID': 'ven-1', 'scopes': ['read_targets'], 'expires': 1.5}))
        assert (await store.get('token', 'digest-1')).data['expires'] == 1.5, 'numbers survive unchanged'
        assert [r.id for r in await store.list('token', {'clientID': 'ven-1'})] == ['digest-1'], 'tokens list by client'
    finally:
        await store.close()


class EvidenceLog:
    """An evidence listener that keeps every exchange: pass the instance as ``evidence``."""

    def __init__(self):
        self.exchanges: list[Exchange] = []

    def __call__(self, exchange: Exchange) -> None:
        self.exchanges.append(exchange)

    def find(self, **equals: Any) -> list[Exchange]:
        """The exchanges whose attributes equal the given values, oldest first."""
        return [exchange for exchange in self.exchanges
                if all(getattr(exchange, name) == value for name, value in equals.items())]

    def last(self, **equals: Any) -> Exchange:
        return self.find(**equals)[-1]

    def clear(self) -> None:
        self.exchanges.clear()


class WebhookSink:
    """A callback endpoint on a free loopback port.

    :param echo: answer the VTN's echo challenge correctly; false makes subscription verification fail.
    :param status: the status notifications are answered with; anything but 2xx makes deliveries fail.
    :ivar notifications: the decoded notification bodies received, oldest first.
    :ivar authorizations: the ``Authorization`` header of each notification.
    """

    def __init__(self, echo: bool = True, status: int = 200):
        self.echo = echo
        self.status = status
        self.notifications: list[Any] = []
        self.authorizations: list[Optional[str]] = []
        self.port: Optional[int] = None
        self._runner: Optional[web.AppRunner] = None
        self._arrived = asyncio.Event()

    @property
    def url(self) -> str:
        return f'http://127.0.0.1:{self.port}/callback'

    async def start(self) -> 'WebhookSink':
        application = web.Application()
        application.router.add_route('*', '/{tail:.*}', self._handle)
        self._runner = web.AppRunner(application, access_log=None, handle_signals=False)
        await self._runner.setup()
        await web.TCPSite(self._runner, '127.0.0.1', 0).start()
        self.port = self._runner.addresses[0][1]
        return self

    async def stop(self) -> None:
        if self._runner is not None:
            await self._runner.cleanup()
            self._runner = None

    async def _handle(self, request: web.Request) -> web.Response:
        if request.method == 'GET':
            return web.Response(text=request.query.get('echo', '') if self.echo else 'no')
        body = await request.read()
        try:
            self.notifications.append(json.loads(body))
        except ValueError:
            self.notifications.append(body)
        self.authorizations.append(request.headers.get('Authorization'))
        self._arrived.set()
        return web.Response(status=self.status)

    async def wait_for(self, count: int, timeout: float = 5.0) -> list[Any]:
        """Wait until ``count`` notifications have arrived and return them all."""
        async def enough() -> None:
            while len(self.notifications) < count:
                self._arrived.clear()
                await self._arrived.wait()
        await asyncio.wait_for(enough(), timeout)
        return self.notifications


@asynccontextmanager
async def loopback_vtn(**settings: Any) -> AsyncIterator[VTN]:
    """A started VTN on a free port of the loopback interface, serving plain HTTP and accepting ``http`` callback
    URLs, with the clients :data:`BL_CLIENT` (role ``bl``) and :data:`VEN_CLIENT` (role ``ven``) registered.
    ``settings`` override the :class:`~.vtn.VTN` arguments. The VTN is stopped on exit."""
    options: dict[str, Any] = {'host': '127.0.0.1', 'port': 0, 'allow_plain_http': True, 'allow_http_callbacks': True,
                               'webhook_retry_delays': (0.05, 0.05)}
    options.update(settings)
    vtn = VTN(**options)
    await vtn.start()
    try:
        await vtn.register_client(*BL_CLIENT, role='bl')
        await vtn.register_client(*VEN_CLIENT, role='ven')
        yield vtn
    finally:
        await vtn.stop()


def self_signed_certificate(directory: str | Path, hostname: str = 'localhost') -> tuple[str, str]:
    """Write a self-signed certificate for ``hostname`` and 127.0.0.1 into ``directory`` and return the paths
    ``(certificate, key)``. The certificate is its own CA, so the same file serves as the ``ca_path`` of the other
    side. Needs the ``cryptography`` package."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
                   .not_valid_after(now + datetime.timedelta(days=2))
                   .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname),
                                                               x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),
                                  critical=False)
                   .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                   .sign(key, hashes.SHA256()))
    directory = Path(directory)
    certificate_path, key_path = directory / f'{hostname}.crt', directory / f'{hostname}.key'
    certificate_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return str(certificate_path), str(key_path)
