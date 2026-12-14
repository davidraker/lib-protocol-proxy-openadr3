"""The proxy class through the protocol-proxy core: every endpoint through the real IPC base class with the proxy
constructed but never registered, and the core's conformance checks against the proxy launched from its manifest."""
import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from uuid import uuid4

import pytest

pytest.importorskip('protocol_proxy.proxy.asyncio', reason='the protocol-proxy core (the "proxy" extra) is not installed')

import protocol_proxy.protocol.openadr3 as package                                      # noqa: E402
from protocol_proxy.manifest import Manifest                                            # noqa: E402
from protocol_proxy.protocol.openadr3.openadr3_proxy import Openadr3Proxy               # noqa: E402
from protocol_proxy.protocol.openadr3.serialize import serialize                        # noqa: E402
from protocol_proxy.protocol.openadr3.testing import WebhookSink                        # noqa: E402
from protocol_proxy.proxy.launch import resolve_launcher                                # noqa: E402

from tests.conftest import event_for                                                    # noqa: E402

MANIFEST = Path(__file__).parents[1] / 'src' / 'protocol_proxy' / 'protocol' / 'openadr3' / 'proxy.toml'


def make_proxy() -> Openadr3Proxy:
    return Openadr3Proxy(proxy_id=uuid4(), token=uuid4(), manager_address='127.0.0.1', manager_port=1, manager_id=uuid4(),
                         manager_token=uuid4(), registration_retry_delay=0, registration_timeout=0.05)


async def call(proxy, endpoint, message: dict, remote) -> dict:
    """``remote`` is the header's remote id, which is how the proxy knows which VTN or VEN a request concerns."""
    reply = await endpoint.__wrapped__(proxy, SimpleNamespace(remote_id=remote), json.dumps(message).encode('utf8'))
    return json.loads(reply)


def capture_pushes(proxy, monkeypatch) -> list:
    pushed = []

    async def push(remote, method_name, values):
        pushed.append((proxy.remote_ids.get(id(remote)), method_name, json.loads(serialize(values))['result']))
    monkeypatch.setattr(proxy, '_push', push)           # no manager process in a unit test
    return pushed


VTN_REGISTRATION = {'role': 'vtn', 'bind_host': '127.0.0.1', 'port': 0, 'allow_plain_http': True,
                    'allow_http_callbacks': True, 'webhook_retry_delays': [],
                    'clients': [{'client_id': 'ven-1', 'client_secret': 's3cret'},
                                {'client_id': 'bl-1', 'client_secret': 'bl-secret', 'role': 'bl'}]}


def test_serialize_shapes():
    body = json.loads(serialize({'a': {'value': 1.5, 'timestamp': None}}, {'b': 'bad'}))
    assert body == {'result': {'a': {'value': 1.5, 'timestamp': None}}, 'error': {'b': 'bad'}}
    assert json.loads(serialize({}))['error'] == {}


async def test_callbacks_registered_and_launch_shape():
    proxy = make_proxy()
    assert {'REGISTER_REMOTE', 'READ_RESOURCES', 'WRITE_RESOURCES', 'CLOSE_REMOTE', 'DESCRIBE_REMOTE'} <= set(proxy.callbacks)
    assert all(len(name) <= 32 for name in proxy.callbacks)
    assert Openadr3Proxy.LAUNCHER is None and Openadr3Proxy.PATCH_GEVENT is False
    assert package.PROXY_CLASS is Openadr3Proxy and package.Openadr3Proxy is Openadr3Proxy
    manifest = Manifest.load(MANIFEST)
    assert manifest.name == 'openadr3' and manifest.process_key(['openadr3', 'site'], {}) == ('openadr3', 'site')
    assert resolve_launcher('protocol_proxy.protocol.openadr3.openadr3_proxy:Openadr3Proxy') is not None
    with pytest.raises(AttributeError):
        package.NoSuchThing


async def test_vtn_and_ven_through_the_proxy(monkeypatch, tmp_path):
    proxy = make_proxy()
    pushed = capture_pushes(proxy, monkeypatch)
    vtn_remote, ven_remote = uuid4(), uuid4()
    try:
        reply = await call(proxy, proxy.register_remote_endpoint, {**VTN_REGISTRATION, 'evidence': True,
                                                                   'state_dir': str(tmp_path)}, vtn_remote)
        assert reply['error'] == {} and reply['result']['role'] == 'vtn' and reply['result']['port'] > 0
        url = reply['result']['url']
        assert reply['result'] == {'role': 'vtn', 'key': 'vtn|127.0.0.1:0', 'port': reply['result']['port'], 'url': url}

        # The caller is the VTN's business logic: it writes programs and events whole.
        reply = await call(proxy, proxy.write_resources_endpoint, {'values': {
            'programs': {'programName': 'p'}, 'nonsense': {}, 'events': {'eventName': 'no program'}}}, vtn_remote)
        program = reply['result']['programs']
        assert program['objectType'] == 'PROGRAM' and reply['error']['nonsense'] == "'unknown topic'"
        assert reply['error']['events'].startswith('400: ') and 'programID' in reply['error']['events']
        reply = await call(proxy, proxy.write_resources_endpoint, {'values': {
            'events': [event_for(program, eventName='one'), event_for(program, eventName='two')]}}, vtn_remote)
        one, two = reply['result']['events']
        assert pushed == []                                 # the caller's own writes are not echoed back

        # A VEN registered in the same proxy reaches that VTN over HTTP.
        reply = await call(proxy, proxy.register_remote_endpoint, {
            'role': 'ven', 'vtn_url': url, 'client_id': 'ven-1', 'client_secret': 's3cret', 'ven_name': 'VEN-1',
            'resources': [{'resourceName': 'R1'}], 'poll_interval': 0.05, 'webhook': True, 'webhook_host': '127.0.0.1',
            'evidence': True}, ven_remote)
        assert reply['error'] == {}, reply
        result = reply['result']
        assert result['role'] == 'ven' and result['key'] == f'ven|{url}|ven-1' and result['ven']['venName'] == 'VEN-1'
        assert result['programs'] == 1 and result['events'] == 2 and result['callback_url'].startswith('http://127.0.0.1:')

        objects = [(remote, values) for remote, method, values in pushed if method == 'RECEIVE_OBJECTS']
        evidence = [(remote, values) for remote, method, values in pushed if method == 'RECEIVE_EVIDENCE']
        # The VTN's caller is told what the VEN registered; the VEN's caller is told the programs and events.
        at_vtn = {topic.split('/')[0]: value for remote, values in objects if remote == vtn_remote
                  for topic, value in values.items()}
        assert set(at_vtn) == {'vens', 'resources', 'subscriptions'}
        assert at_vtn['vens']['operation'] == 'CREATE' and at_vtn['vens']['client_id'] == 'ven-1'
        assert at_vtn['vens']['object']['venName'] == 'VEN-1' and at_vtn['vens']['problems'] == []
        assert at_vtn['vens']['raw'] == {'objectType': 'VEN_VEN_REQUEST', 'venName': 'VEN-1'}
        at_ven = [value for remote, values in objects if remote == ven_remote for value in values.items()]
        assert [(topic, value['operation']) for topic, value in at_ven] == [
            (f"programs/{program['id']}", 'CREATE'), (f"events/{one['id']}", 'CREATE'), (f"events/{two['id']}", 'CREATE')]
        assert at_ven[1][1]['object'] == one
        # Evidence from both sides, as JSON envelopes with the bodies in hex and text.
        assert {remote for remote, _ in evidence} == {vtn_remote, ven_remote}
        token = next(v for remote, v in evidence if remote == vtn_remote and v['operation'] == 'fetchToken')
        assert token['direction'] == 'inbound' and token['status'] == 200 and token['client_id'] == 'ven-1'
        assert bytes.fromhex(token['request_body_hex']).startswith(b'grant_type=client_credentials')

        # Reads on both sides.
        reply = await call(proxy, proxy.read_resources_endpoint, {'topics': [
            'events', f"events/{one['id']}", 'vens', 'clients', 'status', f"records/vens/{result['ven']['id']}",
            'events/missing', 'bogus']}, vtn_remote)
        assert reply['result']['events'] == [one, two] and reply['result'][f"events/{one['id']}"] == one
        assert reply['result']['vens'] == [result['ven']] and reply['result']['status']['mode'] == 'strict'
        assert [client['clientID'] for client in reply['result']['clients']] == ['ven-1', 'bl-1']
        assert reply['result'][f"records/vens/{result['ven']['id']}"]['raw']['objectType'] == 'VEN_VEN_REQUEST'
        assert reply['error'] == {'events/missing': "'no such object'", 'bogus': "'unknown topic'"}
        reply = await call(proxy, proxy.read_resources_endpoint, {'topics': [
            'events', 'programs', 'ven', 'resources', 'subscriptions', 'status', 'events/missing']}, ven_remote)
        assert reply['result']['events'] == [one, two] and reply['result']['ven'] == result['ven']
        assert [r['resourceName'] for r in reply['result']['resources']] == ['R1']
        assert len(reply['result']['subscriptions']) == 1 and reply['result']['status']['events'] == 2
        assert list(reply['error']) == ['events/missing']

        # An event written at the VTN arrives at the VEN unprompted (by webhook, or by the next poll).
        pushed.clear()
        reply = await call(proxy, proxy.write_resources_endpoint, {'values': {
            f"events/{two['id']}": None, 'events': event_for(program, eventName='three')}}, vtn_remote)
        three = reply['result']['events']
        for _ in range(100):
            arrived = {topic: value['operation'] for remote, method, values in pushed
                       if method == 'RECEIVE_OBJECTS' and remote == ven_remote for topic, value in values.items()}
            if len(arrived) == 2:
                break
            await asyncio.sleep(0.05)
        assert arrived == {f"events/{two['id']}": 'DELETE', f"events/{three['id']}": 'CREATE'}

        # The VEN's caller posts a report; the VTN's caller is told and can read it.
        pushed.clear()
        report = {'eventID': one['id'], 'resources': [{'resourceName': 'R1', 'intervals': [
            {'id': 0, 'payloads': [{'type': 'USAGE', 'values': [3.5]}]}]}]}
        reply = await call(proxy, proxy.write_resources_endpoint, {'values': {
            'reports': report, 'ven': {'attributes': [{'type': 'SITE', 'values': ['lab']}]},
            'resources/R2': {'attributes': None}, 'events': {}}}, ven_remote)
        stored = reply['result']['reports']
        assert stored['clientID'] == 'ven-1' and stored['clientName'] == 'VEN-1'
        assert reply['result']['ven']['attributes'] == [{'type': 'SITE', 'values': ['lab']}]
        assert reply['result']['resources/R2']['resourceName'] == 'R2' and list(reply['error']) == ['events']
        told = {topic: value['operation'] for remote, method, values in pushed
                if method == 'RECEIVE_OBJECTS' and remote == vtn_remote for topic, value in values.items()}
        assert told[f"reports/{stored['id']}"] == 'CREATE' and told[f"vens/{result['ven']['id']}"] == 'UPDATE'
        reply = await call(proxy, proxy.read_resources_endpoint, {'topics': ['reports']}, vtn_remote)
        assert reply['result']['reports'] == [stored]
        reply = await call(proxy, proxy.write_resources_endpoint, {'values': {
            f"reports/{stored['id']}": {**report, 'reportName': 'revised'}}}, ven_remote)
        assert reply['result'][f"reports/{stored['id']}"]['reportName'] == 'revised'
        reply = await call(proxy, proxy.write_resources_endpoint, {'values': {f"reports/{stored['id']}": None,
                                                                              'resources/R2': None}}, ven_remote)
        assert reply['error'] == {}

        # Lenient mode, client provisioning and deliberately invalid objects, all through writes.
        reply = await call(proxy, proxy.write_resources_endpoint, {'validate': False, 'values': {
            'mode': 'lenient', 'clients/ven-2': {'client_secret': 'x'}, 'clients/bl-1': None,
            'events': {'programID': program['id'], 'priority': 'urgent'}}}, vtn_remote)
        assert reply['error'] == {} and reply['result']['mode'] == 'lenient'
        assert reply['result']['clients/ven-2']['role'] == 'ven' and reply['result']['clients/bl-1'] == {'removed': True}
        assert reply['result']['events']['priority'] == 'urgent'
        assert (await call(proxy, proxy.write_resources_endpoint, {'values': {'mode': 'loose'}}, vtn_remote))['error']

        reply = await call(proxy, proxy.describe_remote_endpoint, {}, ven_remote)
        assert reply['result']['vtn_url'] == url and reply['result']['last_error'] is None
        reply = await call(proxy, proxy.describe_remote_endpoint, {}, vtn_remote)
        assert reply['result']['notifications']['dropped'] == 0

        # Closing: the VEN removes its subscription; the remotes are forgotten; the state directory kept the store.
        assert await call(proxy, proxy.close_remote_endpoint, {}, ven_remote) == {'result': {'closed': True}, 'error': {}}
        reply = await call(proxy, proxy.read_resources_endpoint, {'topics': ['subscriptions']}, vtn_remote)
        assert reply['result']['subscriptions'] == []
        assert await call(proxy, proxy.close_remote_endpoint, {}, vtn_remote) == {'result': {'closed': True}, 'error': {}}
        assert proxy.remotes == {} and proxy.keys == {} and proxy.remote_ids == {}
        assert (await call(proxy, proxy.close_remote_endpoint, {}, vtn_remote))['result'] == {'closed': False}
        reply = await call(proxy, proxy.read_resources_endpoint, {'topics': ['events']}, vtn_remote)
        assert reply['error'] == {'remote': 'Remote not registered.'}
        assert json.loads((tmp_path / 'openadr3_vtn.json').read_text())['program'][0]['data'] == program
    finally:
        await proxy.stop()


async def test_bad_registrations(monkeypatch):
    proxy = make_proxy()
    capture_pushes(proxy, monkeypatch)
    remote = uuid4()
    try:
        assert 'Unknown role' in (await call(proxy, proxy.register_remote_endpoint, {}, remote))['error']['remote']
        reply = await call(proxy, proxy.register_remote_endpoint, {'role': 'vtn'}, None)
        assert 'remote id' in reply['error']['remote']
        reply = await call(proxy, proxy.register_remote_endpoint, {'role': 'ven'}, remote)
        assert reply['error'] == {'remote': 'Registering a VEN needs at least a vtn_url.'}
        reply = await call(proxy, proxy.register_remote_endpoint, {'role': 'vtn', 'bind_host': '127.0.0.1', 'port': 0}, remote)
        assert 'requires HTTPS' in reply['error']['remote']                 # no TLS material and no explicit opt-out
        reply = await call(proxy, proxy.register_remote_endpoint, {**VTN_REGISTRATION, 'mode': 'loose'}, remote)
        assert 'Unknown mode' in reply['error']['remote']
        reply = await call(proxy, proxy.register_remote_endpoint, {
            **VTN_REGISTRATION, 'clients': [{'client_id': 'x', 'client_secret': 'y', 'role': 'admin'}]}, remote)
        assert 'Unknown client role' in reply['error']['remote']
        sink = await WebhookSink().start()                                  # answers, but is no VTN
        try:
            reply = await call(proxy, proxy.register_remote_endpoint, {
                'role': 'ven', 'vtn_url': f'http://127.0.0.1:{sink.port}', 'client_id': 'a', 'client_secret': 'b'}, remote)
            assert reply['error']['remote'] and reply['result'] == {}
        finally:
            await sink.stop()
        assert proxy.remotes == {} and proxy.keys == {} and proxy.remote_ids == {}
        reply = await proxy.read_resources_endpoint.__wrapped__(proxy, None, b'not json')
        assert json.loads(reply)['error'] == {'remote': 'Remote not registered.'}
        # Registering again under the same remote id replaces the listener.
        first = await call(proxy, proxy.register_remote_endpoint, VTN_REGISTRATION, remote)
        second = await call(proxy, proxy.register_remote_endpoint, {**VTN_REGISTRATION, 'mode': 'lenient'}, remote)
        assert first['error'] == {} and second['error'] == {} and len(proxy.remotes) == 1 and len(proxy.remote_ids) == 1
        assert (await call(proxy, proxy.describe_remote_endpoint, {}, remote))['result']['mode'] == 'lenient'
    finally:
        await proxy.stop()


async def test_pushes_carry_the_remote_id():
    proxy = make_proxy()
    proxy.send = mock.AsyncMock(return_value=True)
    remote, remote_id = object(), uuid4()
    proxy.remote_ids[id(remote)] = remote_id
    await proxy._push_object(remote, 'events', 'CREATE', {'id': 'e1', 'eventName': 'x'}, client_id=None)
    peer, message = proxy.send.await_args.args
    assert peer is proxy.peers[proxy.manager] and message.method_name == 'RECEIVE_OBJECTS' and message.remote_id == remote_id
    assert json.loads(message.payload) == {'result': {'events/e1': {
        'operation': 'CREATE', 'object': {'id': 'e1', 'eventName': 'x'}, 'client_id': None}}, 'error': {}}
    proxy.send = mock.AsyncMock(side_effect=OSError('manager gone'))
    await proxy._push(remote, 'RECEIVE_EVIDENCE', {})                       # a failed push is logged, not raised
    await proxy._push(object(), 'RECEIVE_EVIDENCE', {})                     # an unknown remote pushes nothing
    assert proxy.send.await_count == 1


def test_stop_stops_every_remote_before_the_ipc_server():
    async def main():
        proxy = make_proxy()
        stopped = []

        class Remote:
            def __init__(self, name):
                self.name = name

            async def stop(self):
                stopped.append(self.name)
                if self.name == 'failing':
                    raise RuntimeError('boom')
        proxy.keys = {'a': Remote('vtn'), 'b': Remote('failing'), 'c': Remote('ven')}
        await proxy.stop()
        assert stopped == ['vtn', 'failing', 'ven'] and not proxy.keys and not proxy.remotes and proxy._stopping
    asyncio.run(main())


def test_core_conformance_checks_pass_for_the_launched_proxy():
    """The proxy as a manager launches it from its manifest, held to PROTOCOL.md by the core's conformance tool."""
    conformance = pytest.importorskip('protocol_proxy.conformance')
    report = conformance.run(Manifest.load(MANIFEST), tls=True, timeout=30)
    assert report.ok, report.text()
    assert sum(1 for check in report.checks if check.passed and not check.skipped) >= 10, report.text()


def test_launched_proxy_serves_a_vtn_and_a_ven_to_a_real_manager():
    """End to end through the wire protocol: the proxy process launched from its manifest by the core's manager, a
    VTN and a VEN registered in it under two remote ids, and the pushes routed back by remote id."""
    conformance = pytest.importorskip('protocol_proxy.conformance')
    import gevent
    from protocol_proxy.ipc import ProtocolProxyMessage

    vtn_remote, ven_remote = uuid4(), uuid4()
    pushed = {vtn_remote: [], ven_remote: []}
    with conformance.Session(Manifest.load(MANIFEST), {}, {}, timeout=30) as session:
        for remote in pushed:
            for method in ('RECEIVE_OBJECTS', 'RECEIVE_EVIDENCE'):
                session.manager.register_callback(
                    lambda ipc, headers, raw, remote=remote, method=method: pushed[remote].append(
                        (method, json.loads(raw)['result'])), method, remote_id=remote)

        def request(method: str, body: dict, remote) -> dict:
            reply = session.manager.send(session.peer, ProtocolProxyMessage(
                method_name=method, payload=json.dumps(body).encode('utf8'), response_expected=True, remote_id=remote))
            return json.loads(reply.get(timeout=30))

        def wait_for(condition) -> bool:
            for _ in range(200):
                if condition():
                    return True
                gevent.sleep(0.05)
            return False

        reply = request('REGISTER_REMOTE', {**VTN_REGISTRATION, 'evidence': True}, vtn_remote)
        assert reply['error'] == {}, reply
        url = reply['result']['url']
        program = request('WRITE_RESOURCES', {'values': {'programs': {'programName': 'p'}}}, vtn_remote)['result']['programs']
        reply = request('REGISTER_REMOTE', {'role': 'ven', 'vtn_url': url, 'client_id': 'ven-1', 'client_secret': 's3cret',
                                            'ven_name': 'VEN-1', 'poll_interval': 0.1}, ven_remote)
        assert reply['error'] == {} and reply['result']['programs'] == 1, reply
        # The VEN's registration reached the VTN's caller, with evidence of the exchanges.
        assert wait_for(lambda: any(method == 'RECEIVE_OBJECTS' and next(iter(values)).startswith('vens/')
                                    for method, values in pushed[vtn_remote]))
        assert any(method == 'RECEIVE_EVIDENCE' and values['operation'] == 'createVen' and values['status'] == 201
                   for method, values in pushed[vtn_remote])
        # An event written at the VTN reaches the VEN's caller.
        event = request('WRITE_RESOURCES', {'values': {'events': event_for(program)}}, vtn_remote)['result']['events']
        assert wait_for(lambda: ('RECEIVE_OBJECTS', {f"events/{event['id']}": {'operation': 'CREATE', 'object': event}})
                        in pushed[ven_remote])
        assert not any(method == 'RECEIVE_EVIDENCE' for method, _ in pushed[ven_remote])     # not asked for
        # A report from the VEN's caller reaches the VTN's caller.
        report = request('WRITE_RESOURCES', {'values': {'reports': {'eventID': event['id'], 'resources': []}}},
                         ven_remote)['result']['reports']
        assert wait_for(lambda: any(method == 'RECEIVE_OBJECTS' and f"reports/{report['id']}" in values
                                    for method, values in pushed[vtn_remote]))
        assert request('READ_RESOURCES', {'topics': ['reports']}, vtn_remote)['result']['reports'] == [report]
        assert request('CLOSE_REMOTE', {}, ven_remote)['result'] == {'closed': True}
        assert request('CLOSE_REMOTE', {}, vtn_remote)['result'] == {'closed': True}
        assert session.exit_code() == 0
