"""The VEN role against the VTN role on a loopback: token, registration, polling, webhooks, reports, TLS."""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from protocol_proxy.protocol.openadr3 import (AGGREGATED_REPORT, VEN, VTN, VtnError, build_report, models,
                                              report_intervals, resolve_intervals)
from protocol_proxy.protocol.openadr3._http import TransportError
from protocol_proxy.protocol.openadr3.models import validate
from protocol_proxy.protocol.openadr3.testing import BL_CLIENT, VEN_CLIENT, EvidenceLog, loopback_vtn, self_signed_certificate

from tests.conftest import event_for

CREDENTIALS = {'client_id': VEN_CLIENT[0], 'client_secret': VEN_CLIENT[1]}


class Seen:
    """Collects what a VEN's callbacks are given and lets a test wait for it."""

    def __init__(self):
        self.items: list[tuple[str, str, str]] = []
        self._more = asyncio.Event()

    def event(self, operation: str, event: dict) -> None:
        self.items.append(('event', operation, event.get('eventName')))
        self._more.set()

    async def program(self, operation: str, program: dict) -> None:       # a coroutine callback works too
        self.items.append(('program', operation, program.get('programName')))
        self._more.set()

    async def wait(self, count: int, timeout: float = 5.0) -> list:
        async def enough():
            while len(self.items) < count:
                self._more.clear()
                await self._more.wait()
        await asyncio.wait_for(enough(), timeout)
        return self.items


async def test_token_discovery_registration_and_polling(vtn, evidence):
    program = await vtn.create_program({'programName': 'p'})
    await vtn.create_event(event_for(program, eventName='first'))
    seen, ven_evidence = Seen(), EvidenceLog()
    ven = VEN(vtn.url, **CREDENTIALS, ven_name='VEN-1', attributes=[{'type': 'LOCATION', 'values': ['roof']}],
              resources=[{'resourceName': 'R1', 'attributes': [{'type': 'CAPACITY', 'values': [5.0]}]},
                         {'resourceName': 'R2'}],
              poll_interval=0.05, on_event=seen.event, on_program=seen.program, evidence=ven_evidence)
    await ven.start()
    try:
        # Discovery through /auth/server, then the client-credentials grant, then the token on every request.
        operations = [exchange.operation for exchange in evidence.exchanges]
        assert operations[:2] == ['getAuthServerInfo', 'fetchToken'] and ven.token_url == f'{vtn.url}/auth/token'
        assert all(exchange.client_id == VEN_CLIENT[0] for exchange in evidence.exchanges[1:])
        # The ven and resource objects are created with the VEN forms and the client's identity.
        assert await vtn.vens() == [ven.ven] and ven.ven['venName'] == 'VEN-1' and ven.ven['clientID'] == VEN_CLIENT[0]
        assert ven.ven['attributes'] == [{'type': 'LOCATION', 'values': ['roof']}]
        assert {r['resourceName']: r.get('attributes') for r in await vtn.resources(venID=ven.ven['id'])} == \
            {'R1': [{'type': 'CAPACITY', 'values': [5.0]}], 'R2': None}
        assert evidence.last(operation='createVen').request_body.startswith(b'{"objectType": "VEN_VEN_REQUEST"')
        # The first poll delivered what was already there.
        assert seen.items == [('program', 'CREATE', 'p'), ('event', 'CREATE', 'first')]

        second = await vtn.create_event(event_for(program, eventName='second'))
        await seen.wait(3)
        await vtn.update_event(second['id'], event_for(program, eventName='second, changed'))
        await seen.wait(4)
        await vtn.delete_event(second['id'])
        await vtn.update_program(program['id'], {'programName': 'p, renamed'})
        await seen.wait(6)
        assert seen.items[2:4] == [('event', 'CREATE', 'second'), ('event', 'UPDATE', 'second, changed')]
        assert set(seen.items[4:]) == {('event', 'DELETE', 'second, changed'), ('program', 'UPDATE', 'p, renamed')}
        await asyncio.sleep(0.2)
        assert len(seen.items) == 6                         # unchanged objects are not announced again
        assert [e['eventName'] for e in ven.events.values()] == ['first'] and ven.last_poll is not None

        # The VEN's own evidence: outbound exchanges with what it sent and what came back.
        token_exchange = ven_evidence.find(operation='fetchToken')[0]
        assert (token_exchange.role, token_exchange.direction, token_exchange.status) == ('ven', 'outbound', 200)
        assert token_exchange.request_body == b'grant_type=client_credentials&client_id=ven-client&client_secret=ven-secret'
        assert token_exchange.peer.endswith(f':{vtn.bound_port}') and token_exchange.tls is None
        assert all(exchange.problems == [] for exchange in ven_evidence.exchanges)
        described = ven.describe()
        assert described['events'] == 1 and described['resources'] == ['R1', 'R2'] and described['last_error'] is None
    finally:
        await ven.stop()

    # Starting again finds the ven by name and updates what changed instead of creating a second one.
    again = VEN(vtn.url, **CREDENTIALS, ven_name='VEN-1', attributes=[{'type': 'LOCATION', 'values': ['cellar']}],
                resources=[{'resourceName': 'R1', 'attributes': [{'type': 'CAPACITY', 'values': [7.5]}]}],
                poll_interval=None)
    await again.start()
    try:
        assert len(await vtn.vens()) == 1 and again.ven['id'] == ven.ven['id']
        assert again.ven['attributes'] == [{'type': 'LOCATION', 'values': ['cellar']}]
        assert (await vtn.resources(resourceName='R1'))[0]['attributes'] == [{'type': 'CAPACITY', 'values': [7.5]}]
        assert sorted(again.resources) == ['R1', 'R2']
        await again.update_ven([{'type': 'LOCATION', 'values': ['attic']}])
        await again.set_resource('R3')
        await again.delete_resource('R2')
        assert (await vtn.vens())[0]['attributes'] == [{'type': 'LOCATION', 'values': ['attic']}]
        assert sorted(r['resourceName'] for r in await vtn.resources()) == ['R1', 'R3']
    finally:
        await again.stop()


async def test_webhook_subscription_and_delivery(vtn, evidence):
    program = await vtn.create_program({'programName': 'p'})
    seen, ven_evidence = Seen(), EvidenceLog()
    ven = VEN(vtn.url, **CREDENTIALS, ven_name='VEN-1', poll_interval=None, webhook=True, webhook_host='127.0.0.1',
              on_event=seen.event, on_program=seen.program, evidence=ven_evidence)
    await ven.start()
    try:
        assert ven.callback_url == f'http://127.0.0.1:{ven.webhook_bound_port}/notifications'
        stored = await vtn.subscriptions()
        assert stored == [ven.subscription] and stored[0]['clientID'] == VEN_CLIENT[0]
        operation = stored[0]['objectOperations'][0]
        assert operation['callbackUrl'] == ven.callback_url and operation['objects'] == ['PROGRAM', 'EVENT']
        assert operation['operations'] == ['CREATE', 'UPDATE', 'DELETE'] and operation['bearerToken']
        # The VTN challenged the callback URL and the VEN echoed the value (Definition, "Webhooks").
        challenge = ven_evidence.last(operation='webhookChallenge')
        assert (challenge.direction, challenge.method, challenge.status) == ('inbound', 'GET', 200)
        assert challenge.response_body.decode() == challenge.query.removeprefix('echo=')
        assert seen.items == [('program', 'CREATE', 'p')]

        event = await vtn.create_event(event_for(program, eventName='pushed'))
        await vtn.update_event(event['id'], event_for(program, eventName='pushed, changed'))
        await vtn.delete_event(event['id'])
        await vtn.notifier.drain()
        assert seen.items[1:] == [('event', 'CREATE', 'pushed'), ('event', 'UPDATE', 'pushed, changed'),
                                  ('event', 'DELETE', 'pushed, changed')]
        received = ven_evidence.find(operation='webhookNotification')
        assert len(received) == 3 and all(r.status == 200 and r.problems == [] and r.direction == 'inbound' for r in received)
        assert validate(models.Notification, __import__('json').loads(received[0].request_body))[1] == []
        await ven.poll()                                    # a poll after the notifications announces nothing new
        assert len(seen.items) == 4

        # A notification without the subscription's bearer token is refused and not applied.
        import aiohttp
        async with aiohttp.ClientSession() as session:
            body = {'objectType': 'EVENT', 'operation': 'CREATE', 'object': {'id': 'forged', 'eventName': 'forged'}}
            async with session.post(ven.callback_url, json=body) as response:
                assert response.status == 401
            async with session.post(ven.callback_url, json=body, headers={'Authorization': 'Bearer guess'}) as response:
                assert response.status == 401
            async with session.put(ven.callback_url) as response:
                assert response.status == 405
        assert len(seen.items) == 4 and 'forged' not in ven.events
        assert ven_evidence.find(operation='webhookNotification', status=401)[-1].problems
    finally:
        await ven.stop()
    assert await vtn.subscriptions() == []                  # stopping removes the subscription
    # A subscription left behind (a VEN that died) is replaced, not duplicated, on the next start.
    survivor = VEN(vtn.url, **CREDENTIALS, client_name='VEN-1', poll_interval=None, webhook=True,
                   webhook_host='127.0.0.1', webhook_program_id=program['id'])
    await survivor.start()
    port = survivor.webhook_bound_port
    await survivor._runner.cleanup()                        # die without unsubscribing
    await survivor._session.close()
    reborn = VEN(vtn.url, **CREDENTIALS, client_name='VEN-1', poll_interval=None, webhook=True,
                 webhook_host='127.0.0.1', webhook_port=port)
    await reborn.start()
    try:
        assert [s['id'] for s in await vtn.subscriptions()] == [reborn.subscription['id']]
    finally:
        await reborn.stop()


async def test_reports_from_report_descriptors(vtn):
    program = await vtn.create_program({'programName': 'p'})
    event = await vtn.create_event(event_for(program, reportDescriptors=[
        {'payloadType': 'USAGE', 'readingType': 'DIRECT_READ', 'units': 'KWH'},
        {'payloadType': 'DEMAND', 'units': 'KW', 'aggregate': True, 'startInterval': 1, 'numIntervals': 1}]))
    ven = VEN(vtn.url, **CREDENTIALS, ven_name='VEN-1', resources=[{'resourceName': 'R1'}, {'resourceName': 'R2'}],
              poll_interval=None)
    await ven.start()
    try:
        asked = []

        def reading(descriptor, resource_name, interval):
            asked.append((descriptor['payloadType'], resource_name, interval['id']))
            if resource_name == 'R2' and interval['id'] == 1:
                return None                                 # nothing to report
            return [1.5, 2.5] if descriptor['payloadType'] == 'DEMAND' else 10 * interval['id'] + len(resource_name)
        report = build_report(ven.events[event['id']], 'VEN-1', reading, resource_names=sorted(ven.resources),
                              report_name='usage')
        assert validate(models.ReportRequest, report)[1] == []
        assert asked == [('USAGE', 'R1', 0), ('USAGE', 'R1', 1), ('USAGE', 'R2', 0), ('USAGE', 'R2', 1),
                         ('DEMAND', AGGREGATED_REPORT, 1)]
        assert report['eventID'] == event['id'] and report['reportName'] == 'usage'
        assert report['payloadDescriptors'] == [
            {'objectType': 'REPORT_PAYLOAD_DESCRIPTOR', 'payloadType': 'USAGE', 'readingType': 'DIRECT_READ', 'units': 'KWH'},
            {'objectType': 'REPORT_PAYLOAD_DESCRIPTOR', 'payloadType': 'DEMAND', 'units': 'KW'}]
        assert report['resources'] == [
            {'resourceName': 'R1', 'intervals': [{'id': 0, 'payloads': [{'type': 'USAGE', 'values': [2]}]},
                                                 {'id': 1, 'payloads': [{'type': 'USAGE', 'values': [12]}]}]},
            {'resourceName': 'R2', 'intervals': [{'id': 0, 'payloads': [{'type': 'USAGE', 'values': [2]}]}]},
            {'resourceName': AGGREGATED_REPORT, 'intervals': [{'id': 1, 'payloads': [{'type': 'DEMAND', 'values': [1.5, 2.5]}]}]}]

        created = await ven.create_report(report)
        assert created['clientID'] == VEN_CLIENT[0] and await vtn.reports() == [created]
        del report['clientName']                            # filled in from the VEN's client name
        updated = await ven.update_report(created['id'], {**report, 'reportName': 'revised'})
        assert updated['reportName'] == 'revised' and updated['clientName'] == 'VEN-1'
        assert await ven.get_reports(eventID=event['id']) == [updated]
        with pytest.raises(VtnError) as refused:
            await ven.create_report({'eventID': event['id'], 'resources': 'none'})
        assert refused.value.status == 400 and refused.value.problem['title'] == 'Bad Request'
        assert (await ven.delete_report(created['id']))['id'] == created['id'] and await vtn.reports() == []
    finally:
        await ven.stop()


def test_report_intervals_and_event_timing():
    event = {'id': 'e', 'intervalPeriod': {'start': '2030-01-01T00:00:00Z', 'duration': 'PT1H'},
             'intervals': [{'id': n, 'payloads': []} for n in range(10)]}
    ids = lambda descriptor: [interval['id'] for interval in report_intervals(event, descriptor)]
    assert ids({'payloadType': 'USAGE'}) == list(range(10))
    assert ids({'payloadType': 'USAGE', 'startInterval': 5}) == [5, 6, 7, 8, 9]            # User Guide: "the last 5"
    assert ids({'payloadType': 'USAGE', 'startInterval': 1, 'numIntervals': 3}) == [1, 2, 3]
    assert ids({'payloadType': 'USAGE', 'numIntervals': 2}) == [8, 9]
    assert ids({'payloadType': 'USAGE', 'startInterval': 8, 'numIntervals': 5}) == [8, 9]
    resolved = resolve_intervals(event)
    assert resolved[3].start == datetime(2030, 1, 1, 3, tzinfo=timezone.utc) and resolved[3].duration == 3600
    assert resolved[-1].end == datetime(2030, 1, 1, 10, tzinfo=timezone.utc)
    mixed = resolve_intervals({'intervals': [
        {'id': 0, 'intervalPeriod': {'start': '0001-01-01', 'duration': 'PT15M'}, 'payloads': []},
        {'id': 1, 'payloads': []}]})
    assert mixed[0].start is None and mixed[0].duration == 900 and mixed[1].start is None and mixed[1].duration is None
    # A report-only event has one interval of the VEN's own.
    report = build_report({'id': 'e', 'intervalPeriod': {'start': '2030-01-01T00:00:00Z', 'duration': 'PT1H'},
                           'reportDescriptors': [{'payloadType': 'STORAGE_CHARGE_LEVEL'}]}, 'c',
                          lambda descriptor, resource, interval: 0.8 if interval is None else None, resource_names=['R'])
    assert report['resources'] == [{'resourceName': 'R', 'intervals': [{
        'id': 0, 'intervalPeriod': {'start': '2030-01-01T00:00:00Z', 'duration': 'PT1H'},
        'payloads': [{'type': 'STORAGE_CHARGE_LEVEL', 'values': [0.8]}]}]}]


async def test_expired_tokens_are_replaced():
    now = [datetime(2030, 1, 1, tzinfo=timezone.utc)]
    evidence = EvidenceLog()
    async with loopback_vtn(clock=lambda: now[0], token_lifetime=600, evidence=evidence) as vtn:
        await vtn.create_program({'programName': 'p'})
        ven = VEN(vtn.url, **CREDENTIALS, poll_interval=None)
        await ven.start()
        try:
            first = ven._token
            now[0] += timedelta(seconds=601)                # the VTN's clock passes the token's life; the VEN's has not
            assert [p['programName'] for p in await ven.get_programs()] == ['p']
            assert ven._token != first
            statuses = [exchange.status for exchange in evidence.exchanges][-3:]
            assert statuses == [401, 200, 200]              # refused, new token, retried
            ven._token_expires = 0                          # the VEN's own clock says the token is about to expire
            second = ven._token
            await ven.get_programs()
            assert ven._token != second and evidence.exchanges[-1].status == 200
        finally:
            await ven.stop()


async def test_errors_are_reported_not_swallowed(vtn):
    with pytest.raises(VtnError) as refused:
        await VEN(vtn.url, client_id=VEN_CLIENT[0], client_secret='wrong', poll_interval=None).start()
    assert refused.value.status == 401 and refused.value.problem['error'] == 'invalid_client'
    with pytest.raises(VtnError) as refused:                # no credentials, and this VTN wants a token
        await VEN(vtn.url, poll_interval=None).start()
    assert refused.value.status == 401
    closed_port = vtn.bound_port
    errors, evidence = [], EvidenceLog()
    ven = VEN(vtn.url, **CREDENTIALS, poll_interval=0.05, on_error=errors.append, evidence=evidence, request_timeout=2)
    await ven.start()
    try:
        await vtn.stop()
        for _ in range(100):
            if errors:
                break
            await asyncio.sleep(0.05)
        assert errors and isinstance(errors[0], TransportError) and ven.last_error
        failed = evidence.exchanges[-1]
        assert failed.status is None and failed.error and failed.path == '/programs' and str(closed_port) in failed.url
    finally:
        await ven.stop()


async def test_a_ven_without_credentials_reads_a_non_authenticating_vtn():
    """Definition, "Non-Authenticating VTNs"."""
    evidence = EvidenceLog()
    async with loopback_vtn(anonymous_scopes={'read_targets'}, evidence=evidence) as vtn:
        program = await vtn.create_program({'programName': 'public tariff'})
        await vtn.create_event(event_for(program, eventName='prices'))
        seen = Seen()
        ven = VEN(vtn.url, poll_interval=None, on_event=seen.event)
        await ven.start()
        try:
            assert seen.items == [('event', 'CREATE', 'prices')]
            assert [exchange.operation for exchange in evidence.exchanges] == ['searchAllPrograms', 'searchAllEvents']
            assert 'Authorization' not in evidence.exchanges[0].request_headers
        finally:
            await ven.stop()


async def test_pagination_reads_every_page(vtn):
    program = await vtn.create_program({'programName': 'p'})
    for n in range(120):
        await vtn.create_event({'programID': program['id'], 'eventName': f'event-{n}'})
    ven = VEN(vtn.url, **CREDENTIALS, poll_interval=None)
    await ven.start()
    try:
        assert [e['eventName'] for e in ven.events.values()] == [f'event-{n}' for n in range(120)]
        assert len(await ven.get_events(programID=program['id'])) == 120
    finally:
        await ven.stop()


async def test_tls_between_ven_and_vtn_including_the_webhook(tmp_path):
    pytest.importorskip('cryptography')
    certificate, key = self_signed_certificate(tmp_path)
    vtn_evidence, ven_evidence = EvidenceLog(), EvidenceLog()
    import ssl
    vtn = VTN('127.0.0.1', 0, cert_path=certificate, key_path=key, evidence=vtn_evidence,
              webhook_ssl=ssl.create_default_context(cafile=certificate), webhook_retry_delays=())
    await vtn.start()
    try:
        await vtn.register_client(*VEN_CLIENT)
        program = await vtn.create_program({'programName': 'p'})
        # Verification is on by default: a VEN that does not know the VTN's CA refuses to talk to it.
        with pytest.raises(TransportError):
            await VEN(vtn.url, **CREDENTIALS, poll_interval=None).start()
        unverified = VEN(vtn.url, **CREDENTIALS, poll_interval=None, verify=False)
        await unverified.start()
        await unverified.stop()
        seen = Seen()
        ven = VEN(vtn.url, **CREDENTIALS, client_name='VEN-1', poll_interval=None, ca_path=certificate, webhook=True,
                  webhook_host='127.0.0.1', webhook_cert_path=certificate, webhook_key_path=key, on_event=seen.event,
                  evidence=ven_evidence)
        await ven.start()
        try:
            assert ven.callback_url.startswith('https://127.0.0.1:')
            await vtn.create_event(event_for(program, eventName='over TLS'))
            await vtn.notifier.drain()
            assert seen.items == [('event', 'CREATE', 'over TLS')]
            for exchange in (ven_evidence.last(operation='fetchToken'), ven_evidence.last(operation='webhookNotification'),
                             vtn_evidence.last(operation='webhookNotification'), vtn_evidence.last(operation='createSubscription')):
                assert exchange.tls is not None and exchange.tls.version in ('TLSv1.2', 'TLSv1.3'), exchange.operation
            outbound = ven_evidence.last(operation='fetchToken')
            import hashlib
            binary = ssl.PEM_cert_to_DER_cert(open(certificate).read())
            assert outbound.tls.peer_certificate_sha256 == hashlib.sha256(binary).hexdigest()
        finally:
            await ven.stop()
    finally:
        await vtn.stop()
