"""Interoperability with an independent implementation: the ElaadNL ``openadr3-client`` package (Apache-2.0), whose
VEN and BL clients are driven against this package's VTN over TLS. Skipped when that package is not installed."""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

pytest.importorskip('openadr3_client', reason='openadr3-client is not installed')
pytest.importorskip('cryptography')

from openadr3_client._models.common.interval import Interval                                    # noqa: E402
from openadr3_client._models.common.interval_period import IntervalPeriod                       # noqa: E402
from openadr3_client.bl.http_factory import BusinessLogicHttpClientFactory                      # noqa: E402
from openadr3_client.oadr310._vtn.interfaces.filters import PaginationFilter, TargetFilter      # noqa: E402
from openadr3_client.oadr310.models.event.event import EventUpdate, NewEvent                    # noqa: E402
from openadr3_client.oadr310.models.event.event_payload import (EventPayload,                   # noqa: E402
                                                                EventPayloadDescriptor, EventPayloadType)
from openadr3_client.oadr310.models.program.program import NewProgram                           # noqa: E402
from openadr3_client.oadr310.models.report.report import NewReport, ReportResource              # noqa: E402
from openadr3_client.oadr310.models.report.report_payload import ReportPayload                  # noqa: E402
from openadr3_client.oadr310.models.resource.resource import NewResourceVenRequest              # noqa: E402
from openadr3_client.oadr310.models.ven.ven import NewVenVenRequest, VenUpdateBlRequest         # noqa: E402
from openadr3_client.ven.http_factory import VirtualEndNodeHttpClientFactory                    # noqa: E402
from openadr3_client.version import OADRVersion                                                 # noqa: E402
from requests import HTTPError                                                                  # noqa: E402

from protocol_proxy.protocol.openadr3 import models                                             # noqa: E402
from protocol_proxy.protocol.openadr3.models import validate                                    # noqa: E402
from protocol_proxy.protocol.openadr3.testing import (BL_CLIENT, VEN_CLIENT, EvidenceLog,       # noqa: E402
                                                      loopback_vtn, self_signed_certificate)

START = datetime(2030, 1, 1, tzinfo=timezone.utc)


def drive(url: str, ca: Path) -> dict:
    """Everything the two clients do, in the order a deployment would: synchronous, so run in a thread."""
    options = {'vtn_base_url': url, 'version': OADRVersion.OADR_310, 'verify_vtn_tls_certificate': ca}
    bl = BusinessLogicHttpClientFactory.create_http_bl_client(client_id=BL_CLIENT[0], client_secret=BL_CLIENT[1], **options)
    ven = VirtualEndNodeHttpClientFactory.create_http_ven_client(client_id=VEN_CLIENT[0], client_secret=VEN_CLIENT[1],
                                                                 **options)
    seen: dict = {}
    seen['token_url'] = str(bl.auth.get_auth_server().token_url)
    program = bl.programs.create_program(new_program=NewProgram(
        program_name='interop', interval_period=IntervalPeriod(start=START, duration=timedelta(hours=1))))
    seen['program'] = program

    def new_event(name: str, targets) -> NewEvent:
        return NewEvent(programID=program.id, event_name=name, priority=1, targets=targets,
                        payload_descriptors=(EventPayloadDescriptor(payload_type=EventPayloadType.PRICE, currency='EUR'),),
                        interval_period=IntervalPeriod(start=START, duration=timedelta(minutes=5)),
                        intervals=(Interval(id=0, interval_period=None,
                                            payloads=(EventPayload(type=EventPayloadType.PRICE, values=(2.5,)),)),))
    event = bl.events.create_event(new_event=new_event('for group-1', ('group-1', 'elsewhere')))
    bl.events.create_event(new_event=new_event('for others', ('group-2',)))
    for n in range(3):
        bl.events.create_event(new_event=new_event(f'open-{n}', None))
    seen['event'] = event

    names = lambda events: [item.event_name for item in events]
    seen['ven events before grant'] = names(ven.events.get_events(target=None, pagination=None, program_id=None))
    registered = ven.vens.create_ven(new_ven=NewVenVenRequest(ven_name='interop-ven'))
    seen['ven'] = registered
    seen['ven finds itself'] = [item.id for item in ven.vens.get_vens(ven_name='interop-ven', target=None, pagination=None)]
    granted = bl.vens.update_ven_by_id(ven_id=registered.id, updated_ven=VenUpdateBlRequest(
        ven_name='interop-ven', clientID=VEN_CLIENT[0], targets=('group-1',)))
    seen['granted'] = granted.targets
    resource = ven.resources.create_resource(new_resource=NewResourceVenRequest(resource_name='r1', venID=registered.id))
    seen['resource'] = resource
    seen['ven events after grant'] = names(ven.events.get_events(target=None, pagination=None, program_id=program.id))
    seen['ven events by target'] = [(item.event_name, item.targets) for item in ven.events.get_events(
        target=TargetFilter(targets=['group-1']), pagination=None, program_id=None)]
    seen['ven events page'] = names(ven.events.get_events(target=None, pagination=PaginationFilter(skip=1, limit=2),
                                                          program_id=None))
    seen['ven event by id'] = ven.events.get_event_by_id(event.id).targets
    seen['ven programs'] = [item.program_name for item in ven.programs.get_programs(target=None, pagination=None)]

    report = ven.reports.create_report(new_report=NewReport(
        eventID=event.id, client_name='interop-ven', report_name='usage',
        resources=(ReportResource(resource_name='r1', intervals=(Interval(
            id=0, interval_period=IntervalPeriod(start=START, duration=timedelta(minutes=5)),
            payloads=(ReportPayload(type='USAGE', values=(1.5,)),)),)),)))
    seen['report'] = report
    seen['bl reports'] = [item.id for item in bl.reports.get_reports(pagination=None, program_id=program.id,
                                                                    event_id=event.id, client_name='interop-ven')]
    seen['ven subscriptions'] = ven.subscriptions.get_subscriptions(pagination=None, program_id=None, client_name=None,
                                                                   objects=None)
    try:
        ven.notifiers.get_notifiers()
    except HTTPError as error:
        seen['ven notifiers'] = error.response.status_code
    try:
        bl.events.create_event(new_event=NewEvent(programID='no-such-program', event_name='orphan'))
    except HTTPError as error:
        seen['orphan event'] = (error.response.status_code, error.response.json())
    updated = bl.events.update_event_by_id(event_id=event.id, updated_event=EventUpdate(programID=program.id,
                                                                                       event_name='renamed'))
    seen['updated'] = (updated.event_name, updated.targets, updated.created_date_time == event.created_date_time)
    seen['deleted report'] = ven.reports.delete_report_by_id(report.id).id
    seen['deleted event'] = bl.events.delete_event_by_id(event.id).id
    seen['deleted ven'] = ven.vens.delete_ven_by_id(registered.id).id
    seen['resources left'] = len(ven.resources.get_resources(ven_id=None, resource_name=None, target=None, pagination=None))
    return seen


async def test_elaadnl_ven_and_bl_clients_against_the_vtn(tmp_path, monkeypatch):
    certificate, key = self_signed_certificate(tmp_path)
    # openadr3-client 2.4.2 verifies the token request against the default trust store whatever
    # verify_vtn_tls_certificate says, so the test CA is also given the way requests reads it from the environment.
    monkeypatch.setenv('REQUESTS_CA_BUNDLE', certificate)
    evidence = EvidenceLog()
    async with loopback_vtn(evidence=evidence, allow_plain_http=False, cert_path=certificate, key_path=key) as vtn:
        try:
            seen = await asyncio.to_thread(drive, vtn.url, Path(certificate))
        except TypeError as error:          # a later release of the client with different signatures
            pytest.skip(f'openadr3-client has changed its interface: {error}')
        remaining = {kind: len(await vtn.list(kind)) for kind in ('program', 'event', 'report', 'ven', 'resource')}

    assert seen['token_url'] == f'{vtn.url}/auth/token'
    assert seen['program'].program_name == 'interop' and seen['event'].targets == ('group-1', 'elsewhere')
    # Object privacy as the client experiences it.
    assert seen['ven events before grant'] == ['open-0', 'open-1', 'open-2']
    assert seen['ven'].client_id == VEN_CLIENT[0] and seen['ven finds itself'] == [seen['ven'].id]
    assert seen['granted'] == ('group-1',) and seen['resource'].ven_id == seen['ven'].id
    assert seen['ven events after grant'] == ['for group-1', 'open-0', 'open-1', 'open-2']
    assert seen['ven events by target'] == [('for group-1', ('group-1',))]         # the other target stays hidden
    assert seen['ven events page'] == ['open-0', 'open-1'] and seen['ven event by id'] == ('group-1',)
    assert seen['ven programs'] == ['interop']
    assert seen['report'].client_id == VEN_CLIENT[0] and seen['bl reports'] == [seen['report'].id]
    assert seen['ven subscriptions'] == ()
    assert seen['ven notifiers'] == 403                                 # the YAML asks read_all of GET /notifiers
    assert seen['orphan event'][0] == 409 and validate(models.Problem, seen['orphan event'][1])[1] == []
    assert seen['updated'] == ('renamed', None, True)
    assert seen['deleted report'] == seen['report'].id and seen['deleted event'] == seen['event'].id
    assert seen['deleted ven'] == seen['ven'].id and seen['resources left'] == 0
    assert remaining == {'program': 1, 'event': 4, 'report': 0, 'ven': 0, 'resource': 0}

    # What the evidence shows about the client's requests.
    tokens = evidence.find(operation='fetchToken')
    assert tokens and all(t.status == 200 and t.request_body == b'grant_type=client_credentials' for t in tokens)
    assert all(t.request_headers['Authorization'].startswith('Basic ') and t.tls.version.startswith('TLSv1.') for t in tokens)
    unexpected = [(e.operation, e.status) for e in evidence.exchanges if e.status >= 400
                  and (e.operation, e.status) not in (('listAllNotifiers', 403), ('createEvent', 409))]
    assert unexpected == []
    # The client writes null for every property it leaves unset, including ones the YAML does not mark nullable;
    # that is tolerated and reported, and is the only kind of problem its requests have.
    problems = sorted({problem for e in evidence.exchanges if e.status < 400 for problem in e.problems})
    assert problems and all('null is not allowed' in problem for problem in problems), problems
    sent = json.loads(evidence.find(operation='createProgram')[0].request_body)
    assert sent['intervalPeriod']['randomizeStart'] is None
    stored = json.loads(evidence.find(operation='createProgram')[0].response_body)
    assert 'randomizeStart' not in stored['intervalPeriod'] and validate(models.Program, stored)[1] == []
