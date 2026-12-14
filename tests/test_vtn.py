"""The VTN role over HTTP on a loopback listener: authentication and scopes, the objects, filters and pagination,
object privacy, problem responses, strict and lenient modes, evidence, notifications and the local API."""
from __future__ import annotations

import base64
import ssl
import warnings
from datetime import datetime, timedelta, timezone

import aiohttp
import pytest

from protocol_proxy.protocol.openadr3 import VTN, MemoryStore, Rejected, models
from protocol_proxy.protocol.openadr3.models import validate
from protocol_proxy.protocol.openadr3.testing import (BL_CLIENT, VEN_CLIENT, EvidenceLog, WebhookSink, loopback_vtn,
                                                      self_signed_certificate)

from tests.conftest import OTHER_VEN, Api, event_for, report_for


def is_problem(body, status: int) -> bool:
    return validate(models.Problem, body)[1] == [] and body['status'] == status and bool(body['title'])


# ---- authentication ------------------------------------------------------------------------------------------------
async def test_auth_server_names_the_token_endpoint(vtn, api):
    status, body = await api.get('/auth/server', who=None)
    assert status == 200 and body == {'tokenURL': f'{vtn.url}/auth/token'}
    assert validate(models.AuthServerInfo, body)[1] == []


async def test_token_grant_from_form_and_from_basic_authentication(vtn, api):
    form = {'grant_type': 'client_credentials', 'client_id': VEN_CLIENT[0], 'client_secret': VEN_CLIENT[1]}
    status, body = await api.form('/auth/token', form)
    assert status == 200 and validate(models.ClientCredentialResponse, body)[1] == []
    assert body['token_type'] == 'Bearer' and body['expires_in'] == 3600
    assert set(body['scope'].split()) == {'read_targets', 'read_ven_objects', 'write_reports', 'write_subscriptions',
                                          'write_vens'}
    basic = base64.b64encode(f'{BL_CLIENT[0]}:{BL_CLIENT[1]}'.encode()).decode()
    status, body = await api.form('/auth/token', {'grant_type': 'client_credentials'},
                                  headers={'Authorization': f'Basic {basic}'})
    assert status == 200 and 'read_all' in body['scope'].split()
    api.tokens['bl'] = body['access_token']
    assert (await api.get('/programs'))[0] == 200


async def test_token_errors_follow_rfc_6749(vtn, api):
    good = {'grant_type': 'client_credentials', 'client_id': VEN_CLIENT[0], 'client_secret': VEN_CLIENT[1]}
    status, body = await api.form('/auth/token', {**good, 'client_secret': 'wrong'})
    assert status == 401 and body['error'] == 'invalid_client' and is_problem(body, 401)
    assert validate(models.AuthError, body)[1] == []
    status, body = await api.form('/auth/token', {**good, 'client_id': 'nobody'})
    assert status == 401 and body['error'] == 'invalid_client'
    status, body = await api.form('/auth/token', {'grant_type': 'client_credentials', 'client_id': VEN_CLIENT[0]})
    assert status == 400 and body['error'] == 'invalid_request' and 'client_secret' in body['error_description']
    status, body = await api.form('/auth/token', {**good, 'grant_type': 'password'})
    assert status == 400 and body['error'] == 'unsupported_grant_type'
    status, body = await api.form('/auth/token', {**good, 'scope': 'read_targets write_events'})
    assert status == 400 and body['error'] == 'invalid_scope' and 'write_events' in body['error_description']
    status, body = await api.call('POST', '/auth/token', None, body=good)       # JSON instead of a form
    assert status == 400 and body['error'] == 'invalid_request'


async def test_token_scope_can_be_narrowed(vtn, api):
    status, body = await api.form('/auth/token', {'grant_type': 'client_credentials', 'client_id': VEN_CLIENT[0],
                                                  'client_secret': VEN_CLIENT[1], 'scope': 'read_targets'})
    assert status == 200 and body['scope'] == 'read_targets'
    api.tokens['ven'] = body['access_token']
    assert (await api.get('/programs', 'ven'))[0] == 200
    status, body = await api.get('/vens', 'ven')
    assert status == 403 and is_problem(body, 403) and 'read_ven_objects' in body['detail']


async def test_requests_need_a_valid_unexpired_token(evidence):
    now = [datetime(2030, 1, 1, tzinfo=timezone.utc)]
    async with loopback_vtn(clock=lambda: now[0], token_lifetime=600) as vtn, aiohttp.ClientSession() as session:
        api = Api(vtn, session)
        status, body = await api.get('/programs', who=None)
        assert status == 401 and is_problem(body, 401)
        status, body = await api.call('GET', '/programs', None, headers={'Authorization': 'Bearer made-up'})
        assert status == 401 and is_problem(body, 401)
        status, body = await api.call('GET', '/programs', None, headers={'Authorization': 'Basic abc'})
        assert status == 401
        assert (await api.get('/programs', 'ven'))[0] == 200
        now[0] += timedelta(seconds=601)
        status, body = await api.get('/programs', 'ven')
        assert status == 401 and 'expired' in body['detail']
        assert await vtn.store.list('token') == []          # the expired token was removed when it was met
        for _ in range(3):
            api.tokens.clear()
            await api.token('ven')
            now[0] += timedelta(seconds=601)
        await api.token('bl')
        api.tokens.pop('ven')
        await api.token('ven')
        assert len(await vtn.store.list('token')) == 2      # a client's expired tokens go when it gets a new one


async def test_external_token_endpoint_and_anonymous_vens():
    async with loopback_vtn(token_url='https://auth.example.com/token', anonymous_scopes={'read_targets'}) as vtn, \
            aiohttp.ClientSession() as session:
        api = Api(vtn, session)
        assert (await api.get('/auth/server', None))[1] == {'tokenURL': 'https://auth.example.com/token'}
        status, body = await api.form('/auth/token', {'grant_type': 'client_credentials'})
        assert status == 501 and is_problem(body, 501)
        await vtn.create_program({'programName': 'public'})
        await vtn.create_program({'programName': 'private', 'targets': ['group-1']})
        status, body = await api.get('/programs', None)
        assert status == 200 and [program['programName'] for program in body] == ['public']
        assert (await api.get('/vens', None))[0] == 403
        assert (await api.post('/programs', {'programName': 'x'}, None))[0] == 403


async def test_scopes_of_the_definition_are_enforced(vtn, api):
    program = await vtn.create_program({'programName': 'p'})
    event = await vtn.create_event(event_for(program))
    for method, path, body in (('POST', '/programs', {'programName': 'q'}), ('PUT', f"/programs/{program['id']}", {}),
                               ('DELETE', f"/programs/{program['id']}", None), ('POST', '/events', event_for(program)),
                               ('PUT', f"/events/{event['id']}", {}), ('DELETE', f"/events/{event['id']}", None)):
        status, problem = await api.call(method, path, 'ven', body=body)
        assert status == 403 and is_problem(problem, 403), (method, path)
    status, problem = await api.post('/reports', report_for(event))             # "only VENs can write to reports"
    assert status == 403 and 'write_reports' in problem['detail']
    for path in ('/programs', '/events', '/reports', '/subscriptions', '/vens', '/resources'):
        assert (await api.get(path))[0] == 200 and (await api.get(path, 'ven'))[0] == 200


async def test_notifiers_and_the_mqtt_topic_paths(vtn, api):
    status, body = await api.get('/notifiers')
    assert status == 200 and body == {'WEBHOOK': True} and validate(models.NotifiersResponse, body)[1] == []
    assert (await api.get('/notifiers', 'ven'))[0] == 403           # the YAML names read_all on this operation
    vtn.scope_overrides['listAllNotifiers'] = 'read_targets'
    assert (await api.get('/notifiers', 'ven'))[0] == 200
    for path in ('/notifiers/mqtt/topics/programs', '/notifiers/mqtt/topics/programs/p1/events',
                 '/notifiers/mqtt/topics/vens/v1/resources', '/notifiers/mqtt/topics/reports'):
        status, body = await api.get(path)
        assert status == 404 and is_problem(body, 404) and 'MQTT' in body['detail']
    assert (await api.get('/notifiers/mqtt/topics/events', 'ven'))[0] == 403    # read_bl: business logic only
    assert (await api.get('/notifiers/mqtt/topics/vens/v1', None))[0] == 401


async def test_unknown_paths_and_methods(vtn, api):
    status, body = await api.get('/nothing')
    assert status == 404 and is_problem(body, 404) and body['detail'] == 'Unrecognized URL'
    status, body = await api.call('PATCH', '/programs')
    assert status == 405 and is_problem(body, 405)
    status, body = await api.delete('/programs')
    assert status == 405


async def test_base_path():
    async with loopback_vtn(base_path='openadr3/3.1.0') as vtn, aiohttp.ClientSession() as session:
        api = Api(vtn, session)
        assert vtn.url.endswith('/openadr3/3.1.0')
        assert (await api.get('/auth/server', None))[1]['tokenURL'] == f'{vtn.url}/auth/token'
        assert (await api.get('/programs'))[0] == 200
        async with session.get(vtn.url.replace('/openadr3/3.1.0', '') + '/programs') as response:
            assert response.status == 404


# ---- programs and events -------------------------------------------------------------------------------------------
async def test_program_lifecycle(vtn, api):
    request = {'programName': 'ResTOU', 'programDescriptions': [{'URL': 'https://example.com/tou'}],
               'payloadDescriptors': [{'objectType': 'EVENT_PAYLOAD_DESCRIPTOR', 'payloadType': 'PRICE'}],
               'id': 'chosen-by-client', 'createdDateTime': '2000-01-01T00:00:00Z', 'objectType': 'EVENT'}
    status, created = await api.post('/programs', request)
    assert status == 201 and validate(models.Program, created)[1] == []
    # Definition, "POST and PUT": id, createdDateTime, modificationDateTime and objectType in the body are ignored.
    assert created['id'] != 'chosen-by-client' and created['objectType'] == 'PROGRAM'
    assert created['createdDateTime'] == created['modificationDateTime'] != '2000-01-01T00:00:00Z'
    assert created['programName'] == 'ResTOU' and 'targets' not in created

    assert (await api.get(f"/programs/{created['id']}"))[1] == created
    assert (await api.get('/programs'))[1] == [created]

    status, updated = await api.put(f"/programs/{created['id']}", {'programName': 'ResTOU-2'})
    assert status == 200 and updated['programName'] == 'ResTOU-2' and 'programDescriptions' not in updated
    assert updated['id'] == created['id'] and updated['createdDateTime'] == created['createdDateTime']
    assert updated['modificationDateTime'] >= created['modificationDateTime']

    status, deleted = await api.delete(f"/programs/{created['id']}")
    assert status == 200 and deleted == updated
    for call in (api.get(f"/programs/{created['id']}"), api.put(f"/programs/{created['id']}", {'programName': 'x'}),
                 api.delete(f"/programs/{created['id']}")):
        status, body = await call
        assert status == 404 and is_problem(body, 404)


async def test_names_are_unique_and_references_must_exist(vtn, api):
    status, program = await api.post('/programs', {'programName': 'one'})
    status, body = await api.post('/programs', {'programName': 'one'})
    assert status == 409 and is_problem(body, 409)
    status, other = await api.post('/programs', {'programName': 'two'})
    assert (await api.put(f"/programs/{other['id']}", {'programName': 'one'}))[0] == 409
    assert (await api.put(f"/programs/{other['id']}", {'programName': 'two'}))[0] == 200       # its own name
    status, body = await api.post('/events', {'programID': 'missing'})
    assert status == 409 and 'programID' in body['detail']
    assert (await api.post('/events', {'programID': program['id']}))[0] == 201


async def test_bodies_that_are_refused(vtn, api, evidence):
    for body in ({}, {'programName': ''}, {'programName': 'p', 'targets': 'group-1'},
                 {'programName': 'p', 'intervalPeriod': {'duration': 'one hour'}}):
        status, problem = await api.post('/programs', body)
        assert status == 400 and is_problem(problem, 400), body
    assert evidence.find(operation='createProgram')[0].problems == ['programName: Field required']
    status, problem = await api.call('POST', '/programs', data=b'{not json', headers={'Content-Type': 'application/json'})
    assert status == 400 and 'not JSON' in problem['detail']
    status, problem = await api.call('POST', '/programs', data=b'[1]', headers={'Content-Type': 'application/json'})
    assert status == 400 and 'not a JSON object' in problem['detail']
    status, problem = await api.call('POST', '/programs', data=b'{"programName": "p"}',
                                     headers={'Content-Type': 'text/plain'})
    assert status == 400 and 'Content-Type' in problem['detail']
    assert await vtn.programs() == []


async def test_event_filters_and_pagination(vtn, api):
    first = await vtn.create_program({'programName': 'first'})
    second = await vtn.create_program({'programName': 'second'})
    events = [await vtn.create_event(event_for(first if n % 2 == 0 else second, eventName=f'event-{n}')) for n in range(7)]
    status, found = await api.get('/events')
    assert status == 200 and [event['id'] for event in found] == [event['id'] for event in events]
    status, found = await api.get('/events', programID=second['id'])
    assert [event['eventName'] for event in found] == ['event-1', 'event-3', 'event-5']
    status, found = await api.get('/events', skip=2, limit=3)
    assert [event['eventName'] for event in found] == ['event-2', 'event-3', 'event-4']
    status, found = await api.get('/events', programID=first['id'], skip=1, limit=2)
    assert [event['eventName'] for event in found] == ['event-2', 'event-4']
    assert (await api.get('/events', skip=7))[1] == [] and (await api.get('/events', limit=0))[1] == []
    assert len((await api.get('/events', limit=50))[1]) == 7
    for params in ({'limit': 51}, {'limit': -1}, {'skip': -1}, {'skip': 'two'}, {'active': 'maybe'}):
        status, problem = await api.get('/events', **params)
        assert status == 400 and is_problem(problem, 400), params


async def test_active_ignores_events_that_have_transpired():
    now = datetime(2030, 6, 1, 12, 0, tzinfo=timezone.utc)
    async with loopback_vtn(clock=lambda: now) as vtn, aiohttp.ClientSession() as session:
        api = Api(vtn, session)
        program = await vtn.create_program({'programName': 'p'})
        cases = {
            'past': {'intervalPeriod': {'start': '2030-06-01T08:00:00Z', 'duration': 'PT1H'}},
            'running': {'intervalPeriod': {'start': '2030-06-01T11:00:00Z', 'duration': 'PT1H'}},     # two intervals
            'future': {'intervalPeriod': {'start': '2030-07-01T00:00:00Z', 'duration': 'PT1H'}},
            'now-forever': {'intervalPeriod': {'start': '0001-01-01T00:00:00Z', 'duration': 'P9999Y'}},
            'looping': {'intervalPeriod': {'start': '2030-06-01T08:00:00Z', 'duration': 'PT1H'}, 'duration': 'P9999Y'},
            'untimed': {'intervalPeriod': None},
            'own-periods-past': {'intervalPeriod': None, 'intervals': [
                {'id': 0, 'intervalPeriod': {'start': '2030-06-01T01:00:00Z', 'duration': 'PT2H'}, 'payloads': []},
                {'id': 1, 'intervalPeriod': {'duration': 'PT30M'}, 'payloads': []}]},
        }
        for name, changes in cases.items():
            event = event_for(program, eventName=name, **changes)
            if event['intervalPeriod'] is None:
                del event['intervalPeriod']
            await vtn.create_event(event)
        status, found = await api.get('/events', 'ven', active='true')
        assert status == 200
        assert [event['eventName'] for event in found] == ['running', 'future', 'now-forever', 'looping', 'untimed']
        assert len((await api.get('/events', 'ven', active='false'))[1]) == len(cases)
        assert len((await api.get('/events', 'ven'))[1]) == len(cases)


# ---- object privacy -------------------------------------------------------------------------------------------------
async def test_targeting_decides_what_a_ven_reads(vtn, api):
    """Definition, "program and event objects - targeting", with the User Guide's "Dynamic Targeting" flow."""
    program = await vtn.create_program({'programName': 'p'})
    private = await vtn.create_program({'programName': 'for group-1', 'targets': ['group-1']})
    names = {'open': None, 'mine': ['ven_0999'], 'group': ['group1', 'group2'], 'resource': ['resource_0999'],
             'theirs': ['ven_0001'], 'mixed': ['ven_0999', 'ven_0001']}
    events = {name: await vtn.create_event(event_for(program, eventName=name, **({'targets': t} if t else {})))
              for name, t in names.items()}

    async def seen(who, **params):
        status, found = await api.get('/events', who, **params)
        assert status == 200
        return {event['eventName']: event.get('targets') for event in found}

    # Before BL grants anything the VEN sees only what carries no targets.
    assert await seen('ven') == {'open': None}
    assert [p['programName'] for p in (await api.get('/programs', 'ven'))[1]] == ['p']
    assert (await api.get(f"/events/{events['mine']['id']}", 'ven'))[0] == 404
    assert await seen('ven', targets='ven_0999') == {}

    status, ven = await api.post('/vens', {'objectType': 'BL_VEN_REQUEST', 'clientID': VEN_CLIENT[0],
                                           'venName': 'VENID_0999', 'targets': ['ven_0999', 'group1', 'areaX']})
    assert status == 201 and ven['objectType'] == 'VEN' and validate(models.Ven, ven)[1] == []
    status, resource = await api.post('/resources', {'objectType': 'BL_RESOURCE_REQUEST', 'clientID': VEN_CLIENT[0],
                                                     'resourceName': 'RESOURCE_0999', 'venID': ven['id'],
                                                     'targets': ['resource_0999']})
    assert status == 201 and validate(models.Resource, resource)[1] == []

    # Granted targets admit the VEN without it naming any; targets it was not granted are hidden from it.
    assert await seen('ven') == {'open': None, 'mine': ['ven_0999'], 'group': ['group1'],
                                 'resource': ['resource_0999'], 'mixed': ['ven_0999']}
    status, event = await api.get(f"/events/{events['mixed']['id']}", 'ven')
    assert status == 200 and event['targets'] == ['ven_0999']
    assert (await api.get(f"/events/{events['theirs']['id']}", 'ven'))[0] == 404
    # Requested targets are ANDed with the granted ones and every remaining one must be carried by the object.
    assert await seen('ven', targets='ven_0999') == {'mine': ['ven_0999'], 'mixed': ['ven_0999']}
    assert await seen('ven', targets=['group1', 'ven_0999']) == {}
    assert await seen('ven', targets='ven_0001') == {}
    assert await seen('ven', targets=['ven_0999', 'ven_0001']) == {'mine': ['ven_0999'], 'mixed': ['ven_0999']}
    # Another VEN is granted nothing; BL sees everything, unhidden, and may filter.
    assert await seen('other') == {'open': None}
    assert await seen('bl') == names
    assert await seen('bl', targets='ven_0001') == {'theirs': ['ven_0001'], 'mixed': ['ven_0999', 'ven_0001']}
    assert await seen('bl', targets=['ven_0001', 'ven_0999']) == {'mixed': ['ven_0999', 'ven_0001']}
    assert [p['programName'] for p in (await api.get('/programs', 'ven'))[1]] == ['p']
    assert (await api.get(f"/programs/{private['id']}", 'ven'))[0] == 404


async def test_vens_and_resources_belong_to_their_client(vtn, api, evidence):
    """Definition, "VEN created object privacy" and "BL created object privacy"."""
    status, ven = await api.post('/vens', {'objectType': 'VEN_VEN_REQUEST', 'venName': 'VEN-1',
                                           'attributes': [{'type': 'LOCATION', 'values': ['basement']}]}, 'ven')
    assert status == 201 and ven['clientID'] == VEN_CLIENT[0] and ven['objectType'] == 'VEN'
    assert validate(models.Ven, ven)[1] == []
    # Only BL writes clientID and targets.
    status, problem = await api.post('/vens', {'objectType': 'BL_VEN_REQUEST', 'venName': 'VEN-2',
                                               'clientID': 'someone-else', 'targets': ['all']}, 'ven')
    assert status == 403 and is_problem(problem, 403)
    status, problem = await api.post('/vens', {'objectType': 'VEN_VEN_REQUEST', 'venName': 'VEN-3'}, 'bl')
    assert status == 400 and 'clientID' in problem['detail']
    assert (await api.post('/vens', {'objectType': 'VEN_VEN_REQUEST', 'venName': 'VEN-1'}, 'other'))[0] == 409

    status, theirs = await api.post('/vens', {'objectType': 'VEN_VEN_REQUEST', 'venName': 'OTHER'}, 'other')
    assert (await api.get('/vens', 'ven'))[1] == [ven] and (await api.get('/vens', 'other'))[1] == [theirs]
    assert (await api.get('/vens', 'bl'))[1] == [ven, theirs]
    assert (await api.get('/vens', 'bl', venName='OTHER'))[1] == [theirs]
    for call in (api.get(f"/vens/{theirs['id']}", 'ven'), api.delete(f"/vens/{theirs['id']}", 'ven'),
                 api.put(f"/vens/{theirs['id']}", {'objectType': 'VEN_VEN_REQUEST', 'venName': 'x'}, 'ven')):
        assert (await call)[0] == 404

    # BL grants targets; the VEN's own update keeps them and cannot add any.
    status, granted = await api.put(f"/vens/{ven['id']}", {'objectType': 'BL_VEN_REQUEST', 'venName': 'VEN-1',
                                                           'clientID': VEN_CLIENT[0], 'targets': ['group-1']})
    assert status == 200 and granted['targets'] == ['group-1'] and 'attributes' not in granted
    status, updated = await api.put(f"/vens/{ven['id']}", {'objectType': 'VEN_VEN_REQUEST', 'venName': 'VEN-1',
                                                           'targets': ['everything'], 'clientID': 'x',
                                                           'attributes': [{'type': 'N', 'values': [1]}]}, 'ven')
    assert status == 200 and updated['targets'] == ['group-1'] and updated['clientID'] == VEN_CLIENT[0]
    assert updated['attributes'] == [{'type': 'N', 'values': [1]}]
    assert (await api.get('/vens', 'bl', targets='group-1'))[1] == [updated]
    assert (await api.get('/vens', 'bl', targets=['group-1', 'group-2']))[1] == []

    # Resources hang off a ven the client owns; names are unique within the ven.
    resource_request = {'objectType': 'VEN_RESOURCE_REQUEST', 'resourceName': 'R1', 'venID': ven['id']}
    status, resource = await api.post('/resources', resource_request, 'ven')
    assert status == 201 and resource['clientID'] == VEN_CLIENT[0] and resource['objectType'] == 'RESOURCE'
    assert validate(models.Resource, resource)[1] == []
    assert (await api.post('/resources', resource_request, 'ven'))[0] == 409
    assert (await api.post('/resources', {**resource_request, 'venID': theirs['id']}, 'ven'))[0] == 404
    assert (await api.post('/resources', {**resource_request, 'venID': 'missing'}, 'ven'))[0] == 404
    assert (await api.post('/resources', {**resource_request, 'venID': theirs['id']}, 'other'))[0] == 201
    assert (await api.get('/resources', 'ven'))[1] == [resource]
    assert len((await api.get('/resources', 'bl'))[1]) == 2
    assert (await api.get('/resources', 'bl', venID=ven['id'], resourceName='R1'))[1] == [resource]
    assert (await api.get('/resources', 'bl', venID=ven['id'], resourceName='R2'))[1] == []
    status, renamed = await api.put(f"/resources/{resource['id']}", {**resource_request, 'resourceName': 'R1b'}, 'ven')
    assert status == 200 and renamed['resourceName'] == 'R1b'
    assert (await api.get(f"/resources/{resource['id']}", 'other'))[0] == 404

    # Deleting a ven takes its resources with it.
    changes = []
    vtn.add_listener(changes.append)
    assert (await api.delete(f"/vens/{ven['id']}", 'ven'))[0] == 200
    assert (await api.get('/resources', 'ven'))[1] == [] and len(await vtn.resources()) == 1
    assert [(change.kind, change.operation, change.client_id) for change in changes] == [
        ('resource', 'DELETE', VEN_CLIENT[0]), ('ven', 'DELETE', VEN_CLIENT[0])]
    assert evidence.last(operation='deleteVen').client_id == VEN_CLIENT[0]


async def test_reports_belong_to_the_ven_that_posted_them(vtn, api):
    first = await vtn.create_program({'programName': 'first'})
    second = await vtn.create_program({'programName': 'second'})
    event = await vtn.create_event(event_for(first))
    other_event = await vtn.create_event(event_for(second))
    status, report = await api.post('/reports', report_for(event, clientID='forged', reportName='mine'), 'ven')
    assert status == 201 and report['clientID'] == VEN_CLIENT[0] and report['objectType'] == 'REPORT'
    assert validate(models.Report, report)[1] == []
    status, theirs = await api.post('/reports', report_for(other_event, clientName='OTHER'), 'other')
    assert status == 201 and theirs['clientID'] == 'other-ven'
    status, problem = await api.post('/reports', report_for({'id': 'missing'}), 'ven')
    assert status == 409 and 'eventID' in problem['detail']

    assert (await api.get('/reports', 'ven'))[1] == [report]
    assert (await api.get('/reports', 'bl'))[1] == [report, theirs]
    assert (await api.get('/reports', 'bl', programID=second['id']))[1] == [theirs]
    assert (await api.get('/reports', 'bl', eventID=event['id']))[1] == [report]
    assert (await api.get('/reports', 'bl', clientName='OTHER'))[1] == [theirs]
    assert (await api.get('/reports', 'bl', clientName='OTHER', eventID=event['id']))[1] == []
    assert (await api.get('/reports', 'ven', clientName='OTHER'))[1] == []
    assert (await api.get(f"/reports/{theirs['id']}", 'ven'))[0] == 404
    assert (await api.get(f"/reports/{theirs['id']}", 'bl'))[1] == theirs

    status, updated = await api.put(f"/reports/{report['id']}", report_for(event, reportName='revised'), 'ven')
    assert status == 200 and updated['reportName'] == 'revised' and updated['clientID'] == VEN_CLIENT[0]
    assert (await api.put(f"/reports/{report['id']}", report_for(event), 'other'))[0] == 404
    assert (await api.delete(f"/reports/{report['id']}", 'other'))[0] == 404
    assert (await api.delete(f"/reports/{report['id']}", 'ven'))[1] == updated
    assert await vtn.reports() == [theirs]


# ---- strict and lenient --------------------------------------------------------------------------------------------
async def test_null_for_a_property_that_is_not_nullable_is_tolerated_and_reported(vtn, api, evidence):
    """The Definition ("Message validation") requires rejecting bodies that lack required fields; an explicit null
    where the YAML has no ``nullable`` is what several clients send for unset properties."""
    sent = {'programName': 'p', 'intervalPeriod': None, 'targets': None,
            'payloadDescriptors': [{'objectType': 'EVENT_PAYLOAD_DESCRIPTOR', 'payloadType': 'PRICE', 'units': None}]}
    status, created = await api.post('/programs', sent)
    assert status == 201 and 'intervalPeriod' not in created and created['targets'] is None
    assert validate(models.Program, created)[1] == []
    noted = ['programRequest.intervalPeriod: null is not allowed (the property is not nullable); taken as absent']
    assert evidence.last(operation='createProgram').problems == noted
    record = await vtn.get_record('program', created['id'])
    assert record.problems == noted and record.raw == sent
    status, event = await api.post('/events', {'programID': created['id'], 'duration': None, 'intervals': [
        {'id': 0, 'intervalPeriod': {'start': '2030-01-01T00:00:00Z', 'duration': 'PT1H', 'randomizeStart': None},
         'payloads': []}]})
    assert status == 201 and 'duration' not in event and 'randomizeStart' not in event['intervals'][0]['intervalPeriod']
    assert len(evidence.last(operation='createEvent').problems) == 2
    assert (await api.post('/programs', {'programName': None}))[0] == 400       # a required property is another matter


async def test_lenient_mode_stores_what_strict_mode_refuses(vtn, api, evidence):
    program = await vtn.create_program({'programName': 'p'})
    event = await vtn.create_event(event_for(program))
    invalid = {'eventID': event['id'], 'reportName': 'no clientName, no intervals',
               'resources': [{'resourceName': 'R', 'intervals': [{'id': 'zero', 'payloads': []}]}], 'vendorField': 7}
    status, problem = await api.post('/reports', invalid, 'ven')
    assert status == 400 and is_problem(problem, 400) and 'clientName: Field required' in problem['detail']
    assert await vtn.reports() == []
    strict = evidence.last(operation='createReport')
    assert strict.status == 400 and strict.problems == ['clientName: Field required',
                                                        'resources.0.intervals.0.id: Input should be a valid integer']

    vtn.mode = 'lenient'
    changes = []
    vtn.add_listener(changes.append)
    status, stored = await api.post('/reports', invalid, 'ven')
    assert status == 201 and stored['clientID'] == VEN_CLIENT[0] and stored['objectType'] == 'REPORT'
    assert stored['vendorField'] == 7 and stored['resources'] == invalid['resources'] and 'clientName' not in stored
    lenient = evidence.last(operation='createReport')
    assert lenient.status == 201 and lenient.problems == strict.problems
    record = await vtn.get_record('report', stored['id'])
    assert record.raw == invalid and record.problems == strict.problems and record.data == stored
    assert changes[0].problems == strict.problems and changes[0].raw == invalid and changes[0].operation == 'CREATE'
    assert (await api.get('/reports', 'bl'))[1] == [stored]

    # A dangling reference and invalid query parameters are noted and let through.
    status, dangling = await api.post('/reports', report_for({'id': 'missing'}), 'ven')
    assert status == 201 and 'eventID missing' in evidence.last(operation='createReport').problems[0]
    status, found = await api.get('/reports', 'ven', limit=500, skip=-2)
    assert status == 200 and len(found) == 2
    assert evidence.last(operation='searchAllReports').problems == ['skip: -2 is outside 0..', 'limit: 500 is outside 0..50']
    status, body = await api.call('POST', '/reports', 'ven', data=b'{"eventID": "e", "clientName": "c", "resources": []}',
                                  headers={'Content-Type': 'text/plain'})
    assert status == 201 and 'Content-Type' in evidence.last(operation='createReport').problems[0]
    # A VEN writing the BL form is noted; it still cannot choose the client or the targets.
    status, ven = await api.post('/vens', {'objectType': 'BL_VEN_REQUEST', 'venName': 'V', 'clientID': 'forged',
                                           'targets': ['all']}, 'ven')
    assert status == 201 and ven['clientID'] == VEN_CLIENT[0] and 'targets' not in ven
    assert 'Only business logic' in evidence.last(operation='createVen').problems[0]

    # What lenient mode does not relax.
    assert (await api.call('POST', '/reports', 'ven', data=b'not json'))[0] == 400
    assert (await api.call('POST', '/reports', 'ven', data=b'"text"', headers={'Content-Type': 'application/json'}))[0] == 400
    assert (await api.post('/programs', {'programName': 'x'}, 'ven'))[0] == 403
    assert (await api.post('/vens', {'objectType': 'VEN_VEN_REQUEST', 'venName': 'V'}, 'other'))[0] == 409
    assert (await api.get('/reports', None))[0] == 401
    assert (await api.put('/reports/missing', invalid, 'ven'))[0] == 404


async def test_lenient_objects_do_not_break_searches_or_notifications(api, vtn):
    vtn.mode = 'lenient'
    status, odd = await api.post('/subscriptions', {'clientName': 5, 'objectOperations': 'all of them',
                                                    'targets': 'x'}, 'ven')
    assert status == 201
    status, ven = await api.post('/vens', {'venName': ['a', 'list']}, 'ven')
    assert status == 201 and ven['clientID'] == VEN_CLIENT[0]
    program = await vtn.create_program({'programName': 'p'})
    await vtn.create_event({'programID': program['id'], 'intervals': 'none', 'targets': 3}, validate=False)
    for path in ('/subscriptions', '/vens', '/events', '/programs'):
        for who in ('ven', 'bl'):
            assert (await api.get(path, who))[0] == 200
    assert (await api.get('/subscriptions', 'bl', objects='EVENT'))[1] == []
    assert (await api.get('/events', 'ven', active='true', targets='x'))[0] == 200


# ---- evidence -------------------------------------------------------------------------------------------------------
async def test_evidence_records_the_exchange_as_sent(vtn, api, evidence):
    sent = b'{"programName":   "spaced",\n "extra": 1}'
    token = await api.token('bl')
    evidence.clear()
    status, created = await api.call('POST', '/programs', 'bl', data=sent,
                                     headers={'Content-Type': 'application/json', 'User-Agent': 'tests/1'})
    await api.get('/programs', 'ven', limit=5, targets='a b')
    post, get = evidence.exchanges[0], evidence.exchanges[-1]
    assert (post.role, post.direction, post.method, post.path, post.query, post.status) == \
        ('vtn', 'inbound', 'POST', '/programs', '', 201)
    assert post.request_body == sent and post.operation == 'createProgram' and post.client_id == BL_CLIENT[0]
    assert post.request_headers['Authorization'] == f'Bearer {token}' and post.request_headers['User-Agent'] == 'tests/1'
    assert post.request_headers['Content-Type'] == 'application/json'
    assert post.response_headers['Content-Type'].startswith('application/json')
    assert __import__('json').loads(post.response_body) == created
    assert post.peer.startswith('127.0.0.1:') and post.tls is None and post.problems == [] and post.error is None
    assert post.started <= post.finished and post.started.tzinfo is not None
    assert post.url == f'{vtn.url}/programs'
    assert (get.query, get.client_id, get.operation) == ('limit=5&targets=a+b', VEN_CLIENT[0], 'searchAllPrograms')
    envelope = post.as_dict()
    assert bytes.fromhex(envelope['request_body_hex']) == sent and envelope['request_body_text'] == sent.decode()
    assert envelope['status'] == 201 and envelope['tls'] is None and envelope['started'].endswith('+00:00')
    __import__('json').dumps(envelope)

    evidence.clear()
    await api.call('POST', '/programs', 'bl', data=b'\xff\xfe', headers={'Content-Type': 'application/json'})
    await api.get('/programs', None)
    await api.form('/auth/token', {'grant_type': 'client_credentials', 'client_id': VEN_CLIENT[0], 'client_secret': 'no'})
    binary, anonymous, failed = evidence.exchanges
    assert binary.status == 400 and binary.as_dict()['request_body_text'] is None and binary.problems
    assert anonymous.status == 401 and anonymous.client_id is None and anonymous.response_headers['WWW-Authenticate'] == 'Bearer'
    assert failed.status == 401 and failed.client_id == VEN_CLIENT[0] and failed.operation == 'fetchToken'
    assert failed.request_body == b'grant_type=client_credentials&client_id=ven-client&client_secret=no'
    assert failed.problems == ['Client authentication failed.']


async def test_a_failing_evidence_listener_changes_nothing():
    def broken(exchange):
        raise RuntimeError('recorder is down')
    async with loopback_vtn(evidence=broken) as vtn, aiohttp.ClientSession() as session:
        assert (await Api(vtn, session).post('/programs', {'programName': 'p'}))[0] == 201


# ---- TLS ------------------------------------------------------------------------------------------------------------
async def test_https_is_required_unless_plain_http_is_asked_for(tmp_path):
    with pytest.raises(ValueError, match='requires HTTPS'):
        await VTN('127.0.0.1', 0).start()
    old = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    old.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    with pytest.raises(ValueError, match='TLS 1.2'):
        await VTN('127.0.0.1', 0, ssl_context=old).start()
    with pytest.raises(ValueError):
        VTN(mode='relaxed')


async def test_tls_listener_and_tls_facts_in_evidence(tmp_path, evidence):
    pytest.importorskip('cryptography')
    certificate, key = self_signed_certificate(tmp_path)
    client_certificate, client_key = self_signed_certificate(tmp_path, 'client')
    vtn = VTN('127.0.0.1', 0, cert_path=certificate, key_path=key, ca_path=client_certificate, evidence=evidence)
    await vtn.start()
    try:
        assert vtn.url.startswith('https://127.0.0.1:')
        await vtn.register_client(*BL_CLIENT, role='bl')
        context = ssl.create_default_context(cafile=certificate)
        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=context)) as session:
            assert (await Api(vtn, session).get('/programs'))[0] == 200
        plain = evidence.last(operation='searchAllPrograms')
        assert plain.tls.version in ('TLSv1.2', 'TLSv1.3') and plain.tls.cipher
        assert plain.tls.peer_certificate_sha256 is None and plain.url.startswith('https://')
        context.load_cert_chain(client_certificate, client_key)
        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=context)) as session:
            assert (await Api(vtn, session).get('/programs'))[0] == 200
        import hashlib
        binary = ssl.PEM_cert_to_DER_cert(open(client_certificate).read())
        assert evidence.last(operation='searchAllPrograms').tls.peer_certificate_sha256 == hashlib.sha256(binary).hexdigest()
        old = ssl.create_default_context(cafile=certificate)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', DeprecationWarning)
            old.minimum_version = old.maximum_version = ssl.TLSVersion.TLSv1_1
        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=old)) as session:
            with pytest.raises(aiohttp.ClientError):
                await session.get(f'{vtn.url}/auth/server')
    except ValueError as e:         # an OpenSSL build that cannot even offer TLS 1.1 proves the point differently
        assert 'TLSv1_1' in str(e) or 'version' in str(e).lower()
    finally:
        await vtn.stop()


# ---- subscriptions and notifications -------------------------------------------------------------------------------
def subscription(url: str, objects=('EVENT',), operations=('CREATE', 'UPDATE', 'DELETE'), **more) -> dict:
    return {'clientName': 'VEN-999', 'objectOperations': [{'objects': list(objects), 'operations': list(operations),
                                                           'callbackUrl': url, 'bearerToken': 'callback-secret'}], **more}


async def test_callback_urls_must_be_https_and_answer_the_challenge(evidence):
    """Definition, "Webhooks"."""
    async with loopback_vtn(evidence=evidence, allow_http_callbacks=False,
                            allow_callback_url=lambda url: 'private address' if '10.0.0.1' in url else True) as vtn, \
            aiohttp.ClientSession() as session:
        api = Api(vtn, session)
        await vtn.register_client(*OTHER_VEN, role='ven')
        sink = await WebhookSink().start()
        deaf = await WebhookSink(echo=False).start()
        try:
            status, problem = await api.post('/subscriptions', subscription(sink.url), 'ven')
            assert status == 400 and 'HTTPS' in problem['detail']
            vtn.allow_http_callbacks = True
            status, problem = await api.post('/subscriptions', subscription('http://10.0.0.1/hook'), 'ven')
            assert status == 403 and 'private address' in problem['detail']
            status, problem = await api.post('/subscriptions', subscription(deaf.url), 'ven')
            assert status == 400 and 'echo' in problem['detail']
            closed = await WebhookSink().start()
            await closed.stop()                                 # a port nothing listens on any more
            status, problem = await api.post('/subscriptions', subscription(closed.url), 'ven')
            assert status == 400 and 'failed verification' in problem['detail']
            challenges = evidence.find(operation='webhookChallenge')
            assert [c.direction for c in challenges] == ['outbound', 'outbound'] and challenges[0].query.startswith('echo=')
            assert challenges[0].status == 200 and challenges[0].problems and challenges[1].status is None and challenges[1].error
            assert await vtn.subscriptions() == []

            status, created = await api.post('/subscriptions', subscription(sink.url, programID='missing'), 'ven')
            assert status == 409
            status, created = await api.post('/subscriptions', subscription(sink.url), 'ven')
            assert status == 201 and created['clientID'] == 'ven-client' and validate(models.Subscription, created)[1] == []
            assert (await api.get('/subscriptions', 'other'))[1] == [] and (await api.get('/subscriptions', 'bl'))[1] == [created]
            assert (await api.get('/subscriptions', 'ven', objects='EVENT'))[1] == [created]
            assert (await api.get('/subscriptions', 'ven', objects=['EVENT', 'PROGRAM']))[1] == []
            assert (await api.get('/subscriptions', 'ven', clientName='VEN-999'))[1] == [created]
            assert (await api.get('/subscriptions', 'ven', clientName='nobody'))[1] == []
            assert (await api.get('/subscriptions', 'ven', objects='THING'))[0] == 400
            status, updated = await api.put(f"/subscriptions/{created['id']}", subscription(sink.url, ('PROGRAM',)), 'ven')
            assert status == 200 and updated['objectOperations'][0]['objects'] == ['PROGRAM']
            assert (await api.delete(f"/subscriptions/{created['id']}", 'other'))[0] == 404
            assert (await api.delete(f"/subscriptions/{created['id']}", 'ven'))[0] == 200

            vtn.mode = 'lenient'
            status, created = await api.post('/subscriptions', subscription(deaf.url), 'ven')
            assert status == 201 and 'failed verification' in evidence.last(operation='createSubscription').problems[0]
        finally:
            await sink.stop()
            await deaf.stop()


async def test_notifications_reach_subscribers_that_may_see_the_object(vtn, api, evidence):
    program = await vtn.create_program({'programName': 'p'})
    other_program = await vtn.create_program({'programName': 'q'})
    ven_sink, other_sink, bl_sink = [await WebhookSink().start() for _ in range(3)]
    try:
        assert (await api.post('/subscriptions', subscription(ven_sink.url, ('EVENT', 'PROGRAM')), 'ven'))[0] == 201
        assert (await api.post('/subscriptions', subscription(other_sink.url, operations=('CREATE',),
                                                              programID=program['id']), 'other'))[0] == 201
        assert (await api.post('/subscriptions', subscription(bl_sink.url, ('REPORT', 'VEN', 'EVENT'),
                                                              ('CREATE',)), 'bl'))[0] == 201
        await api.post('/vens', {'objectType': 'BL_VEN_REQUEST', 'clientID': 'ven-client', 'venName': 'V',
                                 'targets': ['group-1']})

        event = await vtn.create_event(event_for(program, eventName='open'))
        targeted = await vtn.create_event(event_for(program, eventName='targeted', targets=['group-1', 'group-2']))
        elsewhere = await vtn.create_event(event_for(other_program, eventName='elsewhere'))
        updated = await vtn.update_event(event['id'], event_for(program, eventName='open, changed'))
        await vtn.delete_event(event['id'])
        await vtn.update_program(program['id'], {'programName': 'p2'})
        status, report = await api.post('/reports', report_for(targeted), 'ven')
        await vtn.notifier.drain()

        got = [(n['objectType'], n['operation'], n['object'].get('eventName') or n['object'].get('programName'))
               for n in ven_sink.notifications]
        assert got == [('EVENT', 'CREATE', 'open'), ('EVENT', 'CREATE', 'targeted'), ('EVENT', 'CREATE', 'elsewhere'),
                       ('EVENT', 'UPDATE', 'open, changed'), ('EVENT', 'DELETE', 'open, changed'),
                       ('PROGRAM', 'UPDATE', 'p2')]
        for notification in ven_sink.notifications:
            assert validate(models.Notification, notification)[1] == []
        assert set(ven_sink.authorizations) == {'Bearer callback-secret'}
        # Target hiding applies to notifications as it does to responses.
        assert ven_sink.notifications[1]['object']['targets'] == ['group-1'] == ven_sink.notifications[1]['targets']
        assert ven_sink.notifications[3]['object'] == updated and 'targets' not in ven_sink.notifications[3]
        # The other VEN was granted nothing and asked for one program's creations only.
        assert [n['object']['eventName'] for n in other_sink.notifications] == ['open']
        # BL sees every event unhidden, the ven it created itself and the VEN's report.
        got = [(n['objectType'], n['object'].get('eventName'), n['object'].get('targets')) for n in bl_sink.notifications]
        assert got == [('VEN', None, ['group-1']), ('EVENT', 'open', None), ('EVENT', 'targeted', ['group-1', 'group-2']),
                       ('EVENT', 'elsewhere', None), ('REPORT', None, None)]
        assert bl_sink.notifications[-1]['object'] == report
        deliveries = evidence.find(operation='webhookNotification')
        assert len(deliveries) == 12 and all(d.direction == 'outbound' and d.status == 200 for d in deliveries)
        assert deliveries[0].request_headers['Authorization'] == 'Bearer callback-secret'
        assert {d.client_id for d in deliveries} == {'ven-client', 'other-ven', 'bl-client'}
        assert vtn.notifier.delivered == 12 and vtn.notifier.dropped == 0
    finally:
        for sink in (ven_sink, other_sink, bl_sink):
            await sink.stop()


async def test_failed_deliveries_are_retried_then_dropped_without_blocking(vtn, api, evidence):
    program = await vtn.create_program({'programName': 'p'})
    sink = await WebhookSink(status=500).start()
    try:
        assert (await api.post('/subscriptions', subscription(sink.url), 'ven'))[0] == 201
        await vtn.create_event(event_for(program))              # returns although the callback keeps failing
        await vtn.notifier.drain()
        assert len(sink.notifications) == 3                     # one attempt and the two retries of the fixture
        assert vtn.notifier.dropped == 1 and vtn.notifier.delivered == 0
        assert all(d.problems for d in evidence.find(operation='webhookNotification'))
        sink.status = 200
        await vtn.create_event(event_for(program))
        await vtn.notifier.drain()
        assert len(sink.notifications) == 4 and vtn.notifier.delivered == 1
        for _ in range(3):
            sink.status = 500
            await vtn.create_event(event_for(program))
        await vtn.notifier.drain()
        assert sink.url in vtn.notifier.broken and len(sink.notifications) == 4 + 9
        await vtn.create_event(event_for(program))              # a broken URL is tried once per notification
        await vtn.notifier.drain()
        assert len(sink.notifications) == 14
        sink.status = 200
        await vtn.create_event(event_for(program))
        await vtn.notifier.drain()
        assert vtn.notifier.broken == set()
    finally:
        await sink.stop()


# ---- the local API --------------------------------------------------------------------------------------------------
async def test_local_api_goes_through_the_same_rules(vtn):
    changes = []

    async def listener(change):
        changes.append((change.kind, change.operation, change.source, change.client_id))
    vtn.add_listener(listener)
    program = await vtn.create_program(models.ProgramRequest(programName='local'))
    assert validate(models.Program, program)[1] == [] and await vtn.get('program', program['id']) == program
    with pytest.raises(Rejected) as refused:
        await vtn.create_program({'programName': 'local'})
    assert refused.value.status == 409
    with pytest.raises(Rejected) as refused:
        await vtn.create_event({'eventName': 'no program'})
    assert refused.value.status == 400 and refused.value.problems == ['programID: Field required']
    with pytest.raises(Rejected) as refused:
        await vtn.delete_event('missing')
    assert refused.value.status == 404
    with pytest.raises(ValueError):
        await vtn.create('client', {})

    event = await vtn.create_event({'programID': program['id'], 'eventName': 'e'})
    odd = await vtn.create_event({'programID': program['id'], 'priority': 'high'}, validate=False)
    assert odd['priority'] == 'high' and (await vtn.get_record('event', odd['id'])).problems
    ven = await vtn.create('ven', {'clientID': 'ven-client', 'venName': 'V', 'targets': ['t']})
    assert ven['objectType'] == 'VEN' and ven['targets'] == ['t']
    resource = await vtn.create('resource', {'clientID': 'ven-client', 'venName': 'V', 'resourceName': 'R',
                                             'venID': ven['id']})
    assert await vtn.events(programID=program['id']) == [event, odd] and await vtn.vens(venName='V') == [ven]
    assert await vtn.resources(venID=ven['id']) == [resource]
    assert (await vtn.update_event(event['id'], {'programID': program['id'], 'eventName': 'e2'}))['eventName'] == 'e2'
    assert (await vtn.delete_program(program['id']))['id'] == program['id']
    assert len(await vtn.events()) == 2                         # deleting a program leaves its events
    assert changes[0] == ('program', 'CREATE', 'local', None) and changes[-1] == ('program', 'DELETE', 'local', None)
    assert [client['clientID'] for client in await vtn.clients()] == ['bl-client', 'ven-client', 'other-ven']
    assert await vtn.remove_client('other-ven') and not await vtn.remove_client('other-ven')
    vtn.remove_listener(listener)


async def test_decisions_and_change_listeners_for_what_vens_write(api, vtn):
    asked, changes = [], []

    async def accept(kind, operation, client_id, data):
        asked.append((kind, operation, client_id))
        return 'not enrolled' if data.get('venName') == 'UNKNOWN' else True
    vtn.accept_object = accept
    vtn.add_listener(changes.append)
    status, problem = await api.post('/vens', {'objectType': 'VEN_VEN_REQUEST', 'venName': 'UNKNOWN'}, 'ven')
    assert status == 403 and 'not enrolled' in problem['detail'] and await vtn.vens() == [] and changes == []
    status, ven = await api.post('/vens', {'objectType': 'VEN_VEN_REQUEST', 'venName': 'KNOWN'}, 'ven')
    assert status == 201
    await api.post('/vens', {'objectType': 'BL_VEN_REQUEST', 'venName': 'BY-BL', 'clientID': 'x'}, 'bl')   # BL is not asked
    vtn.accept_object = lambda kind, operation, client_id, data: operation != 'DELETE'
    assert (await api.delete(f"/vens/{ven['id']}", 'ven'))[0] == 403
    assert asked == [('ven', 'CREATE', 'ven-client'), ('ven', 'CREATE', 'ven-client')]
    assert [(c.kind, c.operation, c.source, c.client_id, c.data['venName']) for c in changes] == [
        ('ven', 'CREATE', 'http', 'ven-client', 'KNOWN'), ('ven', 'CREATE', 'http', 'bl-client', 'BY-BL')]
    assert changes[0].raw == {'objectType': 'VEN_VEN_REQUEST', 'venName': 'KNOWN'}


async def test_state_directory_survives_a_restart(tmp_path):
    async with loopback_vtn(store=MemoryStore(tmp_path)) as vtn, aiohttp.ClientSession() as session:
        api = Api(vtn, session)
        program = await vtn.create_program({'programName': 'kept'})
        token = await api.token('ven')
    async with loopback_vtn(store=MemoryStore(tmp_path)) as vtn, aiohttp.ClientSession() as session:
        api = Api(vtn, session)
        api.tokens['ven'] = token
        assert (await api.get('/programs', 'ven'))[1] == [program]
