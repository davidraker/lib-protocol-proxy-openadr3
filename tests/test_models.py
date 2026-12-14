"""The models against the OpenAPI definition.

The checks that need the definition itself read it from the file named by OPENADR3_OPENAPI and are skipped when the
variable is unset; the rest use examples from the Definition and the User Guide.
"""
from __future__ import annotations

import math
import os
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from protocol_proxy.protocol.openadr3 import OPERATIONS, models
from protocol_proxy.protocol.openadr3.auth import SCOPES
from protocol_proxy.protocol.openadr3.models import SCHEMAS, validate

OPENAPI = os.environ.get('OPENADR3_OPENAPI')


# ---- without the definition ---------------------------------------------------------------------------------------
def test_definition_subscription_example_is_valid():
    """Definition, Figure 5 ("multiple callback Subscription")."""
    request = {'clientName': 'myClient', 'programID': '44', 'objectOperations': [
        {'callbackUrl': 'https://myserver.com/event_callbacks', 'operations': ['CREATE', 'UPDATE'], 'objects': ['EVENT']},
        {'callbackUrl': 'https://myserver.com/program_callbacks', 'operations': ['CREATE', 'UPDATE'],
         'objects': ['PROGRAM']}]}
    instance, problems = validate(models.SubscriptionRequest, request)
    assert problems == [] and instance.to_json() == request


def test_user_guide_targeting_examples_are_valid():
    """User Guide, Examples 8.13-1 and 8.13-2."""
    ven = {'venName': 'VENID_0999', 'objectType': 'BL_VEN_REQUEST', 'clientID': 'ven_client',
           'targets': ['ven_0999', 'group1', 'areaX']}
    resource = {'resourceName': 'RESOURCE_0999', 'objectType': 'BL_RESOURCE_REQUEST', 'clientID': 'ven_client',
                'venID': '0', 'targets': ['resource_0999']}
    assert validate(models.BlVenRequest, ven)[1] == []
    assert validate(models.BlResourceRequest, resource)[1] == []
    assert validate(models.VenVenRequest, ven)[1] != []


def test_round_trip_keeps_what_was_sent_and_nothing_else():
    event = {'programID': 'p-1', 'eventName': None, 'priority': 0, 'privateExtension': {'a': 1},
             'intervals': [{'id': 0, 'payloads': [{'type': 'PRICE', 'values': [0.17, 1, 'x', True, {'x': 1.0, 'y': 2}]}]}]}
    instance, problems = validate(models.EventRequest, event)
    assert problems == []
    assert instance.to_json() == event                       # explicit null kept, defaults not invented, extras kept
    assert [type(v) for v in instance.intervals[0].payloads[0].values[:4]] == [float, int, str, bool]


@pytest.mark.parametrize('model, body, fragment', [
    (models.ProgramRequest, {}, 'programName: Field required'),
    (models.ProgramRequest, {'programName': ''}, 'programName'),
    (models.ProgramRequest, {'programName': 'x' * 129}, 'programName'),
    (models.ProgramRequest, {'programName': 'p', 'programDescriptions': [{'URL': 'no scheme'}]}, 'URL'),
    (models.ProgramRequest, {'programName': 'p', 'payloadDescriptors': [{'objectType': 'OTHER', 'payloadType': 'P'}]},
     'payloadDescriptors.0'),
    (models.EventRequest, {'programID': 'has space'}, 'programID'),
    (models.EventRequest, {'programID': 'p', 'priority': -1}, 'priority'),
    (models.EventRequest, {'programID': 'p', 'duration': '1 hour'}, 'duration'),
    (models.EventRequest, {'programID': 'p', 'intervalPeriod': None}, 'null is not allowed for intervalPeriod'),
    (models.EventRequest, {'programID': 'p', 'intervalPeriod': {'start': 'yesterday'}}, 'intervalPeriod.start'),
    (models.EventRequest, {'programID': 'p', 'intervals': [{'id': 0}]}, 'intervals.0.payloads'),
    (models.EventRequest, {'programID': 'p', 'intervals': [{'id': '0', 'payloads': []}]}, 'intervals.0.id'),
    (models.EventRequest, {'programID': 'p', 'reportDescriptors': [{'payloadType': 'U', 'reportIntervals': 'SOME'}]},
     'reportIntervals'),
    (models.ReportRequest, {'eventID': 'e', 'clientName': 'c'}, 'resources: Field required'),
    (models.ReportRequest, {'eventID': 'e', 'clientName': 'c', 'resources': [{'resourceName': 'r'}]},
     'resources.0.intervals'),
    (models.ReportRequest, {'eventID': 'e', 'clientName': 'c', 'resources': [],
                            'payloadDescriptors': [{'objectType': 'REPORT_PAYLOAD_DESCRIPTOR', 'payloadType': 'U',
                                                    'confidence': 101}]}, 'confidence'),
    (models.SubscriptionRequest, {'clientName': 'c', 'objectOperations': [
        {'objects': ['THING'], 'operations': ['CREATE'], 'callbackUrl': 'https://x/y'}]}, 'objects.0'),
    (models.SubscriptionRequest, {'clientName': 'c', 'objectOperations': [
        {'objects': ['EVENT'], 'operations': ['POST'], 'callbackUrl': 'https://x/y'}]}, 'operations.0'),
    (models.VenVenRequest, {'venName': 'v'}, 'objectType: Field required'),
    (models.VenResourceRequest, {'objectType': 'VEN_RESOURCE_REQUEST', 'resourceName': 'r'}, 'venID: Field required'),
    (models.ValuesMap, {'type': 'PRICE', 'values': [[1]]}, 'values.0'),
    (models.ClientCredentialRequest, {'grant_type': 'password', 'client_id': 'a', 'client_secret': 'b'}, 'grant_type'),
    (models.Problem, {'status': 600}, 'status'),
])
def test_what_the_schema_forbids_is_reported(model, body, fragment):
    instance, problems = validate(model, body)
    assert instance is None and any(fragment in problem for problem in problems), problems


def test_datetimes_and_durations():
    assert models.parse_datetime('2023-06-15T09:30:00Z') == datetime(2023, 6, 15, 9, 30, tzinfo=timezone.utc)
    assert models.parse_datetime('2023-06-15T09:30:00.250+02:00').utcoffset().total_seconds() == 7200
    assert models.is_now('0001-01-01') and models.is_now('0001-01-01T00:00:00') and models.is_now('0001-01-01T00:00:00Z')
    assert not models.is_now('2023-06-15T09:30:00Z')
    for wrong in ('2023-06-15', '2023-06-15T09:30:00', '2023-06-15 09:30:00Z', 'now'):
        with pytest.raises(ValueError):
            models.parse_datetime(wrong)
    assert validate(models.IntervalPeriod, {'start': '0001-01-01', 'duration': 'P9999Y'})[1] == []
    assert models.parse_duration('PT1H') == 3600 and models.parse_duration('P1DT1M1.5S') == 86461.5
    assert models.parse_duration('P2W') == 14 * 86400 and models.parse_duration('-PT15M') == -900
    assert models.parse_duration('P9999Y') == math.inf
    for wrong in ('P', 'PT', '1H', 'P1H'):
        with pytest.raises(ValueError):
            models.parse_duration(wrong)
    stamp = models.format_datetime(datetime(2024, 2, 29, 12, 0, 0, 123456, tzinfo=timezone.utc))
    assert stamp == '2024-02-29T12:00:00.123Z' and models.parse_datetime(stamp).microsecond == 123000


def test_notification_object_is_parsed_by_its_type():
    program = {'id': 'p1', 'createdDateTime': '2023-06-15T15:51:29.000Z', 'modificationDateTime': '2023-06-15T15:51:29.000Z',
               'objectType': 'PROGRAM', 'programName': 'myProgram'}
    notification, problems = validate(models.Notification, {'objectType': 'PROGRAM', 'operation': 'CREATE',
                                                            'object': program})
    assert problems == [] and isinstance(notification.parsed_object(), models.Program)
    # Definition, Figure 6 still shows the HTTP verb the 3.0 notifications used; 3.1.0 names CRUD operations.
    assert validate(models.Notification, {'objectType': 'PROGRAM', 'operation': 'POST', 'object': program})[1]


def test_every_operation_scope_is_a_defined_scope_or_the_yamls_read_bl():
    assert {scope for *_, scope in OPERATIONS if scope} - set(SCOPES) == {'read_bl'}
    assert len({operation for _, _, operation, _ in OPERATIONS}) == len(OPERATIONS) == 45


# ---- against the definition ---------------------------------------------------------------------------------------
@pytest.fixture(scope='module')
def openapi() -> dict:
    if not OPENAPI:
        pytest.skip('OPENADR3_OPENAPI does not name the OpenADR 3.1.0 OpenAPI YAML')
    yaml = pytest.importorskip('yaml')
    return yaml.safe_load(Path(OPENAPI).read_text(encoding='utf8'))


def resolve(openapi: dict, schema: dict) -> dict:
    while '$ref' in schema:
        schema = openapi['components']['schemas'][schema['$ref'].rsplit('/', 1)[1]]
    return schema


def properties(openapi: dict, schema: dict) -> tuple[dict, set]:
    """The properties and required names of an object schema, with ``allOf`` folded in."""
    schema = resolve(openapi, schema)
    found, required = dict(schema.get('properties') or {}), set(schema.get('required') or ())
    for part in schema.get('allOf') or []:
        more, needed = properties(openapi, part)
        found.update(more)
        required |= needed
    return found, required


def example(openapi: dict, schema: dict) -> Any:
    """An instance of a schema with every property present, built from the definition's own examples."""
    schema = resolve(openapi, schema)
    if 'allOf' in schema:
        merged: dict = {}
        for part in schema['allOf']:
            merged.update(example(openapi, part))
        return merged
    for choice in ('oneOf', 'anyOf'):
        if choice in schema and 'properties' not in schema:
            return example(openapi, schema[choice][0])
    kind = schema.get('type')
    if kind == 'object' or 'properties' in schema:
        return {name: example(openapi, item) for name, item in (schema.get('properties') or {}).items()}
    if kind == 'array':
        return schema['example'] if 'example' in schema else [example(openapi, schema['items'])]
    if 'example' in schema:
        value = schema['example']
        if isinstance(value, datetime):         # PyYAML reads the unquoted dateTime example as a datetime
            return value.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        if isinstance(value, date):
            return value.isoformat()
        if kind == 'string' and schema.get('format') == 'uri' and not str(value).startswith('http'):
            return 'https://example.com/docs'   # authError.error_uri's example is a sentence, not a URI
        return value
    if 'enum' in schema:
        return schema['enum'][0]
    if kind == 'string':
        return 'https://example.com/x' if schema.get('format') == 'uri' else 'text'
    return {'integer': 1, 'number': 1.5, 'boolean': True}[kind]


def test_every_schema_has_a_model(openapi):
    assert set(openapi['components']['schemas']) == set(SCHEMAS)


def test_models_have_exactly_the_schemas_properties(openapi):
    for name in openapi['components']['schemas']:
        model = SCHEMAS[name]
        found, required = properties(openapi, {'$ref': f'#/components/schemas/{name}'})
        if not found or not isinstance(model, type) or not issubclass(model, models.Model):
            continue
        assert set(model.model_fields) == set(found), name
        assert {field for field, info in model.model_fields.items() if info.is_required()} == required, name
    inline = {models.ProgramDescription: ('programRequest', 'programDescriptions'),
              models.ReportResource: ('reportRequest', 'resources'),
              models.ObjectOperation: ('subscriptionRequest', 'objectOperations')}
    for model, (owner, field) in inline.items():
        items = openapi['components']['schemas'][owner]['properties'][field]['items']
        assert set(model.model_fields) == set(items['properties']), model.__name__
        assert {f for f, info in model.model_fields.items() if info.is_required()} == set(items['required']), model.__name__


def test_nullability_matches_the_definition(openapi):
    """A property may be null only where the YAML says ``nullable: true`` (directly or on the schema it refers to)."""
    for name in openapi['components']['schemas']:
        model = SCHEMAS[name]
        found, required = properties(openapi, {'$ref': f'#/components/schemas/{name}'})
        if not found or not isinstance(model, type) or not issubclass(model, models.Model):
            continue
        for field, schema in found.items():
            if field in required:
                continue
            nullable = bool(schema.get('nullable') or resolve(openapi, schema).get('nullable'))
            assert (field not in model.NOT_NULLABLE) == nullable, f'{name}.{field}'


def test_examples_built_from_the_definition_validate(openapi):
    for name in openapi['components']['schemas']:
        model = SCHEMAS[name]
        if not isinstance(model, type) or not issubclass(model, models.Model):
            continue
        instance = example(openapi, {'$ref': f'#/components/schemas/{name}'})
        if name in ('ven', 'resource'):
            # allOf(objectMetadata, Bl...Request) gives objectType two incompatible enumerations; the served object
            # carries the objectTypes value.
            instance['objectType'] = name.upper()
        if name == 'notification':
            instance['object'] = {**example(openapi, {'$ref': '#/components/schemas/event'}), 'objectType': 'EVENT'}
        if name in ('program', 'event', 'report', 'subscription'):
            instance['objectType'] = name.upper()
        parsed, problems = validate(model, instance)
        assert problems == [], f'{name}: {problems}'
        assert parsed.to_json() == instance, name
    for name, members in (('venRequest', SCHEMAS['venRequest']), ('resourceRequest', SCHEMAS['resourceRequest'])):
        choices = openapi['components']['schemas'][name]['oneOf']
        assert {choice['$ref'].rsplit('/', 1)[1] for choice in choices} == {member.__name__ for member in members}


def test_enumerations_match(openapi):
    schemas = openapi['components']['schemas']
    assert [member.value for member in models.ObjectTypes] == schemas['objectTypes']['enum']
    operations = schemas['subscriptionRequest']['properties']['objectOperations']['items']['properties']['operations']
    assert {member.value for member in models.Operation} == set(operations['items']['enum'])
    assert models.DURATION_PATTERN == schemas['duration']['pattern']
    scopes = openapi['components']['securitySchemes']['oAuth2ClientCredentials']['flows']['clientCredentials']['scopes']
    assert SCOPES == scopes


def test_every_path_and_scope_of_the_definition_is_served(openapi):
    defined = set()
    for path, item in openapi['paths'].items():
        for method, operation in item.items():
            if method not in ('get', 'post', 'put', 'delete'):
                continue
            scopes = [scope for entry in operation.get('security', []) for scope in entry.get('oAuth2ClientCredentials', [])]
            assert len(scopes) <= 1, path
            defined.add((method.upper(), path, operation['operationId'], scopes[0] if scopes else None))
    assert defined == set(OPERATIONS)
