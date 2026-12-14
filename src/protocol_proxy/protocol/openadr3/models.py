"""Pydantic models of the OpenADR 3.1.0 OpenAPI definition (``components/schemas``).

Every model is named after its schema (``programRequest`` is :class:`ProgramRequest`) and every field carries the
schema's property name unchanged (``programName``, ``intervalPeriod``, ``URL``), so a model dumps to the JSON the
definition describes without aliases. The rules applied throughout:

* Required properties are required; the Definition ("Required and optional properties") says they have no defaults.
* Optional properties default to ``None`` and are left out of :meth:`Model.to_json` unless the sender set them, as the
  Definition allows ("a VTN may provide representations of an object that do not include optional properties that
  have their default value").
* A property the schema does not mark ``nullable`` may be absent but not ``null``; an explicit ``null`` is reported
  (and, where :func:`validate` is asked to, tolerated as if the property were absent).
* Properties the schema does not describe are kept (``extra='allow'``): the Definition ("Message validation") lets a
  VTN ignore them, and keeping them lets privately agreed extensions pass through unchanged.
* ``dateTime`` and ``duration`` stay text, exactly as received; :func:`parse_datetime` and :func:`parse_duration`
  interpret them, including the ``0001-01-01`` ("now") and ``P9999Y`` (infinity) conventions of ``intervalPeriod``.

:func:`validate` checks a decoded JSON value against a model and returns the problems as text instead of raising,
which is what the strict and lenient modes of the VTN role are built on.
"""
from __future__ import annotations

import math
import re
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Annotated, Any, ClassVar, Literal, Optional, Union

from pydantic import (AfterValidator, BaseModel, ConfigDict, Field, StrictBool, StrictFloat, StrictInt, StrictStr,
                      ValidationError, ValidationInfo, model_validator)

__all__ = [
    'AuthError', 'AuthServerInfo', 'BlResourceRequest', 'BlVenRequest', 'ClientCredentialRequest',
    'ClientCredentialResponse', 'DURATION_PATTERN', 'Event', 'EventPayloadDescriptor', 'EventRequest', 'Interval',
    'IntervalPeriod', 'METADATA_FIELDS', 'Model', 'MqttNotifierAuthenticationAnonymous',
    'MqttNotifierAuthenticationCertificate', 'MqttNotifierAuthenticationOauth2BearerToken',
    'MqttNotifierBindingObject', 'Notification', 'NotifierOperationsTopics', 'NotifierTopicsResponse',
    'NotifiersResponse', 'ObjectMetadata', 'ObjectOperation', 'ObjectTypes', 'Operation', 'Point', 'Problem',
    'Program', 'ProgramDescription', 'ProgramRequest', 'Report', 'ReportDescriptor', 'ReportPayloadDescriptor',
    'ReportRequest', 'ReportResource', 'Resource', 'SCHEMAS', 'Subscription', 'SubscriptionRequest', 'ValuesMap',
    'Ven', 'VenResourceRequest', 'VenVenRequest', 'format_datetime', 'is_now', 'parse_datetime', 'parse_duration',
    'validate',
]

#: The ``duration`` schema's pattern, verbatim.
DURATION_PATTERN = (r'^(-?)P(?=\d|T\d)(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)([DW]))?'
                    r'(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d+)?)S)?)?$')
_DURATION = re.compile(DURATION_PATTERN)
_RFC3339 = re.compile(r'^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$')
#: ``intervalPeriod``: "A start of 0001-01-01 or 0001-01-01T00:00:00 may indicate 'now'."
_NOW_FORMS = re.compile(r'^0001-01-01([Tt]00:00:00(\.0+)?([Zz]|[+-]00:00)?)?$')

#: The ``objectMetadata`` properties: issued by the VTN and ignored in POST and PUT bodies (Definition, "POST and
#: PUT"). ``objectType`` is listed separately because the ven and resource requests use it as their discriminator.
METADATA_FIELDS = ('id', 'createdDateTime', 'modificationDateTime')


def is_now(text: str) -> bool:
    """True for the ``intervalPeriod.start`` forms that mean 'now' (User Guide, "intervalPeriod.start")."""
    return bool(_NOW_FORMS.match(text))


def parse_datetime(text: str) -> datetime:
    """An RFC 3339 ``dateTime`` as an aware datetime. The 'now' forms give ``datetime.min`` in UTC."""
    if is_now(text):
        return datetime.min.replace(tzinfo=timezone.utc)
    match = _RFC3339.match(text)
    if not match:
        raise ValueError(f'{text!r} is not an RFC 3339 date-time')
    year, month, day, hour, minute, second, fraction, zone = match.groups()
    micro = int(round(float(fraction) * 1_000_000)) if fraction else 0
    if zone in ('Z', 'z'):
        tz = timezone.utc
    else:
        sign = -1 if zone[0] == '-' else 1
        tz = timezone(sign * timedelta(hours=int(zone[1:3]), minutes=int(zone[4:6])))
    second = min(int(second), 59)       # RFC 3339 allows a leap second; datetime does not
    return datetime(int(year), int(month), int(day), int(hour), int(minute), second, min(micro, 999_999), tz)


def format_datetime(moment: datetime) -> str:
    """A datetime as the RFC 3339 text the VTN issues: UTC, millisecond precision, ``Z``."""
    moment = moment.astimezone(timezone.utc)
    return f'{moment:%Y-%m-%dT%H:%M:%S}.{moment.microsecond // 1000:03d}Z'


def parse_duration(text: str) -> float:
    """An ISO 8601 ``duration`` in seconds. ``P9999Y`` is infinity (User Guide, "intervalPeriod.duration"). Years
    count 365 days and months 30; the User Guide recommends against months for that reason."""
    match = _DURATION.match(text)
    if not match:
        raise ValueError(f'{text!r} is not an ISO 8601 duration')
    sign, years, months, days, unit, hours, minutes, seconds = match.groups()
    if years and int(years) >= 9999:
        return -math.inf if sign else math.inf
    total = (int(years or 0) * 365 + int(months or 0) * 30 + int(days or 0) * (7 if unit == 'W' else 1)) * 86400.0
    total += int(hours or 0) * 3600 + int(minutes or 0) * 60 + float(seconds or 0)
    return -total if sign else total


def _check_datetime(text: str) -> str:
    parse_datetime(text)
    return text


def _check_uri(text: str) -> str:
    """``format: uri``: an RFC 3986 URI needs a scheme. Nothing more is checked."""
    if not re.match(r'^[A-Za-z][A-Za-z0-9+.-]*:', text):
        raise ValueError('not a URI (no scheme)')
    return text


def _check_duration(text: str) -> str:
    # checked with Python's re: the schema's pattern uses a look-ahead, which pydantic's own regex engine lacks
    if not _DURATION.match(text):
        raise ValueError('not an ISO 8601 duration')
    return text


DateTime = Annotated[str, AfterValidator(_check_datetime)]
Duration = Annotated[str, AfterValidator(_check_duration)]
ObjectID = Annotated[str, Field(min_length=1, max_length=128, pattern=r'^[a-zA-Z0-9_-]*$')]
Name = Annotated[str, Field(min_length=1, max_length=128)]      # clientID, venName, clientName, resourceName, target
Uri = Annotated[str, Field(min_length=2, max_length=8000), AfterValidator(_check_uri)]
Int32 = Annotated[int, Field(strict=True, ge=-2 ** 31, le=2 ** 31 - 1)]
Number = Union[StrictInt, StrictFloat]


class ObjectTypes(str, Enum):
    """``objectTypes``: types of objects addressable through the API."""
    PROGRAM = 'PROGRAM'
    EVENT = 'EVENT'
    REPORT = 'REPORT'
    SUBSCRIPTION = 'SUBSCRIPTION'
    VEN = 'VEN'
    RESOURCE = 'RESOURCE'


class Operation(str, Enum):
    """The operations a subscription names and a notification reports."""
    READ = 'READ'
    CREATE = 'CREATE'
    UPDATE = 'UPDATE'
    DELETE = 'DELETE'


class Model(BaseModel):
    """Base of every schema model."""
    model_config = ConfigDict(extra='allow', use_enum_values=True, validate_default=False)

    #: Optional properties the schema does not mark ``nullable``: absent is fine, an explicit ``null`` is not.
    NOT_NULLABLE: ClassVar[frozenset[str]] = frozenset()

    @model_validator(mode='before')
    @classmethod
    def _no_null_where_not_nullable(cls, data: Any, info: ValidationInfo) -> Any:
        if isinstance(data, dict):
            nulls = sorted(name for name in cls.NOT_NULLABLE if name in data and data[name] is None)
            if nulls:
                notes = info.context.get('notes') if isinstance(info.context, dict) else None
                if notes is None:
                    raise ValueError(f"null is not allowed for {', '.join(nulls)}")
                schema = cls.__name__[0].lower() + cls.__name__[1:]
                notes.extend(f'{schema}.{name}: null is not allowed (the property is not nullable); taken as absent'
                             for name in nulls)
                return {name: value for name, value in data.items() if name not in nulls}
        return data

    def to_json(self) -> dict:
        """The JSON object for this model: the properties that were set, enums and nested models as plain values."""
        return self.model_dump(mode='json', exclude_unset=True)


# ---- building blocks ---------------------------------------------------------------------------------------------
class Point(Model):
    """``point``: a pair of floats, typically a point on a two-dimensional grid."""
    x: Number
    y: Number


class ValuesMap(Model):
    """``valuesMap``: one or more values associated with a type."""
    type: Name
    values: list[Union[StrictBool, StrictInt, StrictFloat, StrictStr, Point]]


class IntervalPeriod(Model):
    """``intervalPeriod``: the temporal aspects of intervals."""
    NOT_NULLABLE = frozenset({'start', 'duration', 'randomizeStart'})
    start: Optional[DateTime] = None
    duration: Optional[Duration] = None
    randomizeStart: Optional[Duration] = None


class Interval(Model):
    """``interval``: a temporal window and a list of valuesMaps."""
    NOT_NULLABLE = frozenset({'intervalPeriod'})
    id: Int32
    intervalPeriod: Optional[IntervalPeriod] = None
    payloads: list[ValuesMap]


class EventPayloadDescriptor(Model):
    """``eventPayloadDescriptor``: context for interpreting event payload values."""
    objectType: Literal['EVENT_PAYLOAD_DESCRIPTOR']
    payloadType: Name
    units: Optional[Name] = None
    currency: Optional[str] = None


class ReportPayloadDescriptor(Model):
    """``reportPayloadDescriptor``: context for interpreting report payload values."""
    objectType: Literal['REPORT_PAYLOAD_DESCRIPTOR']
    payloadType: Name
    readingType: Optional[Name] = None
    units: Optional[Name] = None
    accuracy: Optional[Number] = None
    confidence: Optional[Annotated[int, Field(strict=True, ge=0, le=100)]] = None


class ReportDescriptor(Model):
    """``reportDescriptor``: a request for a report from a VEN (User Guide, "Reports")."""
    NOT_NULLABLE = frozenset({'aggregate', 'startInterval', 'numIntervals', 'historical', 'frequency', 'repeat',
                              'reportIntervals'})
    payloadType: Name
    readingType: Optional[Name] = None
    units: Optional[Name] = None
    targets: Optional[list[Name]] = None
    aggregate: StrictBool = False
    startInterval: Int32 = -1
    numIntervals: Int32 = -1
    historical: StrictBool = True
    frequency: Int32 = -1
    repeat: Int32 = 1
    reportIntervals: Literal['INTERVALS', 'SUB_INTERVALS', 'OPEN_INTERVALS'] = 'INTERVALS'


class ObjectMetadata(Model):
    """``objectMetadata``: provided by the VTN on object creation (Definition, "Object Metadata")."""
    id: ObjectID
    createdDateTime: DateTime
    modificationDateTime: DateTime
    objectType: ObjectTypes


# ---- program -----------------------------------------------------------------------------------------------------
class ProgramDescription(Model):
    """An item of ``programRequest.programDescriptions``."""
    URL: Uri


PayloadDescriptor = Annotated[Union[EventPayloadDescriptor, ReportPayloadDescriptor], Field(discriminator='objectType')]


class ProgramRequest(Model):
    """``programRequest``: the client's description of a program."""
    NOT_NULLABLE = frozenset({'intervalPeriod'})
    programName: Name
    intervalPeriod: Optional[IntervalPeriod] = None
    programDescriptions: Optional[list[ProgramDescription]] = None
    payloadDescriptors: Optional[list[PayloadDescriptor]] = None
    attributes: Optional[list[ValuesMap]] = None
    targets: Optional[list[Name]] = None


class Program(ObjectMetadata, ProgramRequest):
    """``program``: the server's representation of a program."""
    objectType: Literal['PROGRAM']


# ---- event -------------------------------------------------------------------------------------------------------
class EventRequest(Model):
    """``eventRequest``: an event communicating a demand-response request to VENs."""
    NOT_NULLABLE = frozenset({'duration', 'intervalPeriod', 'intervals'})
    programID: ObjectID
    eventName: Optional[str] = None
    duration: Optional[Duration] = None
    priority: Optional[Annotated[int, Field(strict=True, ge=0)]] = None
    targets: Optional[list[Name]] = None
    reportDescriptors: Optional[list[ReportDescriptor]] = None
    payloadDescriptors: Optional[list[EventPayloadDescriptor]] = None
    intervalPeriod: Optional[IntervalPeriod] = None
    intervals: Optional[list[Interval]] = None


class Event(ObjectMetadata, EventRequest):
    """``event``: the server's representation of an event."""
    objectType: Literal['EVENT']


# ---- report ------------------------------------------------------------------------------------------------------
class ReportResource(Model):
    """An item of ``reportRequest.resources``: report data associated with a resource."""
    NOT_NULLABLE = frozenset({'intervalPeriod'})
    resourceName: Name
    intervalPeriod: Optional[IntervalPeriod] = None
    intervals: list[Interval]


class ReportRequest(Model):
    """``reportRequest``: a report."""
    eventID: ObjectID
    clientName: Name
    reportName: Optional[str] = None
    payloadDescriptors: Optional[list[ReportPayloadDescriptor]] = None
    resources: list[ReportResource]


class Report(ObjectMetadata, ReportRequest):
    """``report``: the server's representation of a report, with the creating client's ``clientID``."""
    objectType: Literal['REPORT']
    clientID: Name


# ---- subscription ------------------------------------------------------------------------------------------------
class ObjectOperation(Model):
    """An item of ``subscriptionRequest.objectOperations``: object types, operations and the callback URL."""
    objects: list[ObjectTypes]
    operations: list[Operation]
    callbackUrl: Uri
    bearerToken: Optional[str] = None


class SubscriptionRequest(Model):
    """``subscriptionRequest``: created by a client to be notified of operations on objects."""
    NOT_NULLABLE = frozenset({'programID'})
    clientName: Name
    programID: Optional[ObjectID] = None
    objectOperations: list[ObjectOperation]
    targets: Optional[list[Name]] = None


class Subscription(ObjectMetadata, SubscriptionRequest):
    """``subscription``: the server's representation of a subscription, with the creating client's ``clientID``."""
    objectType: Literal['SUBSCRIPTION']
    clientID: Name


# ---- ven and resource --------------------------------------------------------------------------------------------
class BlVenRequest(Model):
    """``BlVenRequest``: the business logic's representation of a ven. Only BL may write ``targets`` and
    ``clientID`` (Definition, "BL created object privacy")."""
    objectType: Literal['BL_VEN_REQUEST']
    clientID: Name
    targets: Optional[list[Name]] = None
    venName: Name
    attributes: Optional[list[ValuesMap]] = None


class VenVenRequest(Model):
    """``VenVenRequest``: a VEN's representation of its ven."""
    objectType: Literal['VEN_VEN_REQUEST']
    venName: Name
    attributes: Optional[list[ValuesMap]] = None


class Ven(ObjectMetadata):
    """``ven``: the server's representation of a ven. The schema is ``allOf`` objectMetadata and BlVenRequest, whose
    two ``objectType`` enumerations cannot both hold; the served object carries ``VEN``, as ``objectTypes`` and the
    User Guide examples show."""
    objectType: Literal['VEN']
    clientID: Name
    targets: Optional[list[Name]] = None
    venName: Name
    attributes: Optional[list[ValuesMap]] = None


class BlResourceRequest(Model):
    """``BlResourceRequest``: the business logic's representation of a ven resource."""
    objectType: Literal['BL_RESOURCE_REQUEST']
    clientID: Name
    targets: Optional[list[Name]] = None
    resourceName: Name
    venID: ObjectID
    attributes: Optional[list[ValuesMap]] = None


class VenResourceRequest(Model):
    """``VenResourceRequest``: a VEN's representation of one of its resources."""
    objectType: Literal['VEN_RESOURCE_REQUEST']
    resourceName: Name
    venID: ObjectID
    attributes: Optional[list[ValuesMap]] = None


class Resource(ObjectMetadata):
    """``resource``: the server's representation of a resource; ``objectType`` is ``RESOURCE`` (see :class:`Ven`)."""
    objectType: Literal['RESOURCE']
    clientID: Name
    targets: Optional[list[Name]] = None
    resourceName: Name
    venID: ObjectID
    attributes: Optional[list[ValuesMap]] = None


# ---- notification ------------------------------------------------------------------------------------------------
class Notification(Model):
    """``notification``: the body the VTN posts to a subscription's ``callbackUrl``. ``object`` is kept as the JSON
    object received; :meth:`parsed_object` validates it against the model its ``objectType`` selects."""
    objectType: ObjectTypes
    operation: Operation
    object: dict[str, Any]
    targets: Optional[list[Name]] = None

    def parsed_object(self) -> Model:
        return OBJECT_MODELS[ObjectTypes(self.objectType)].model_validate(self.object)


# ---- auth and errors ---------------------------------------------------------------------------------------------
class ClientCredentialRequest(Model):
    """``clientCredentialRequest``: the form body of ``POST /auth/token`` (snake case per RFC 6749)."""
    NOT_NULLABLE = frozenset({'scope'})
    grant_type: Literal['client_credentials']
    client_id: Annotated[str, Field(min_length=1, max_length=4096)]
    client_secret: Annotated[str, Field(min_length=1, max_length=4096)]
    scope: Optional[Annotated[str, Field(max_length=4096)]] = None


class ClientCredentialResponse(Model):
    """``clientCredentialResponse``: the body returned by ``POST /auth/token``."""
    NOT_NULLABLE = frozenset({'expires_in', 'refresh_token', 'scope'})
    access_token: Annotated[str, Field(min_length=1, max_length=4096)]
    token_type: Literal['Bearer']
    expires_in: Optional[StrictInt] = None
    refresh_token: Optional[Annotated[str, Field(min_length=1, max_length=4096)]] = None
    scope: Optional[Annotated[str, Field(max_length=4096)]] = None


class AuthError(Model):
    """``authError``: the RFC 6749 error body of ``/auth/token``."""
    NOT_NULLABLE = frozenset({'error_description', 'error_uri'})
    error: Literal['invalid_request', 'invalid_client', 'invalid_grant', 'invalid_scope', 'unauthorized_client',
                   'unsupported_grant_type']
    error_description: Optional[str] = None
    error_uri: Optional[Uri] = None


class AuthServerInfo(Model):
    """``authServerInfo``: the body of ``GET /auth/server``."""
    tokenURL: Uri


class Problem(Model):
    """``problem``: the reusable error response (Definition, "Problem")."""
    NOT_NULLABLE = frozenset({'type', 'title', 'status', 'detail', 'instance'})
    type: Optional[Uri] = None
    title: Optional[str] = None
    status: Optional[Annotated[int, Field(strict=True, ge=100, lt=600)]] = None
    detail: Optional[str] = None
    instance: Optional[Annotated[str, Field(min_length=3, max_length=8000)]] = None


# ---- notifiers ---------------------------------------------------------------------------------------------------
class MqttNotifierAuthenticationAnonymous(Model):
    """``mqttNotifierAuthenticationAnonymous``."""
    method: Literal['ANONYMOUS']


class MqttNotifierAuthenticationOauth2BearerToken(Model):
    """``mqttNotifierAuthenticationOauth2BearerToken``."""
    method: Literal['OAUTH2_BEARER_TOKEN']
    username: str


class MqttNotifierAuthenticationCertificate(Model):
    """``mqttNotifierAuthenticationCertificate``."""
    method: Literal['CERTIFICATE']
    caCert: str
    clientCert: str
    clientKey: str


class MqttNotifierBindingObject(Model):
    """``mqttNotifierBindingObject``: details of the MQTT notifier binding."""
    URIS: list[str]
    serialization: Literal['JSON']
    authentication: Annotated[Union[MqttNotifierAuthenticationAnonymous, MqttNotifierAuthenticationOauth2BearerToken,
                                    MqttNotifierAuthenticationCertificate], Field(discriminator='method')]


class NotifiersResponse(Model):
    """``notifiersResponse``: the notifier bindings a VTN supports; ``WEBHOOK`` must be true."""
    NOT_NULLABLE = frozenset({'MQTT'})
    WEBHOOK: StrictBool
    MQTT: Optional[MqttNotifierBindingObject] = None


class NotifierOperationsTopics(Model):
    """``notifierOperationsTopics``: MQTT topic names per operation."""
    NOT_NULLABLE = frozenset({'CREATE', 'ALL'})
    CREATE: Optional[str] = None
    UPDATE: str
    DELETE: str
    ALL: Optional[str] = None


class NotifierTopicsResponse(Model):
    """``notifierTopicsResponse``."""
    topics: NotifierOperationsTopics


#: The served model of each object type.
OBJECT_MODELS: dict[ObjectTypes, type[Model]] = {
    ObjectTypes.PROGRAM: Program, ObjectTypes.EVENT: Event, ObjectTypes.REPORT: Report,
    ObjectTypes.SUBSCRIPTION: Subscription, ObjectTypes.VEN: Ven, ObjectTypes.RESOURCE: Resource,
}

#: Every named schema of the definition and the model that covers it. ``venRequest`` and ``resourceRequest`` are
#: ``oneOf`` their two members; the simple string schemas are the annotated types used by the models' fields.
SCHEMAS: dict[str, Any] = {
    'program': Program, 'programRequest': ProgramRequest, 'report': Report, 'reportRequest': ReportRequest,
    'event': Event, 'eventRequest': EventRequest, 'subscription': Subscription,
    'subscriptionRequest': SubscriptionRequest, 'ven': Ven, 'venRequest': (VenVenRequest, BlVenRequest),
    'BlVenRequest': BlVenRequest, 'VenVenRequest': VenVenRequest, 'resource': Resource,
    'resourceRequest': (BlResourceRequest, VenResourceRequest), 'BlResourceRequest': BlResourceRequest,
    'VenResourceRequest': VenResourceRequest, 'objectMetadata': ObjectMetadata, 'interval': Interval,
    'intervalPeriod': IntervalPeriod, 'valuesMap': ValuesMap, 'point': Point,
    'eventPayloadDescriptor': EventPayloadDescriptor, 'reportPayloadDescriptor': ReportPayloadDescriptor,
    'reportDescriptor': ReportDescriptor, 'objectID': ObjectID, 'clientID': Name, 'venName': Name,
    'clientName': Name, 'target': Name, 'resourceName': Name, 'units': Name, 'readingType': Name,
    'notification': Notification, 'objectTypes': ObjectTypes, 'dateTime': DateTime, 'duration': Duration,
    'clientCredentialRequest': ClientCredentialRequest, 'clientCredentialResponse': ClientCredentialResponse,
    'authError': AuthError, 'authServerInfo': AuthServerInfo, 'problem': Problem,
    'notifiersResponse': NotifiersResponse, 'mqttNotifierBindingObject': MqttNotifierBindingObject,
    'mqttNotifierAuthenticationAnonymous': MqttNotifierAuthenticationAnonymous,
    'mqttNotifierAuthenticationOauth2BearerToken': MqttNotifierAuthenticationOauth2BearerToken,
    'mqttNotifierAuthenticationCertificate': MqttNotifierAuthenticationCertificate,
    'notifierOperationsTopics': NotifierOperationsTopics, 'notifierTopicsResponse': NotifierTopicsResponse,
}


def validate(model: type[Model], data: Any, notes: Optional[list[str]] = None) -> tuple[Optional[Model], list[str]]:
    """Check a decoded JSON value against ``model``.

    Returns ``(instance, [])`` when it conforms and ``(None, problems)`` when it does not; each problem is one line,
    ``<location>: <what is wrong>``, with the location written as a dotted path into the JSON (``intervals.0.id``).

    An explicit ``null`` for an optional property the schema does not mark ``nullable`` is a problem like any other,
    unless a ``notes`` list is given: then it is added to ``notes`` (naming the schema and property), the property
    is taken as absent, and validation carries on. The VTN uses this to accept, and still report, what several
    clients send for every property they leave unset.
    """
    try:
        return model.model_validate(data, context=None if notes is None else {'notes': notes}), []
    except ValidationError as error:
        problems = []
        for item in error.errors(include_url=False):
            location = '.'.join(str(part) for part in item['loc']) or '(body)'
            message = item['msg'].removeprefix('Value error, ')
            problems.append(f'{location}: {message}')
        return None, problems
