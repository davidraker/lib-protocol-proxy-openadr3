"""Shared fixtures: a loopback VTN with its evidence log and a small HTTP client that speaks as BL or as a VEN."""
from __future__ import annotations

import json
from typing import Any, Optional

import aiohttp
import pytest

from protocol_proxy.protocol.openadr3.testing import BL_CLIENT, VEN_CLIENT, EvidenceLog, loopback_vtn

OTHER_VEN = ('other-ven', 'other-secret')


class Api:
    """Requests to a VTN as one of its registered clients (``bl``, ``ven``, ``other``) or with no token (``None``)."""

    def __init__(self, vtn, session: aiohttp.ClientSession):
        self.vtn = vtn
        self.session = session
        self.credentials = {'bl': BL_CLIENT, 'ven': VEN_CLIENT, 'other': OTHER_VEN}
        self.tokens: dict[str, str] = {}

    async def token(self, who: str) -> str:
        if who not in self.tokens:
            client_id, client_secret = self.credentials[who]
            status, body = await self.form('/auth/token', {'grant_type': 'client_credentials', 'client_id': client_id,
                                                           'client_secret': client_secret})
            assert status == 200, body
            self.tokens[who] = body['access_token']
        return self.tokens[who]

    async def form(self, path: str, fields: dict, headers: Optional[dict] = None) -> tuple[int, Any]:
        async with self.session.post(f'{self.vtn.url}{path}', data=fields, headers=headers) as response:
            return response.status, await response.json()

    async def call(self, method: str, path: str, who: Optional[str] = 'bl', *, body: Any = None, params: Any = None,
                   headers: Optional[dict] = None, data: Optional[bytes] = None) -> tuple[int, Any]:
        headers = dict(headers or {})
        if who is not None:
            headers['Authorization'] = f'Bearer {await self.token(who)}'
        if body is not None:
            data = json.dumps(body).encode('utf8')
            headers.setdefault('Content-Type', 'application/json')
        async with self.session.request(method, f'{self.vtn.url}{path}', data=data, params=params,
                                        headers=headers) as response:
            text = await response.text()
            return response.status, json.loads(text) if text else None

    async def get(self, path: str, who: Optional[str] = 'bl', **params: Any) -> tuple[int, Any]:
        return await self.call('GET', path, who, params=params or None)

    async def post(self, path: str, body: Any, who: Optional[str] = 'bl') -> tuple[int, Any]:
        return await self.call('POST', path, who, body=body)

    async def put(self, path: str, body: Any, who: Optional[str] = 'bl') -> tuple[int, Any]:
        return await self.call('PUT', path, who, body=body)

    async def delete(self, path: str, who: Optional[str] = 'bl') -> tuple[int, Any]:
        return await self.call('DELETE', path, who)


@pytest.fixture
def evidence() -> EvidenceLog:
    return EvidenceLog()


@pytest.fixture
async def vtn(evidence):
    async with loopback_vtn(evidence=evidence) as server:
        await server.register_client(*OTHER_VEN, role='ven')
        yield server


@pytest.fixture
async def api(vtn):
    async with aiohttp.ClientSession() as session:
        yield Api(vtn, session)


EVENT = {'eventName': 'price event', 'intervalPeriod': {'start': '2030-01-01T00:00:00Z', 'duration': 'PT1H'},
         'payloadDescriptors': [{'objectType': 'EVENT_PAYLOAD_DESCRIPTOR', 'payloadType': 'PRICE', 'units': 'KWH',
                                 'currency': 'USD'}],
         'reportDescriptors': [{'payloadType': 'USAGE', 'readingType': 'DIRECT_READ', 'units': 'KWH'}],
         'intervals': [{'id': 0, 'payloads': [{'type': 'PRICE', 'values': [0.17]}]},
                       {'id': 1, 'payloads': [{'type': 'PRICE', 'values': [0.21]}]}]}


def event_for(program: dict, **changes: Any) -> dict:
    return {**EVENT, 'programID': program['id'], **changes}


def report_for(event: dict, **changes: Any) -> dict:
    return {'eventID': event['id'], 'clientName': 'VEN-999', 'resources': [{
        'resourceName': 'RESOURCE-999', 'intervals': [{'id': 0, 'payloads': [{'type': 'USAGE', 'values': [1.5]}]}]}],
        **changes}
