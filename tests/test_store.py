"""The store contract on the shipped MemoryStore, in memory and mirrored to a state directory."""
import json

import pytest

from protocol_proxy.protocol.openadr3 import MemoryStore, Record
from protocol_proxy.protocol.openadr3.testing import run_store_checks


async def test_memory_store_conforms():
    await run_store_checks(MemoryStore)


async def test_memory_store_with_state_dir_conforms(tmp_path):
    count = iter(range(100))
    await run_store_checks(lambda: MemoryStore(tmp_path / f'state-{next(count)}'))


async def test_store_checks_accept_an_async_factory():
    async def factory():
        return MemoryStore()
    await run_store_checks(factory)


async def test_store_checks_catch_a_store_that_shares_its_records():
    class Leaky(MemoryStore):
        async def get(self, kind, id):
            return self._records[kind].get(id)

        async def list(self, kind, where=None):
            return [record for record in self._records[kind].values()
                    if not where or all(record.data.get(k) == v for k, v in where.items())]
    with pytest.raises(AssertionError):
        await run_store_checks(Leaky)


async def test_state_directory_restores_everything(tmp_path):
    store = MemoryStore(tmp_path)
    await store.put(Record('program', 'p1', {'id': 'p1', 'programName': 'one'}, raw={'programName': 'one'},
                           problems=['a problem']))
    await store.put(Record('token', 'digest', {'clientID': 'c', 'scopes': [], 'expires': 12.5}))
    await store.put(Record('event', 'e1', {'id': 'e1'}))
    await store.delete('event', 'e1')
    assert json.loads((tmp_path / 'openadr3_vtn.json').read_text())['program'][0]['id'] == 'p1'
    restored = MemoryStore(tmp_path)
    assert await restored.get('program', 'p1') == Record('program', 'p1', {'id': 'p1', 'programName': 'one'},
                                                          raw={'programName': 'one'}, problems=['a problem'])
    assert (await restored.get('token', 'digest')).data['expires'] == 12.5
    assert await restored.list('event') == []


async def test_unreadable_state_file_starts_empty(tmp_path):
    (tmp_path / 'openadr3_vtn.json').write_text('not json')
    assert await MemoryStore(tmp_path).list('program') == []
