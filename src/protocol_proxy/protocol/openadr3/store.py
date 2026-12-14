"""Where the VTN role keeps everything it serves: the :class:`Store` interface and the in-memory default.

The VTN reads and writes every object, client credential and issued token through a :class:`Store`, so an embedding
application can keep them in its own database by supplying its own implementation. The interface is four coroutines
over :class:`Record`; all of the OpenADR rules (identifiers, timestamps, uniqueness of names, visibility, filters,
pagination) are applied by the VTN above it, and the store only has to remember what it is given.

``testing.run_store_checks`` holds any implementation to the contract described here.
"""
from __future__ import annotations

import abc
import copy
import json
import logging
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional

__all__ = ['KINDS', 'OBJECT_KINDS', 'MemoryStore', 'Record', 'Store']

_log = logging.getLogger(__name__)

#: The kinds that are OpenADR objects, served under ``/<kind>s``.
OBJECT_KINDS = ('program', 'event', 'report', 'subscription', 'ven', 'resource')
#: Every kind a store must hold. ``client`` records are credentials (``data``: ``clientID``, ``role``, ``scopes``,
#: ``salt``, ``secretHash``); ``token`` records are issued bearer tokens, keyed by the SHA-256 of the token
#: (``data``: ``clientID``, ``scopes``, ``expires`` as seconds since the epoch).
KINDS = OBJECT_KINDS + ('client', 'token')


@dataclass
class Record:
    """One stored item.

    :ivar kind: one of :data:`KINDS`.
    :ivar id: the identifier within the kind: the object ID the VTN issued, the client ID, or the token digest.
    :ivar data: the JSON object as the VTN serves it (for objects: the request's properties plus ``id``,
        ``createdDateTime``, ``modificationDateTime``, ``objectType`` and, where the schema has it, ``clientID``).
    :ivar raw: the JSON body exactly as a client sent it (before the VTN's own properties were added and whatever
        validation made of it); ``None`` for objects created through the local API.
    :ivar problems: what validation found wrong with ``raw``. In strict mode only deviations that are tolerated
        appear here (an explicit ``null`` for a property that is not nullable); in lenient mode anything may, and
        the object was then stored as received.
    """
    kind: str
    id: str
    data: dict[str, Any]
    raw: Optional[dict[str, Any]] = None
    problems: list[str] = field(default_factory=list)

    def copy(self) -> 'Record':
        return copy.deepcopy(self)


class Store(abc.ABC):
    """The persistence contract of the VTN role.

    * ``put`` followed by ``get`` returns an equal record; ``put`` on an existing ``(kind, id)`` replaces it.
    * Records are isolated from the caller: changing a record after ``put``, or one returned by ``get`` or ``list``,
      does not change what the store holds.
    * ``list`` returns records in the order their ids were first put (an update keeps the position; a deleted id
      that is put again goes to the end), so skip/limit pagination is stable.
    * ``where`` selects on equality of top-level ``data`` properties; a record lacking the property does not match.
    * Kinds are independent namespaces; an unknown kind raises ``ValueError``.

    The VTN serialises its writes, so an implementation need not provide transactions across calls.
    """

    @abc.abstractmethod
    async def put(self, record: Record) -> None:
        """Insert or replace the record with this ``kind`` and ``id``."""

    @abc.abstractmethod
    async def get(self, kind: str, id: str) -> Optional[Record]:
        """The record, or ``None`` when there is none."""

    @abc.abstractmethod
    async def delete(self, kind: str, id: str) -> Optional[Record]:
        """Remove the record and return it, or ``None`` when there was none."""

    @abc.abstractmethod
    async def list(self, kind: str, where: Optional[Mapping[str, Any]] = None) -> list[Record]:
        """Every record of the kind whose ``data`` equals ``where`` on each named property, in insertion order."""

    async def close(self) -> None:
        """Release whatever the store holds open. Called by ``VTN.stop()``; the default does nothing."""


def _check_kind(kind: str) -> None:
    if kind not in KINDS:
        raise ValueError(f'Unknown kind {kind!r}; expected one of {", ".join(KINDS)}.')


class MemoryStore(Store):
    """The default store: dictionaries, optionally mirrored to one JSON file.

    With ``state_dir`` the whole content is written to ``<state_dir>/<name>.json`` after every change (atomically:
    a temporary file renamed into place) and read back on construction, so a restart keeps the objects, the clients
    and the tokens that were issued.
    """

    def __init__(self, state_dir: Optional[str | os.PathLike] = None, name: str = 'openadr3_vtn'):
        self._records: dict[str, dict[str, Record]] = {kind: {} for kind in KINDS}
        self.path: Optional[Path] = Path(state_dir) / f'{name}.json' if state_dir else None
        if self.path is not None and self.path.exists():
            self._load()

    def _load(self) -> None:
        try:
            content = json.loads(self.path.read_text(encoding='utf8'))
            for kind in KINDS:
                for item in content.get(kind, []):
                    self._records[kind][item['id']] = Record(kind=kind, id=item['id'], data=item['data'],
                                                             raw=item.get('raw'), problems=item.get('problems') or [])
        except (OSError, ValueError, KeyError, TypeError) as e:
            _log.warning(f'Could not restore the store from {self.path}: {e}')

    def _save(self) -> None:
        if self.path is None:
            return
        content = {kind: [asdict(record) for record in records.values()] for kind, records in self._records.items()}
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.path.with_suffix('.json.tmp')
            temporary.write_text(json.dumps(content), encoding='utf8')
            os.replace(temporary, self.path)
        except OSError as e:
            _log.warning(f'Could not write the store to {self.path}: {e}')

    async def put(self, record: Record) -> None:
        _check_kind(record.kind)
        self._records[record.kind][record.id] = record.copy()
        self._save()

    async def get(self, kind: str, id: str) -> Optional[Record]:
        _check_kind(kind)
        record = self._records[kind].get(id)
        return record.copy() if record is not None else None

    async def delete(self, kind: str, id: str) -> Optional[Record]:
        _check_kind(kind)
        record = self._records[kind].pop(id, None)
        if record is not None:
            self._save()
        return record

    async def list(self, kind: str, where: Optional[Mapping[str, Any]] = None) -> list[Record]:
        _check_kind(kind)
        missing = object()
        return [record.copy() for record in self._records[kind].values()
                if not where or all(record.data.get(name, missing) == value for name, value in where.items())]
