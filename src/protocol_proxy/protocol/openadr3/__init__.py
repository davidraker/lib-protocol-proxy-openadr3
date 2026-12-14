"""OpenADR 3.1.0 for protocol_proxy: the VTN (server) and VEN (client) roles and the proxy that hosts them.

The protocol layer (:class:`VTN`, :class:`VEN`, the models, the store and the evidence hook) needs only aiohttp and
pydantic and can be embedded in any asyncio application. The proxy class needs the ``protocol-proxy`` library (the
``proxy`` extra) and is therefore imported only when asked for: ``Openadr3Proxy`` and ``PROXY_CLASS`` resolve on first
access.
"""
from . import models
from .auth import BL_SCOPES, SCOPES, VEN_SCOPES, Client
from .evidence import Exchange, TlsFacts
from .notifications import TargetView, WebhookNotifier
from .reports import AGGREGATED_REPORT, build_report, report_intervals
from .store import KINDS, OBJECT_KINDS, MemoryStore, Record, Store
from .timing import event_is_active, resolve_intervals
from .ven import VEN, VtnError
from .vtn import OPERATIONS, VTN, Change, Rejected

__all__ = ['AGGREGATED_REPORT', 'BL_SCOPES', 'Change', 'Client', 'Exchange', 'KINDS', 'MemoryStore', 'OBJECT_KINDS',
           'OPERATIONS', 'Openadr3Proxy', 'PROXY_CLASS', 'Record', 'Rejected', 'SCOPES', 'Store', 'TargetView',
           'TlsFacts', 'VEN', 'VEN_SCOPES', 'VTN', 'VtnError', 'WebhookNotifier', 'build_report', 'event_is_active',
           'models', 'report_intervals', 'resolve_intervals']


def __getattr__(name: str):
    if name in ('Openadr3Proxy', 'PROXY_CLASS'):
        from .openadr3_proxy import Openadr3Proxy
        return Openadr3Proxy
    raise AttributeError(f'module {__name__!r} has no attribute {name!r}')
