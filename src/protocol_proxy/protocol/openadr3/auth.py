"""Authentication and authorization for the VTN role: clients, secrets, bearer tokens and scopes.

The Definition ("OAuth 2.0 client credential flow") has a client trade a client ID and secret, provisioned out of
band, for a short-lived bearer token; the token is then resolved to scopes on every request and the scopes decide
which operations are allowed ("Step 4: Enforce Access Control"). Bearer tokens here are opaque random strings; the
store keeps their SHA-256 digest with the client and scopes they stand for (the Definition, "Bearer tokens", leaves
the format to the VTN). Client secrets are kept as salted scrypt hashes.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass
from typing import Callable, Iterable, Optional

from .store import Record, Store

__all__ = ['Authenticator', 'BL_SCOPES', 'Client', 'ROLE_SCOPES', 'SCOPES', 'VEN_SCOPES', 'has_scope', 'hash_secret',
           'token_digest']

#: The scopes of ``securitySchemes.oAuth2ClientCredentials``, with the definition's descriptions.
SCOPES = {
    'read_all': 'BL can read all resources',
    'read_targets': 'VENs may only read objects with targets by providing matching targets',
    'read_ven_objects': 'VENs may only read objects whose clientID matches their own',
    'write_programs': 'Only BL can write to programs',
    'write_events': 'Only BL can write to events',
    'write_reports': 'only VENs can write to reports',
    'write_subscriptions': 'VENs and BL can write to subscriptions',
    'write_vens': 'VENS and BL can write to vens and resources',
}
#: What a business-logic client is granted by default.
BL_SCOPES = frozenset({'read_all', 'write_programs', 'write_events', 'write_subscriptions', 'write_vens'})
#: What a VEN client is granted by default.
VEN_SCOPES = frozenset({'read_targets', 'read_ven_objects', 'write_reports', 'write_subscriptions', 'write_vens'})
ROLE_SCOPES = {'bl': BL_SCOPES, 'ven': VEN_SCOPES}


def has_scope(granted: Iterable[str], required: str) -> bool:
    """Whether ``granted`` satisfies an operation's ``required`` scope.

    ``read_all`` satisfies every read scope: the Definition gives BL "unrestricted read access to all objects" while
    the YAML names ``read_targets`` or ``read_ven_objects`` on the operations both roles use. ``read_bl``, which the
    YAML names on some MQTT topic operations without defining it, is treated as ``read_all``.
    """
    granted = set(granted)
    if required in granted:
        return True
    return required.startswith('read_') and 'read_all' in granted


def hash_secret(secret: str, salt: bytes) -> str:
    """The stored form of a client secret: hex scrypt of the secret under ``salt``."""
    return hashlib.scrypt(secret.encode('utf8'), salt=salt, n=2 ** 14, r=8, p=1, dklen=32).hex()


def token_digest(token: str) -> str:
    """The store key of a bearer token: its hex SHA-256, so the store never holds a usable token."""
    return hashlib.sha256(token.encode('utf8')).hexdigest()


@dataclass(frozen=True)
class Client:
    """An authenticated (or registered) API client.

    :ivar client_id: the client ID; written into ``clientID`` of objects the client creates.
    :ivar role: ``bl`` or ``ven``. Decides which request schema applies to ven and resource writes and whether the
        object privacy rules of the Definition restrict what the client sees.
    :ivar scopes: the scopes granted.
    """
    client_id: Optional[str]
    role: str
    scopes: frozenset[str]

    @property
    def is_bl(self) -> bool:
        return self.role == 'bl'


class Authenticator:
    """Client registration, the client-credentials grant and token resolution, all through the store."""

    def __init__(self, store: Store, token_lifetime: float = 3600.0, clock: Callable[[], float] = time.time):
        self.store = store
        self.token_lifetime = token_lifetime
        self.clock = clock

    async def register_client(self, client_id: str, client_secret: str, role: str = 'ven',
                              scopes: Optional[Iterable[str]] = None) -> Client:
        """Create or replace a client. ``scopes`` defaults to the role's (:data:`ROLE_SCOPES`)."""
        if role not in ROLE_SCOPES:
            raise ValueError(f'Unknown client role {role!r}; expected bl or ven.')
        granted = frozenset(scopes) if scopes is not None else ROLE_SCOPES[role]
        unknown = sorted(granted - set(SCOPES))
        if unknown:
            raise ValueError(f'Unknown scopes: {", ".join(unknown)}.')
        salt = secrets.token_bytes(16)
        hashed = await asyncio.to_thread(hash_secret, client_secret, salt)      # scrypt is slow by design
        await self.store.put(Record(kind='client', id=client_id, data={
            'clientID': client_id, 'role': role, 'scopes': sorted(granted), 'salt': salt.hex(),
            'secretHash': hashed}))
        return Client(client_id, role, granted)

    async def remove_client(self, client_id: str) -> bool:
        """Forget a client and every token issued to it."""
        removed = await self.store.delete('client', client_id)
        for record in await self.store.list('token', {'clientID': client_id}):
            await self.store.delete('token', record.id)
        return removed is not None

    async def client(self, client_id: str) -> Optional[Client]:
        record = await self.store.get('client', client_id)
        if record is None:
            return None
        return Client(client_id, record.data.get('role', 'ven'), frozenset(record.data.get('scopes') or ()))

    async def check_secret(self, client_id: str, client_secret: str) -> Optional[Client]:
        """The client when the secret is right, else ``None``."""
        record = await self.store.get('client', client_id)
        if record is None:
            return None
        try:
            expected = await asyncio.to_thread(hash_secret, client_secret, bytes.fromhex(record.data['salt']))
        except (KeyError, ValueError):
            return None
        if not hmac.compare_digest(expected, str(record.data.get('secretHash'))):
            return None
        return Client(client_id, record.data.get('role', 'ven'), frozenset(record.data.get('scopes') or ()))

    async def issue_token(self, client: Client, scopes: Optional[Iterable[str]] = None) -> tuple[str, int, list[str]]:
        """Issue a bearer token for ``client`` limited to ``scopes`` (default: all it is granted).

        Returns ``(token, expires_in, scopes)``.
        """
        granted = sorted(client.scopes if scopes is None else set(scopes) & client.scopes)
        now = self.clock()
        for record in await self.store.list('token', {'clientID': client.client_id}):     # drop its expired tokens
            if float(record.data.get('expires', 0)) <= now:
                await self.store.delete('token', record.id)
        token = secrets.token_urlsafe(32)
        expires = now + self.token_lifetime
        await self.store.put(Record(kind='token', id=token_digest(token), data={
            'clientID': client.client_id, 'scopes': granted, 'expires': expires}))
        return token, int(self.token_lifetime), granted

    async def resolve(self, token: str) -> Optional[Client]:
        """The client a bearer token stands for, with the token's scopes; ``None`` when unknown or expired (expired
        tokens are removed as they are met)."""
        digest = token_digest(token)
        record = await self.store.get('token', digest)
        if record is None:
            return None
        if float(record.data.get('expires', 0)) <= self.clock():
            await self.store.delete('token', digest)
            return None
        client = await self.client(record.data.get('clientID'))
        if client is None:
            return None
        return Client(client.client_id, client.role, frozenset(record.data.get('scopes') or ()))
