# Protocol Proxy OpenADR 3 Library

An OpenADR 3.1.0 protocol library for Python with both roles of the standard:

* the **VTN** (Virtual Top Node), the resource server that business logic publishes programs and events through and
  that collects reports, and
* the **VEN** (Virtual End Node), the client that follows programs and events and sends reports.

The two roles share one set of models written from the OpenADR 3.1.0 OpenAPI definition. They are plain asyncio
objects with no global state, so they can be embedded in an application directly, and they are also available to a
[Protocol Proxy](https://github.com/eclipse-volttron/lib-protocol-proxy) Manager through the `Openadr3Proxy` class,
which hosts any number of VTNs and VENs in a separate proxy process.

The library knows OpenADR 3.1 and nothing else. Programs, payload types, targets and attribute names are whatever
the user supplies; there is no database and no user interface.

## Automatically installed dependencies
- python = ">=3.10,<4.0"
- aiohttp (HTTP server and client), pydantic 2 (the models).
- protocol-proxy = ">=2.0.0rc3", only with the `proxy` extra.

# Installation

```shell
pip install protocol-proxy-openadr3            # the protocol layer: VTN, VEN, models, store, evidence
pip install "protocol-proxy-openadr3[proxy]"   # with the Protocol Proxy core, for the proxy class
```

Importing `protocol_proxy.protocol.openadr3` and using the roles does not need the Protocol Proxy core; only
`Openadr3Proxy` (also reachable as `PROXY_CLASS`) does, and it is imported on first use.

# The VTN role

A `VTN` binds its own listener, terminates TLS, authenticates clients with the OAuth 2 client-credentials flow and
serves every path of the definition: `/programs`, `/events`, `/reports`, `/subscriptions`, `/vens`, `/resources`,
`/auth/server`, `/auth/token` and `/notifiers`. The application that embeds it is the business logic: it creates
programs and events through methods of the object, which pass through the same rules, the same store and the same
notifications as a request over HTTP.

```python
import asyncio
from protocol_proxy.protocol.openadr3 import VTN

async def main():
    vtn = VTN('0.0.0.0', 8443, cert_path='vtn.crt', key_path='vtn.key')
    vtn.add_listener(lambda change: print(change.operation, change.kind, change.client_id, change.data))
    await vtn.start()
    await vtn.register_client('ven-17', 'a long secret', role='ven')

    program = await vtn.create_program({'programName': 'ResTOU'})
    await vtn.create_event({
        'programID': program['id'],
        'eventName': 'day-ahead prices',
        'intervalPeriod': {'start': '2030-06-01T00:00:00Z', 'duration': 'PT1H'},
        'payloadDescriptors': [{'objectType': 'EVENT_PAYLOAD_DESCRIPTOR', 'payloadType': 'PRICE',
                                'units': 'KWH', 'currency': 'USD'}],
        'reportDescriptors': [{'payloadType': 'USAGE', 'units': 'KWH'}],
        'intervals': [{'id': 0, 'payloads': [{'type': 'PRICE', 'values': [0.17]}]},
                      {'id': 1, 'payloads': [{'type': 'PRICE', 'values': [0.21]}]}],
    })
    ...
    print(await vtn.reports())      # what the VENs have reported
    await vtn.stop()

asyncio.run(main())
```

What it does:

* **Objects.** Create, read, update, delete and search for all six object types, with the definition's query
  filters (`programID`, `eventID`, `clientName`, `venName`, `resourceName`, `venID`, `targets`, `objects`, `active`)
  and `skip`/`limit` pagination. The VTN issues `id`, `createdDateTime`, `modificationDateTime` and `objectType`
  and ignores them in request bodies. Program names, ven names and a ven's resource names are unique; an event must
  name an existing program and a report an existing event. Errors are `problem` objects.
* **Authentication.** Clients are provisioned with `register_client(client_id, client_secret, role, scopes)`; the
  role (`ven` or `bl`) gives the default scopes of the definition. `/auth/token` exchanges the credentials (form body
  or HTTP Basic) for an opaque bearer token; `/auth/server` names the token endpoint, which may be an external one
  (`token_url=`). Every operation requires the scope the definition names for it; `scope_overrides=` changes the
  scope of individual operations. `anonymous_scopes=` serves requests without a token, for a VTN that publishes
  public information.
* **Object privacy.** A VEN client sees only the vens, resources, reports and subscriptions that carry its client
  ID, which the VTN writes into what a VEN creates. Programs and events with `targets` are visible to a VEN only
  through targets that business logic granted it on its ven and resource objects, and it is shown only those targets.
  Business logic clients see everything.
* **Notifications.** Webhook subscriptions: a callback URL must be HTTPS and must answer the `echo` challenge before
  the subscription is accepted; notifications are then queued per callback URL, delivered in order with retry and
  back-off, and never delay the operation that caused them. Subscribers are notified only of objects they may see.
  `/notifiers` reports the webhook binding; the MQTT topic paths answer 404.
* **Local API.** `create`, `update`, `delete`, `get`, `list` for any object type (with the shorthands
  `create_program`, `create_event`, `reports()`, `vens()`...), `register_client`, `remove_client`, and
  `add_listener` for a callback after every create, update and delete, whether it came from a client or from the
  application itself.
* **Decisions.** `accept_object=` is asked before anything a VEN writes is stored (for example to accept ven objects
  only from enrolled customers) and `allow_callback_url=` before a callback URL is used (for example to refuse
  private addresses). Both may be coroutines; both default to yes.
* **TLS.** Give `ssl_context=`, or `cert_path=`/`key_path=` and optionally `ca_path=` to verify client certificates
  (`client_auth='optional'` or `'required'`). OpenADR 3 requires HTTPS with TLS 1.2 or later, so a VTN without TLS
  material does not start unless `allow_plain_http=True` is passed, which is meant for tests.

## The store

Everything the VTN serves (objects, client credentials with salted hashes of their secrets, digests of issued
tokens) is read and written through a `Store`: four coroutines over a `Record`.

```python
class Store:
    async def put(self, record: Record) -> None: ...
    async def get(self, kind: str, id: str) -> Record | None: ...
    async def delete(self, kind: str, id: str) -> Record | None: ...
    async def list(self, kind: str, where: Mapping[str, Any] | None = None) -> list[Record]: ...
    async def close(self) -> None: ...
```

A `Record` has a `kind` (`program`, `event`, `report`, `subscription`, `ven`, `resource`, `client`, `token`), an
`id`, the JSON object as served in `data`, the request body as the client sent it in `raw` and the validation
`problems` found in it. The default `MemoryStore` keeps everything in memory, or with `MemoryStore(state_dir)` also
in a JSON file that is restored on the next start. An application with its own database supplies its own `Store`
(`VTN(store=...)`) and checks it with the conformance checks shipped for that purpose:

```python
from protocol_proxy.protocol.openadr3.testing import run_store_checks

async def test_my_store():
    await run_store_checks(lambda: MyStore(connection))
```

## Strict and lenient

`VTN(mode='strict')`, the default, answers an invalid request as the specification says: 400 with a `problem` for
a body that lacks required properties or does not fit the schema, and for invalid query parameters.

`VTN(mode='lenient')` is for recording what a non-conforming client sends. The same checks run, but an invalid object
is stored as received and answered as if it had been accepted; the problems are listed in the evidence record of the
exchange and kept with the stored object, next to the body as received. Authentication, scopes, object privacy,
unique names and bodies that are not JSON objects are handled the same in both modes.

In both modes an explicit `null` for an optional property that the definition does not mark nullable is accepted,
reported as a problem and treated as if the property were absent.

## Evidence

Both roles take an `evidence=` listener, a function or coroutine function that is given every HTTP exchange the object
takes part in as an `Exchange`: `role`, `direction` (`inbound` or `outbound`), `method`, `url`, `path`, `query`,
`status`, the request and response bodies as raw bytes, the headers of interest of both, the authenticated
`client_id`, the `peer` address, the TLS facts when the exchange was over TLS (`version`, `cipher`,
`peer_certificate_sha256`), `started` and `finished` times, the `operation` (the definition's `operationId`),
the validation `problems` and, for an outbound request that got no response, the `error`. `Exchange.as_dict()` is a
JSON-serialisable form. Evidence contains credentials exactly as they were sent.

```python
from protocol_proxy.protocol.openadr3 import VTN, Exchange

def record(exchange: Exchange):
    print(exchange.direction, exchange.method, exchange.path, exchange.status, exchange.problems)

vtn = VTN(port=8443, cert_path='vtn.crt', key_path='vtn.key', mode='lenient', evidence=record)
```

# The VEN role

A `VEN` obtains a token (finding the token endpoint through `/auth/server` unless `token_url=` is given) and renews
it when it expires, creates or updates its ven and resource objects, follows programs and events by polling, by
webhook subscription or both, and posts reports.

```python
import asyncio
from protocol_proxy.protocol.openadr3 import VEN, build_report

async def main():
    async def on_event(operation, event):           # 'CREATE', 'UPDATE' or 'DELETE'
        print(operation, event['id'], event.get('eventName'))
        if operation != 'DELETE' and event.get('reportDescriptors'):
            report = build_report(event, ven.client_name,
                                  lambda descriptor, resource, interval: 1.5,       # the reading for each value
                                  resource_names=list(ven.resources))
            await ven.create_report(report)

    ven = VEN('https://vtn.example.com:8443', client_id='ven-17', client_secret='a long secret',
              ven_name='building-17', attributes=[{'type': 'LOCATION', 'values': ['basement']}],
              resources=[{'resourceName': 'heat-pump-1'}],
              poll_interval=60, on_event=on_event)
    await ven.start()
    ...
    await ven.stop()

asyncio.run(main())
```

* **Polling** (`poll_interval=`) reads programs and events, with `event_filters=` and `program_filters=` as query
  parameters, and calls `on_event`/`on_program` for what is new, changed or gone.
* **Webhooks** (`webhook=True`) start a small listener (`webhook_host`, `webhook_port`, and for TLS
  `webhook_cert_path`/`webhook_key_path`), create a subscription whose callback URL is `webhook_url=` or the
  listener's own address, answer the VTN's `echo` challenge and accept only notifications that carry the
  subscription's bearer token. An object learned from a notification is not announced again by the next poll.
* **Reports.** `create_report`, `update_report`, `delete_report`; `build_report` makes a report from an event's
  reportDescriptors (which intervals, per resource or aggregated) and `report_intervals` and `resolve_intervals`
  work out the intervals and their timing.
* **Everything else** of the API is available through `request`, `call` and `search` (which reads every page).
* **TLS.** The VTN's certificate is verified against the system's trust store or `ca_path=`; `verify=False` turns
  verification off; `cert_path=`/`key_path=` present a client certificate.
* Without `client_id` and `client_secret` the VEN makes its requests without a token, for VTNs that serve public
  information.

# Use through a Protocol Proxy Manager

A Protocol Proxy Manager launches the proxy from the manifest shipped with the package (`proxy.toml`, published under
the `protocol_proxy.manifests` entry point as `openadr3`):

```shell
python -m protocol_proxy.proxy protocol_proxy.protocol.openadr3.openadr3_proxy:Openadr3Proxy [manager options]
```

The proxy takes no protocol-specific launch options. Everything about a remote arrives in messages, and the caller's
remote id (protocol-proxy header version 2) identifies the remote in every message after `REGISTER_REMOTE`. Objects
are passed whole, as the JSON objects of the definition, under topics named after the API's paths.

| Message | Purpose |
|---|---|
| `REGISTER_REMOTE` | Create (or replace) a remote. `role: "vtn"` serves a VTN on `bind_host`:`port` with the `VTN` settings (`base_path`, `mode`, `cert_path`, `key_path`, `ca_path`, `client_auth`, `allow_plain_http`, `public_url`, `token_lifetime`, `allow_http_callbacks`, `verify_callbacks`, `webhook_verify`...), `state_dir` for a store kept on disk and `clients`, a list of `{client_id, client_secret, role, scopes}`. `role: "ven"` starts a VEN towards `vtn_url` with the `VEN` settings (`client_id`, `client_secret`, `ven_name`, `attributes`, `resources`, `poll_interval`, `webhook`, `ca_path`, `verify`...). `evidence: true` turns on evidence pushes. |
| `READ_RESOURCES` | Reply with the values of `topics`. VTN: `programs`, `events`, `reports`, `vens`, `resources`, `subscriptions`, `<those>/<id>`, `records/<those>/<id>` (the object with the body as received and its problems), `clients`, `status`. VEN: `programs` and `events` as last seen (`refresh: true` polls first), `reports`, `vens`, `resources`, `subscriptions` read from the VTN, `<those>/<id>`, `ven`, `status`. |
| `WRITE_RESOURCES` | Apply `values` (`{topic: value}`). VTN, as its business logic: `<plural>` with an object or a list creates, `<plural>/<id>` with an object replaces and with `null` deletes, `clients/<client id>` provisions or (`null`) removes a client, `mode` switches between `strict` and `lenient`; `validate: false` stores objects that do not fit the schema. VEN: `reports` creates a report, `reports/<id>` replaces or deletes it, `ven` updates the ven object's attributes, `resources/<resourceName>` creates, updates or deletes a resource. |
| `DESCRIBE_REMOTE` | The remote's `status`. |
| `CLOSE_REMOTE` | Stop the listener or the client session and forget the remote. |

Replies have the form `{"result": ..., "error": ...}`, both keyed by topic.

What happens unprompted is sent to the manager, tagged with the remote id:

| Push | Payload |
|---|---|
| `RECEIVE_OBJECTS` | `{"result": {"<plural>/<id>": {"operation": ..., "object": {...}}}}` with the operation `CREATE`, `UPDATE` or `DELETE`. From a VEN: programs and events as they appear, change and disappear. From a VTN: what its clients write (vens, resources, reports, subscriptions), with `client_id`, the body as received in `raw` and its `problems`. |
| `RECEIVE_EVIDENCE` | `{"result": <Exchange.as_dict()>}` for every HTTP exchange, when the registration asked for `evidence`: bodies in hex and, when they are text, as text. |

# Development

```shell
pip install -e ".[proxy]" pytest pytest-asyncio pyyaml cryptography
python -m pytest tests
```

The tests run both roles against each other on the loopback interface, over plain HTTP and over TLS with a
throw-away certificate, and launch the proxy from its manifest under the Protocol Proxy core's conformance checks.
The checks that compare the models and the operation table with the OpenAPI definition itself need the definition,
which is not distributed with this package: set `OPENADR3_OPENAPI` to the path of the OpenADR 3.1.0 YAML to run them;
they are skipped otherwise. One test drives the VEN and BL clients of the
[openadr3-client](https://github.com/ElaadNL/openadr3-client) package against the VTN and is skipped when that package
is not installed.

`protocol_proxy.protocol.openadr3.testing` has helpers for tests of code that uses this package: `loopback_vtn` (a
started VTN on a free loopback port), `EvidenceLog` (an evidence listener that keeps what it is given),
`WebhookSink` (a callback endpoint), `self_signed_certificate` and `run_store_checks`.
