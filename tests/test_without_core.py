"""The protocol layer must work where the protocol-proxy core is not installed: only the proxy class needs it."""
import subprocess
import sys
import textwrap

SCRIPT = textwrap.dedent('''
    import asyncio, importlib.abc, sys

    class NoCore(importlib.abc.MetaPathFinder):
        """Makes the core's modules unimportable, as if only this package were installed."""
        def find_spec(self, name, path, target=None):
            if name.split('.')[:2] in (['protocol_proxy', 'proxy'], ['protocol_proxy', 'ipc'], ['protocol_proxy', 'manager']):
                raise ModuleNotFoundError(f'No module named {name!r}', name=name)

    sys.meta_path.insert(0, NoCore())

    import protocol_proxy.protocol.openadr3 as package
    from protocol_proxy.protocol.openadr3 import VEN
    from protocol_proxy.protocol.openadr3.testing import VEN_CLIENT, loopback_vtn

    async def main():
        async with loopback_vtn() as vtn:
            program = await vtn.create_program({'programName': 'p'})
            await vtn.create_event({'programID': program['id'], 'eventName': 'e'})
            ven = VEN(vtn.url, client_id=VEN_CLIENT[0], client_secret=VEN_CLIENT[1], ven_name='V', poll_interval=None)
            await ven.start()
            assert [event['eventName'] for event in ven.events.values()] == ['e']
            await ven.stop()

    asyncio.run(main())
    assert not any(name.startswith(('protocol_proxy.proxy', 'protocol_proxy.ipc')) for name in sys.modules)
    try:
        package.PROXY_CLASS
    except ModuleNotFoundError as error:
        print('protocol layer works; proxy class needs', error.name)
    else:
        raise SystemExit('PROXY_CLASS resolved although the core is blocked')
''')


def test_protocol_layer_runs_without_the_protocol_proxy_core():
    result = subprocess.run([sys.executable, '-c', SCRIPT], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == 'protocol layer works; proxy class needs protocol_proxy.ipc'
