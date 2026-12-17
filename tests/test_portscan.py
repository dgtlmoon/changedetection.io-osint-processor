"""
Which ports are scanned, and how. Only connects to this machine.

    pytest tests/
"""

import asyncio
import subprocess
import sys
from types import SimpleNamespace

import pytest

from changedetectionio_osint.steps import portscan


def test_ports_for_range():
    assert list(portscan.ports_for_range('all')) == list(range(1, 65536))
    assert portscan.ports_for_range('common') is portscan.COMMON_PORTS
    # Saved before there was a choice
    assert portscan.ports_for_range(None) is portscan.COMMON_PORTS


def test_open_ports_are_found():
    async def scan():
        servers = [await asyncio.start_server(lambda r, w: w.close(), '127.0.0.1', 0) for _ in range(3)]
        listening = sorted(s.sockets[0].getsockname()[1] for s in servers)
        closed = await asyncio.start_server(lambda r, w: w.close(), '127.0.0.1', 0)
        closed_port = closed.sockets[0].getsockname()[1]
        closed.close()
        try:
            return listening, await portscan.scan_ports('127.0.0.1', [*reversed(listening), closed_port])
        finally:
            for s in servers:
                s.close()

    listening, found = asyncio.run(scan())
    assert found == listening


def test_connections_are_limited_and_every_port_is_tried_once(monkeypatch):
    tried, now, most = [], 0, 0

    async def open_connection(host, port):
        nonlocal now, most
        tried.append(port)
        now += 1
        most = max(most, now)
        await asyncio.sleep(0)
        now -= 1
        raise ConnectionRefusedError

    monkeypatch.setattr(portscan.asyncio, 'open_connection', open_connection)
    assert asyncio.run(portscan.scan_ports('192.0.2.1', portscan.ALL_PORTS)) == []
    assert sorted(tried) == list(range(1, 65536))
    assert most <= portscan.MAX_CONCURRENT_CONNECTIONS


def test_a_cancelled_scan_stops(monkeypatch):
    tried = []

    async def open_connection(host, port):
        tried.append(port)
        await asyncio.sleep(60)

    async def cancel_it():
        scan = asyncio.ensure_future(portscan.scan_ports('192.0.2.1', portscan.ALL_PORTS))
        await asyncio.sleep(0.05)
        scan.cancel()
        with pytest.raises(asyncio.CancelledError):
            await scan
        await asyncio.sleep(0.05)

    monkeypatch.setattr(portscan.asyncio, 'open_connection', open_connection)
    asyncio.run(cancel_it())
    # Only the first ports, the well known ones
    assert 0 < len(tried) <= portscan.MAX_CONCURRENT_CONNECTIONS


def test_adaptive_timeout():
    # Nothing to go by
    assert portscan.adaptive_timeout([]) == (portscan.UNKNOWN_HOST_TIMEOUT, 1)
    # Fast host: never under the minimum, and a second try
    assert portscan.adaptive_timeout([0.001, 0.002]) == (portscan.ADAPTIVE_TIMEOUT_MIN, 2)
    # By the slowest response
    assert portscan.adaptive_timeout([0.01, 0.1]) == (pytest.approx(0.3), 2)
    # Slow host: never over the maximum, and no time for a second try
    assert portscan.adaptive_timeout([0.25]) == (pytest.approx(0.75), 1)
    assert portscan.adaptive_timeout([1.5]) == (portscan.ADAPTIVE_TIMEOUT_MAX, 1)


def test_a_lost_packet_does_not_hide_an_open_port(monkeypatch):
    tried = []

    async def open_connection(host, port):
        tried.append(port)
        if port == 50000 and tried.count(port) == 1:
            await asyncio.sleep(60)
        if port == 50000:
            return None, type('Writer', (), {'close': lambda self: None})()
        raise ConnectionRefusedError

    monkeypatch.setattr(portscan.asyncio, 'open_connection', open_connection)
    assert asyncio.run(portscan.scan_ports('192.0.2.1', portscan.ALL_PORTS)) == [50000]
    assert tried.count(50000) == 2


def test_a_port_that_responds_within_2_seconds_is_found(monkeypatch):
    async def open_connection(host, port):
        await asyncio.sleep({80: 0.8, 443: 60}.get(port, 0))
        return None, type('Writer', (), {'close': lambda self: None})()

    monkeypatch.setattr(portscan.asyncio, 'open_connection', open_connection)
    assert asyncio.run(portscan.scan_ports('192.0.2.1', [22, 80, 443])) == [22, 80]


@pytest.mark.parametrize('config, longer', [
    ({}, False),
    ({'enable_portscan': True}, False),
    ({'enable_portscan': True, 'portscan_range': 'common'}, False),
    ({'enable_portscan': False, 'portscan_range': 'all'}, False),
    ({'enable_portscan': True, 'portscan_range': 'all'}, True),
])
def test_only_a_scan_of_all_ports_gets_more_time(monkeypatch, config, longer):
    from changedetectionio_osint import processor

    check = object.__new__(processor.perform_site_check)
    monkeypatch.setattr(processor.perform_site_check, 'get_extra_watch_config', lambda self, filename: config)
    assert check.max_runtime_seconds == (processor.ALL_PORTS_MAX_RUNTIME_SECONDS if longer else None)


# A server in a process of its own, on a free port that it prints
LISTEN = """
import socket
server = socket.create_server(('127.0.0.1', 0))
print(server.getsockname()[1], flush=True)
while True:
    server.accept()[0].close()
"""


@pytest.fixture
def listening_port():
    with subprocess.Popen([sys.executable, '-c', LISTEN], stdout=subprocess.PIPE, text=True) as process:
        try:
            yield int(process.stdout.readline())
        finally:
            process.kill()


@pytest.mark.parametrize('mode', ['serial', 'parallel'])
@pytest.mark.parametrize('portscan_range, reported', [('all', True), ('common', False), (None, False)])
def test_the_report_of_a_check(monkeypatch, listening_port, mode, portscan_range, reported):
    """A whole check of this machine with only the port scan on, for each setting."""
    import dns.resolver

    from changedetectionio_osint import processor

    def no_dns(*args, **kwargs):
        raise dns.resolver.NXDOMAIN

    async def no_mac(*args, **kwargs):
        return None

    monkeypatch.setattr(dns.resolver.Resolver, 'resolve', no_dns)
    monkeypatch.setattr(processor.mac_lookup, 'scan_mac', no_mac)

    config = {f'enable_{step}': False for step in ('dns', 'whois', 'http', 'tls', 'traceroute', 'bgp', 'os_detection',
                                                   'email_security', 'dnssec', 'ssh', 'smtp')}
    config.update(scan_mode=mode, enable_portscan=True)
    if portscan_range:
        config['portscan_range'] = portscan_range
    monkeypatch.setattr(processor.perform_site_check, 'get_extra_watch_config', lambda self, filename: config)

    check = object.__new__(processor.perform_site_check)
    check.watch = type('Watch', (dict,), {'link': 'http://127.0.0.1'})(uuid='test')
    check.fetcher = SimpleNamespace(headers=None, status_code=None)
    check.datastore = SimpleNamespace(proxy_list={'no-proxy': {'label': 'No proxy', 'url': ''}})
    asyncio.run(check.call_browser(preferred_proxy_id='no-proxy'))

    assert 'Port Scan' in check.fetcher.content
    assert (f'{listening_port}: unknown' in check.fetcher.content) is reported
