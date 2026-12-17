"""
With a SOCKS5 proxy everything goes through it, nothing goes out directly.

A step that forgets the proxy shows the target who is looking, and still gives a report that looks right.
So these do not look at the settings of a step, but at what arrives at a proxy and at what leaves this machine.

    pytest tests/
"""

import asyncio
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest
from fake_socks5 import IP_ADDRESS, MAIL_SERVER, FakeSocks5

from changedetectionio_osint import processor

HOST = 'www.osint-target.example'
# Every step there is, and the scan of TLS vulnerabilities
EVERYTHING_ON = {f'enable_{step}': True for step in (
    'dns', 'whois', 'http', 'tls', 'portscan', 'traceroute', 'bgp', 'os_detection', 'email_security', 'dnssec', 'ssh',
    'smtp')} | {'tls_vulnerability_scan': True, 'portscan_range': 'all'}

went_out = []
watched = None


def _audit(event, args):
    """Python calls this before it connects, sends, looks up a name or starts a program, whatever library asks for it."""
    if watched is None:
        return
    if event in ('socket.connect', 'socket.sendto', 'socket.sendmsg'):
        sock, address = args[0], args[1]
        if sock.family != getattr(socket, 'AF_UNIX', None) and address != ('127.0.0.1', watched):
            went_out.append((event, address))
    elif event == 'socket.getaddrinfo' and args[0] not in ('127.0.0.1', b'127.0.0.1', None):
        went_out.append((event, args[0]))
    elif event in ('socket.gethostbyname', 'socket.gethostbyaddr', 'subprocess.Popen', 'os.system'):
        went_out.append((event, args[0]))


# Can not be removed again, so it does nothing unless a test is watching
sys.addaudithook(_audit)


def check_with(monkeypatch, proxies, chosen, mode='serial', url=f'http://{HOST}', **config):
    """
    A whole check, started the way the worker of changedetection.io does. Returns the report and what did not
    go through a proxy on this machine.
    """
    global watched

    config = {**EVERYTHING_ON, 'scan_mode': mode, **config}
    monkeypatch.setattr(processor.perform_site_check, 'get_extra_watch_config', lambda self, filename: config)
    monkeypatch.setattr(processor.perform_site_check, '_proxy_for_this_check', lambda self: chosen, raising=False)
    check = object.__new__(processor.perform_site_check)
    check.watch = type('Watch', (dict,), {'link': url})(uuid='test')
    check.datastore = SimpleNamespace(proxy_list=proxies)
    check.fetcher = SimpleNamespace(headers=None, status_code=None, content='')

    went_out.clear()
    url_of_proxy = ((proxies or {}).get(chosen) or {}).get('url', '')
    watched = int(url_of_proxy.rpartition(':')[2] or 0)
    try:
        # No argument: that a proxy is set is for the processor to find out
        asyncio.run(check.call_browser())
    finally:
        watched = None
    return check.fetcher.content, list(went_out)


@pytest.mark.parametrize('mode', ['serial', 'parallel'])
@pytest.mark.parametrize('scheme', ['socks5', 'socks5h', 'SOCKS5'])
def test_every_step_uses_the_proxy_or_is_skipped(monkeypatch, mode, scheme):
    with FakeSocks5() as proxy:
        report, leaked = check_with(monkeypatch, {'p': {'url': f'{scheme}://127.0.0.1:{proxy.port}'}}, 'p', mode)

    assert leaked == []

    # The steps that can: by name, so that the proxy looks it up
    assert {(HOST, 80), (HOST, 22), (MAIL_SERVER, 25), (MAIL_SERVER, 587), (MAIL_SERVER, 465)} <= set(proxy.connections)
    # And nothing else but DNS
    assert {port for _host, port in proxy.connections} == {80, 22, 25, 587, 465, 53}
    assert (HOST, 'A') in proxy.lookups and (HOST, 'MX') in proxy.lookups
    assert ('10.2.0.192.in-addr.arpa', 'PTR') in proxy.lookups
    for behind_the_proxy in (f'IP Address: {IP_ADDRESS}', 'ptr.osint-target.example', 'behind-the-proxy', 'SshBehindTheProxy',
                             'smtp-behind-the-proxy'):
        assert behind_the_proxy in report

    # The steps that can not say so
    for skipped in ('WHOIS Lookup', 'Port Scanning', 'Traceroute', 'BGP/ASN Information', 'OS Detection',
                    'Email Security (SPF/DMARC/DKIM)', 'DNSSEC Validation', 'MAC Address Lookup'):
        assert f'✗ {skipped} - ' in report


@pytest.mark.parametrize('mode', ['serial', 'parallel'])
def test_https(monkeypatch, mode):
    with FakeSocks5() as proxy:
        report, leaked = check_with(monkeypatch, {'p': {'url': f'socks5://127.0.0.1:{proxy.port}'}}, 'p', mode, url=f'https://{HOST}')
    assert leaked == []
    assert (HOST, 443) in proxy.connections
    assert '✗ SSL/TLS Analysis - ' in report


@pytest.mark.parametrize('mode', ['serial', 'parallel'])
def test_a_proxy_that_is_down_is_not_gone_around(monkeypatch, mode):
    with socket.socket() as unused:
        unused.bind(('127.0.0.1', 0))
        port = unused.getsockname()[1]
    report, leaked = check_with(monkeypatch, {'p': {'url': f'socks5://127.0.0.1:{port}'}}, 'p', mode)
    assert leaked == []
    assert 'Unable to resolve' in report


def test_the_password_of_the_proxy_is_not_in_the_report(monkeypatch):
    with FakeSocks5(credentials=('someone', 's3cret')) as proxy:
        report, leaked = check_with(monkeypatch, {'p': {'url': f'socks5://someone:s3cret@127.0.0.1:{proxy.port}'}}, 'p')
    assert leaked == []
    assert 'SshBehindTheProxy' in report and 'behind-the-proxy' in report
    assert f'SOCKS5 Proxy: socks5://127.0.0.1:{proxy.port}' in report
    assert 's3cret' not in report and 'someone' not in report


@pytest.mark.parametrize('proxies, chosen, message', [
    ({'p': {'url': 'http://someone:s3cret@127.0.0.1:3128'}}, 'p', 'only supports SOCKS5'),
    ({'other': {'url': 'socks5://127.0.0.1:1080'}}, 'p', 'does not exist'),
])
def test_a_proxy_that_can_not_be_used_stops_the_check(monkeypatch, proxies, chosen, message):
    with pytest.raises(ValueError, match=message) as error:
        check_with(monkeypatch, proxies, chosen)
    assert went_out == []
    assert 's3cret' not in str(error.value)


def test_the_audit_sees_what_goes_out_directly(monkeypatch):
    """Or the tests above would pass with nothing looking."""
    only_ssh = {name: False for name in EVERYTHING_ON if name != 'enable_ssh'}
    monkeypatch.setattr(processor.mac_lookup, 'supports_socks5', False)
    _report, leaked = check_with(monkeypatch, {'no-proxy': {'url': ''}}, 'no-proxy', url='http://127.0.0.1', **only_ssh)
    assert ('socket.connect', ('127.0.0.1', 22)) in leaked


def test_changedetection_checks_through_its_proxy(tmp_path):
    """
    All of it: changedetection.io is started with this plugin and a proxy, and a watch is checked by its worker.

    The host does not exist. Only the proxy knows it, so a report about it came through the proxy.
    """
    import changedetectionio

    with socket.socket() as unused:
        unused.bind(('127.0.0.1', 0))
        app = f'http://127.0.0.1:{unused.getsockname()[1]}'

    def api(path, **data):
        settings = json.loads((tmp_path / 'changedetection.json').read_text())
        request = urllib.request.Request(app + '/api/v1/' + path, data=json.dumps(data).encode() if data else None, headers={
            'x-api-key': settings['settings']['application']['api_access_token'], 'Content-Type': 'application/json'})
        return urllib.request.urlopen(request, timeout=10).read().decode()

    def wait_for(what, get, seconds=60):
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            try:
                if result := get():
                    return result
            except OSError:
                pass
            time.sleep(0.5)
        pytest.fail(f"Waited {seconds} seconds for {what}\n{log.read_text()[-3000:]}")

    log = tmp_path / 'app.log'
    start = Path(changedetectionio.__file__).parent.parent / 'changedetection.py'
    with FakeSocks5() as proxy, log.open('w') as output:
        (tmp_path / 'proxies.json').write_text(json.dumps({'fake': {'label': 'Fake', 'url': f'socks5://127.0.0.1:{proxy.port}'}}))
        # The plugin that is tested here, not one that is installed
        path = os.pathsep.join([str(Path(processor.__file__).parent.parent), *sys.path])
        process = subprocess.Popen(
            [sys.executable, str(start), '-d', str(tmp_path), '-h', '127.0.0.1', '-p', app.rpartition(':')[2]],
            stdout=output, stderr=subprocess.STDOUT, cwd=start.parent, env={**os.environ, 'PYTHONPATH': path, 'DISABLE_VERSION_CHECK': 'true'})
        try:
            wait_for('the app', lambda: urllib.request.urlopen(app, timeout=5).status == 200)
            uuid = json.loads(api('watch', url=f'http://{HOST}', processor='osint_recon', proxy='fake'))['uuid']

            def finished():
                # Not 'last_checked', that is set when a check starts
                watch = json.loads(api(f'watch/{uuid}'))
                return watch if watch['history_n'] or watch['last_error'] else None

            watch = wait_for('the check', finished)
            assert not watch['last_error'], watch['last_error']
            report = api(f'watch/{uuid}/history/latest')
        finally:
            process.kill()
            process.wait()

    assert f'SOCKS5 Proxy: socks5://127.0.0.1:{proxy.port}' in report
    assert f'IP Address: {IP_ADDRESS}' in report and 'SshBehindTheProxy' in report
    assert {(HOST, 80), (HOST, 22), (MAIL_SERVER, 25)} <= set(proxy.connections)
