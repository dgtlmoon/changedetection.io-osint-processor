"""
Each section of the report has the result of its own step, also when other steps are skipped.
No network: the steps are replaced.

    pytest tests/
"""

import asyncio
from types import SimpleNamespace

import pytest

from changedetectionio_osint import processor

# Module in processor.py, its scan, its formatter
STEPS = {
    'dns': ('dns_step', 'scan_dns', 'format_dns_results'),
    'whois': ('whois_lookup', 'scan_whois', 'format_whois_results'),
    'http': ('http_fingerprint', 'scan_http', 'format_http_results'),
    'tls': ('tls_analysis', 'scan_tls', 'format_tls_results'),
    'portscan': ('portscan', 'scan_ports', 'format_portscan_results'),
    'traceroute': ('traceroute', 'scan_traceroute', 'format_traceroute_results'),
    'bgp': ('bgp_step', 'scan_bgp', 'format_bgp_results'),
    'os': ('os_detection', 'scan_os', 'format_os_results'),
    'email_security': ('email_security', 'scan_email_security', 'format_email_security_results'),
    'dnssec': ('dnssec', 'scan_dnssec', 'format_dnssec_results'),
    'ssh': ('ssh_fingerprint', 'scan_ssh', 'format_ssh_results'),
    'smtp': ('smtp_fingerprint', 'scan_smtp_mx_records', 'format_smtp_results'),
}
NEEDS_AN_IP = {'portscan', 'traceroute', 'bgp', 'os'}


def report_of(monkeypatch, mode, url, proxy=None):
    """The report of a check where every step returns its own name, and each section says whose result it got."""
    import dns.resolver

    def no_dns(*args, **kwargs):
        raise dns.resolver.NXDOMAIN

    monkeypatch.setattr(dns.resolver.Resolver, 'resolve', no_dns)

    def scan_returns(result):
        async def scan(*args, **kwargs):
            return result
        return scan

    for name, (module, scan, formatter) in STEPS.items():
        module = getattr(processor, module)
        monkeypatch.setattr(module, scan, scan_returns({'step': name}))
        monkeypatch.setattr(module, formatter, lambda data, *args, name=name: f"section {name} has {data['step']}")
    monkeypatch.setattr(processor.mac_lookup, 'scan_mac', scan_returns({'mac_address': 'the-mac'}))

    config = {'scan_mode': mode, 'enable_portscan': True}
    monkeypatch.setattr(processor.perform_site_check, 'get_extra_watch_config', lambda self, filename: config)
    check = object.__new__(processor.perform_site_check)
    check.watch = type('Watch', (dict,), {'link': url})(uuid='test')
    check.datastore = SimpleNamespace(proxy_list={'proxy': {'url': proxy}})
    check.fetcher = SimpleNamespace(headers=None, status_code=None)
    asyncio.run(check.call_browser(preferred_proxy_id='proxy' if proxy else 'no-proxy'))
    return check.fetcher.content


def sections(report):
    return {line.strip() for line in report.splitlines() if line.strip().startswith('section ')}


def expected(steps):
    return {f'section {name} has {name}' for name in steps}


@pytest.mark.parametrize('mode', ['parallel', 'serial'])
def test_nothing_skipped(monkeypatch, mode):
    report = report_of(monkeypatch, mode, 'https://192.0.2.1')
    assert sections(report) == expected(STEPS)
    assert 'the-mac' in report


@pytest.mark.parametrize('mode', ['parallel', 'serial'])
def test_no_tls_for_http(monkeypatch, mode):
    assert sections(report_of(monkeypatch, mode, 'http://192.0.2.1')) == expected(set(STEPS) - {'tls'})


@pytest.mark.parametrize('mode', ['parallel', 'serial'])
def test_name_does_not_resolve(monkeypatch, mode):
    report = report_of(monkeypatch, mode, 'https://example.invalid')
    assert sections(report) == expected(set(STEPS) - NEEDS_AN_IP)
    assert 'the-mac' not in report


@pytest.mark.parametrize('mode', ['parallel', 'serial'])
def test_socks5_proxy(monkeypatch, mode):
    report = report_of(monkeypatch, mode, 'https://192.0.2.1', proxy='socks5://127.0.0.1:1080')
    supported = {name for name, (module, _, _) in STEPS.items() if getattr(processor, module).supports_socks5}
    assert sections(report) == expected(supported)
