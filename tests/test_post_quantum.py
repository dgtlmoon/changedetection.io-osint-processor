"""
A warning when a server has no post-quantum key exchange, for SSH and TLS. Only connects to this machine.

    pytest tests/
"""

import asyncio
from types import SimpleNamespace

import pytest

from changedetectionio_osint.steps.ssh_fingerprint import format_ssh_results, post_quantum_kex, scan_ssh
from changedetectionio_osint.steps.tls_analysis import format_tls_results

WARNING = '⚠ No post-quantum key exchange'
CLASSIC_KEX = ['curve25519-sha256', 'ecdh-sha2-nistp256', 'diffie-hellman-group14-sha256', 'kex-strict-s-v00@openssh.com']


def kexinit(kex, host_keys, ciphers):
    """The SSH_MSG_KEXINIT packet of a server (RFC 4253, 6 and 7.1)."""
    lists = [kex, host_keys, ciphers, ciphers, ['hmac-sha2-256'], ['hmac-sha2-256'], ['none'], ['none'], [], []]
    payload = bytes([20]) + b'\xaa' * 16
    for names in lists:
        names = ','.join(names).encode()
        payload += len(names).to_bytes(4, 'big') + names
    payload += bytes(5)
    padding = 4 + (-(len(payload) + 9) % 8)
    return (len(payload) + padding + 1).to_bytes(4, 'big') + bytes([padding]) + payload + bytes(padding)


def scan(kex, host_keys=('ssh-ed25519',), ciphers=('aes256-gcm@openssh.com',), packet=None):
    """scan_ssh() of a server on this machine that offers these algorithms."""
    async def serve(reader, writer):
        writer.write(b'SSH-2.0-OpenSSH_10.2\r\n' + (kexinit(kex, host_keys, ciphers) if packet is None else packet))
        await reader.readline()
        writer.close()

    async def run():
        server = await asyncio.start_server(serve, '127.0.0.1', 0)
        async with server:
            return await scan_ssh('127.0.0.1', server.sockets[0].getsockname()[1])

    return asyncio.run(run())


def test_the_algorithms_of_an_ssh_server_are_read():
    results = scan(CLASSIC_KEX, host_keys=['ssh-ed25519', 'rsa-sha2-512'], ciphers=['aes128-ctr', 'aes256-cbc'])
    assert results['key_exchange_algorithms'] == CLASSIC_KEX
    assert [key['algorithm'] for key in results['host_keys']] == ['ssh-ed25519', 'rsa-sha2-512']
    assert results['encryption_algorithms'] == ['aes128-ctr', 'aes256-cbc']
    assert results['mac_algorithms'] == ['hmac-sha2-256']
    assert results['compression_algorithms'] == ['none']


def test_ssh_without_post_quantum():
    report = format_ssh_results(scan(CLASSIC_KEX))
    assert WARNING in report
    assert 'No obvious security issues' not in report


@pytest.mark.parametrize('algorithm', ['mlkem768x25519-sha256', 'sntrup761x25519-sha512', 'sntrup761x25519-sha512@openssh.com',
                                       'mlkem1024nistp384-sha384', 'x25519-kyber-512r3-sha256-d00@amazon.com'])
def test_ssh_with_post_quantum(algorithm):
    # Also when it is not the first one, or one of those that are listed
    report = format_ssh_results(scan([*CLASSIC_KEX, 'ecdh-sha2-nistp521', algorithm]))
    assert WARNING not in report
    assert f'✓ Post-quantum key exchange supported ({algorithm})' in report
    assert 'No obvious security issues' in report


def test_classic_key_exchange_is_not_post_quantum():
    assert post_quantum_kex(CLASSIC_KEX) == []


def test_nothing_is_said_about_algorithms_that_were_not_read():
    report = format_ssh_results(scan([], packet=b''))
    assert WARNING not in report and 'No obvious security issues' not in report
    assert 'Not assessed' in report


def test_weak_host_keys():
    assert 'Disable weak DSA' in format_ssh_results(scan(CLASSIC_KEX, host_keys=['ssh-dss']))
    assert 'Disable weak DSA' not in format_ssh_results(scan(CLASSIC_KEX, host_keys=['ecdsa-sha2-nistp256']))


def tls_report(groups):
    """The report of a TLS scan with only the supported groups in it, [] is none and None is no TLS 1.3"""
    result = SimpleNamespace(supported_post_quantum_groups=groups, supports_post_quantum_key_exchange=bool(groups))
    attempts = SimpleNamespace(certificate_info=None, supported_groups=SimpleNamespace(result=result))
    return format_tls_results([SimpleNamespace(scan_result=attempts)])


def test_tls():
    assert 'Post-Quantum Key Exchange: ✓ Supported' in tls_report(['X25519MLKEM768'])
    assert 'Post-Quantum Key Exchange: ⚠ Not supported, ' in tls_report([])
    assert 'Post-Quantum Key Exchange: ⚠ Not supported (needs TLS 1.3), ' in tls_report(None)
    # It is always scanned for, the vulnerability report is only there when that is on
    assert 'Vulnerability Report' not in tls_report([])
