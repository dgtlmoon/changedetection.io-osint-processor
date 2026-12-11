"""
The report of two checks of a target that did not change is the same text.

What a server or a library makes up per request (a CSP nonce, a request id, a memory address in an
error) must not reach the report, there it is a change on every check.
No network: the fingerprints are written out here and only formatted.

    pytest tests/
"""

from urllib.parse import urlparse

from changedetectionio_osint.steps.http_fingerprint import format_http_results
from changedetectionio_osint.steps.stable import HEADER_VALUE_MAX, shown_header_value, stable_error, stable_header_value

URL = urlparse('https://example.com/subdir')


def response(nonce, request_id, runtime, expires, csp_tail="frame-ancestors 'none'"):
    """What scan_http() collects from one response, the arguments are what differs between two requests."""
    csp = (f"default-src 'none';base-uri 'none';manifest-src 'self';script-src 'nonce-{nonce}' 'strict-dynamic';"
           f"style-src 'self' 'nonce-{nonce}';img-src 'self' data: https://images.example.com;{csp_tail}")
    return {
        'status_code': 200, 'reason': 'OK', 'http_version': 'HTTP/1.1', 'content_length': 5120,
        'server': 'nginx', 'powered_by': 'Not disclosed',
        'security_headers': {'Strict-Transport-Security': 'max-age=315360000', 'Content-Security-Policy': csp},
        'headers': {'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'max-age=60', 'Vary': 'Accept-Encoding',
                    'ETag': '"5f2c-61a"', 'X-Request-ID': request_id, 'X-Runtime': runtime, 'Expires': expires},
        'redirect_chain': [],
    }


def test_two_responses_of_an_unchanged_site_give_the_same_report():
    # https://github.com/dgtlmoon/changedetection.io-osint-processor/issues/6
    first = format_http_results(response('kGliXjA23UHcOVryA63SO7S3fP0', '6f1c7d1e-0001', '0.012345', 'Thu, 10 Dec 2026 17:20:09 GMT'), URL)
    second = format_http_results(response('894CJk7pT9nWAXf6C1+uhbO3QXO', '9a0b3c2d-0002', '0.067890', 'Thu, 10 Dec 2026 17:25:11 GMT'), URL)

    assert first == second
    # And it is still a report: the policy is there, the headers that say something are there
    assert "Content-Security-Policy: default-src 'none'" in first
    assert "'nonce-<dynamic>'" in first
    assert 'ETag: "5f2c-61a"' in first and 'Cache-Control: max-age=60' in first
    for per_request in ('kGliXjA23UHcOVryA63SO7S3fP0', 'X-Request-ID', 'X-Runtime', 'Expires'):
        assert per_request not in first


def test_a_change_of_a_long_policy_after_the_cut_is_a_change():
    before = format_http_results(response('aaaa', 'x', '0.1', 'x'), URL)
    after = format_http_results(response('bbbb', 'y', '0.2', 'y', csp_tail="frame-ancestors https://evil.example"), URL)

    # The part that changed is past what is shown of the value
    assert 'frame-ancestors' not in before and 'frame-ancestors' not in after
    assert before != after


def test_two_failures_of_the_same_kind_give_the_same_report():
    # https://github.com/dgtlmoon/changedetection.io-osint-processor/issues/4
    error = ("HTTPSConnectionPool(host='my.domain.com', port=443): Max retries exceeded with url: /subdir (Caused by "
             "ConnectTimeoutError(<HTTPSConnection(host='my.domain.com', port=443) at %s>, "
             "'Connection to my.domain.com timed out. (connect timeout=10)'))")
    first = format_http_results({'error': stable_error(error % '0x7f2a29986990')}, URL)
    second = format_http_results({'error': stable_error(error % '0x7f2a298b7f90')}, URL)

    assert first == second
    assert '0x' not in first
    assert "<HTTPSConnection(host='my.domain.com', port=443)>" in first
    assert 'timed out' in first


def test_stable_error():
    assert stable_error(ValueError('<socket.socket object at 0x7F00DEADBEEF> closed')) == '<socket.socket> closed'
    # Only an address is taken out, a message is otherwise left as it is
    assert stable_error('Connection refused (port 22)') == 'Connection refused (port 22)'
    assert stable_error(OSError(111, 'Connection refused')) == '[Errno 111] Connection refused'


def test_header_values():
    assert stable_header_value("script-src 'nonce-abc' 'self'; style-src 'nonce-abc'") == "script-src 'nonce-<dynamic>' 'self'; style-src 'nonce-<dynamic>'"
    assert stable_header_value('max-age=315360000') == 'max-age=315360000'
    # A short value is written as it is, a long one is cut and says so
    assert shown_header_value('nosniff') == 'nosniff'
    long_value = 'a' * (HEADER_VALUE_MAX + 1)
    assert shown_header_value(long_value).startswith('a' * HEADER_VALUE_MAX + '... (sha256:')
    assert shown_header_value(long_value) != shown_header_value(long_value[:-1] + 'b')
