"""
The order a DNS server answers in is not a change.

A server gives the records of a set in another order on each answer (round robin), the report
has them in the same order every time. No network.
https://github.com/dgtlmoon/changedetection.io-osint-processor/issues/3

    pytest tests/
"""

import random

from changedetectionio_osint.steps.dns import format_dns_results
from changedetectionio_osint.steps.stable import sorted_dns_records

ZONE = {
    'A': ['182.51.229.18', '172.67.167.126', '9.9.9.9', '10.0.0.1'],
    'AAAA': ['2606:4700:3030::ac43:a77e', '2606:4700:3037::6815:1f4a', '2001:db8::1'],
    'MX': ['20 alt2.mail.example.com.', '10 mail.example.com.', '5 first.example.com.', '10 another.example.com.'],
    'NS': ['ns2.example.com.', 'ns1.example.com.'],
    'TXT': ['"v=spf1 -all"', '"google-site-verification=abc"'],
    'CAA': ['0 issue "letsencrypt.org"', '0 issue "digicert.com"', '0 iodef "mailto:security@example.com"'],
    'SOA': ['ns1.example.com. hostmaster.example.com.'],
}


def test_the_order_of_an_answer_is_not_a_change():
    expected = format_dns_results(ZONE)
    shuffler = random.Random(3)
    for _ in range(25):
        answer = {rtype: shuffler.sample(records, len(records)) for rtype, records in ZONE.items()}
        assert format_dns_results(answer) == expected


def test_a_record_that_is_added_or_gone_is_a_change():
    before = format_dns_results(ZONE)
    assert format_dns_results({**ZONE, 'A': ZONE['A'] + ['203.0.113.7']}) != before
    assert format_dns_results({**ZONE, 'A': ZONE['A'][1:]}) != before


def test_the_order_in_the_report():
    # Addresses by number, not as text
    assert sorted_dns_records('A', ZONE['A']) == ['9.9.9.9', '10.0.0.1', '172.67.167.126', '182.51.229.18']
    assert sorted_dns_records('AAAA', ZONE['AAAA']) == ['2001:db8::1', '2606:4700:3030::ac43:a77e', '2606:4700:3037::6815:1f4a']
    # MX by preference, then by name
    assert sorted_dns_records('MX', ZONE['MX']) == ['5 first.example.com.', '10 another.example.com.', '10 mail.example.com.', '20 alt2.mail.example.com.']
    assert sorted_dns_records('CAA', ZONE['CAA']) == ['0 iodef "mailto:security@example.com"', '0 issue "digicert.com"', '0 issue "letsencrypt.org"']


def test_an_alias_and_a_record_given_twice():
    # The answer for an alias has the CNAME's target with the addresses: addresses first, by number
    assert sorted_dns_records('A', ['example.cdn.net.', '10.0.0.2', '10.0.0.1']) == ['10.0.0.1', '10.0.0.2', 'example.cdn.net.']
    # Each record once
    assert sorted_dns_records('A', ['10.0.0.1', '10.0.0.1']) == ['10.0.0.1']
    # A record that is not in the form it should be is still in the report
    assert sorted_dns_records('MX', ['mail.example.com.', '10 mail.example.com.']) == ['10 mail.example.com.', 'mail.example.com.']


def test_a_caa_record_is_written_as_in_a_zone_file():
    import dns.rdata
    import dns.rdataclass
    import dns.rdatatype

    from changedetectionio_osint.steps.stable import caa_record_text

    # dnspython has the tag and the value as bytes, they were written as b'issue' b'letsencrypt.org'
    rdata = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.CAA, '0 issue "letsencrypt.org"')
    assert caa_record_text(rdata) == '0 issue "letsencrypt.org"'
    rdata = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.CAA, '128 iodef "mailto:security@example.com"')
    assert caa_record_text(rdata) == '128 iodef "mailto:security@example.com"'
