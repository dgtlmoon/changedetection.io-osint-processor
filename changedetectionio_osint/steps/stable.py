"""
Text that is the same on every check.

The report of a check is compared with the one before it, so a value that is different on every
request (a memory address in an error, the nonce of a Content-Security-Policy) is a change on
every check. What goes into the report goes through here first.
"""

import hashlib
import re

# The address in the repr of an object: "<HTTPSConnection(host='example.com', port=443) at 0x7f2a29986990>"
_MEMORY_ADDRESS_RE = re.compile(r'\s+(?:at|object at) 0x[0-9a-fA-F]+')
# The nonce of one response: script-src 'nonce-kGliXjA23UHcOVryA63SO7S3fP0'
_CSP_NONCE_RE = re.compile(r"'nonce-[^']*'")

# How much of a long header value is shown
HEADER_VALUE_MAX = 100


def stable_error(error):
    """The text of an exception (or any message), without what changes from one run to the next."""
    return _MEMORY_ADDRESS_RE.sub('', str(error))


def stable_header_value(value):
    """A response header's value, without what the server makes up for each response."""
    return _CSP_NONCE_RE.sub("'nonce-<dynamic>'", str(value))


def shown_header_value(value):
    """A header's value as it is written in the report.

    A long value is cut, and a cut value gets a short hash of all of it: a change after the cut
    (a long Content-Security-Policy changes there as often as anywhere) is still a change in the report.
    """
    value = stable_header_value(value)
    if len(value) <= HEADER_VALUE_MAX:
        return value
    digest = hashlib.sha256(value.encode('utf-8', errors='replace')).hexdigest()[:12]
    return f"{value[:HEADER_VALUE_MAX]}... (sha256:{digest} of the whole value)"


def _dns_record_sort_key(record_type, record):
    """How the records of one type are ordered in the report."""
    import ipaddress

    if record_type in ('A', 'AAAA'):
        # By number, not as text: 9.9.9.9 before 10.0.0.1
        try:
            address = ipaddress.ip_address(record)
            return (0, address.version, int(address), '')
        except ValueError:
            # Not an address: the CNAME in front of the addresses, when the name is an alias
            return (1, 0, 0, record)
    if record_type == 'MX':
        # "10 mail.example.com.": by preference, then by name
        preference, _, exchange = record.partition(' ')
        try:
            return (0, int(preference), 0, exchange.lower())
        except ValueError:
            return (1, 0, 0, record)
    return (0, 0, 0, record)


def sorted_dns_records(record_type, records):
    """The records of one type in an order that is the same on every check, each once.

    A DNS server gives the records of a set in another order on each answer (round robin, to spread
    load), which says nothing about the zone. In the report the order must not be a change.
    """
    return sorted(set(records), key=lambda record: _dns_record_sort_key(record_type, record))


def caa_record_text(rdata):
    """A CAA record the way a zone file has it: 0 issue "letsencrypt.org"

    dnspython has the tag and the value as bytes, written out as they are they were b'issue' b'letsencrypt.org'.
    """
    def text(value):
        return value.decode('utf-8', errors='replace') if isinstance(value, (bytes, bytearray)) else str(value)

    return f'{rdata.flags} {text(rdata.tag)} "{text(rdata.value)}"'
