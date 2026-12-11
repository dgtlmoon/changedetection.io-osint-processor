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
