"""
DNS Reconnaissance Step
Performs comprehensive DNS queries using configured DNS server
"""

import asyncio
from loguru import logger
from .stable import caa_record_text, sorted_dns_records

# SOCKS5 proxy support
# DNS can use TCP on port 53, which works through SOCKS5
# We force TCP mode when proxy is configured
supports_socks5 = True


def query_through_socks5(query, dns_server, proxy_url, timeout=10):
    """
    Send a DNS query over TCP through the SOCKS5 proxy.

    It never falls back to a direct query: that shows the DNS server who is asking, and for what.
    """
    import dns.query

    try:
        from python_socks.sync import Proxy
    except ImportError:
        logger.error("SOCKS5 proxy configured but 'python-socks' not installed - DNS query BLOCKED to prevent IP leak")
        raise Exception("DNS-over-SOCKS5 requires 'python-socks' package. Install with: pip install 'python-socks[asyncio]'")

    with Proxy.from_url(proxy_url).connect(dest_host=dns_server, dest_port=53, timeout=timeout) as socks_socket:
        return dns.query.tcp(query, dns_server, sock=socks_socket, timeout=timeout)


def lookup(name, rtype, dns_resolver, proxy_url=None):
    """
    The records of one type, as text. Raises when there are none.

    Through the SOCKS5 proxy when there is one. Every lookup that is not a step of its own uses this,
    dns_resolver.resolve() always asks the DNS server directly.
    """
    if not proxy_url:
        return [str(rdata) for rdata in dns_resolver.resolve(name, rtype)]

    import dns.message
    import dns.rdatatype

    response = query_through_socks5(dns.message.make_query(name, rtype), dns_resolver.nameservers[0], proxy_url)
    wanted = dns.rdatatype.from_text(rtype)
    records = [str(rdata) for rrset in response.answer if rrset.rdtype == wanted for rdata in rrset]
    if not records:
        raise LookupError(f"No {rtype} record for {name}")
    return records


async def scan_dns(hostname, dns_resolver, proxy_url=None, watch_uuid=None, update_signal=None):
    """
    Perform DNS reconnaissance on hostname

    Args:
        hostname: Target hostname to query
        dns_resolver: Configured dns.resolver.Resolver instance
        proxy_url: Optional SOCKS5 proxy URL (forces DNS-over-TCP)
        watch_uuid: Optional watch UUID for status updates
        update_signal: Optional blinker signal for status updates

    Returns:
        dict: DNS results with record types as keys
    """
    if update_signal and watch_uuid:
        update_signal.send(watch_uuid=watch_uuid, status="DNS")

    def query_dns():
        import dns.query
        import dns.message
        import dns.rdatatype

        results = {}
        record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'SOA', 'CAA']

        # Get DNS server from resolver
        dns_server = dns_resolver.nameservers[0] if dns_resolver.nameservers else '8.8.8.8'

        for rtype in record_types:
            try:
                # Create DNS query message
                query = dns.message.make_query(hostname, rtype)

                # If proxy is configured, use TCP (works through SOCKS5)
                # Otherwise, use UDP (faster)
                if proxy_url and proxy_url.strip():
                    response = query_through_socks5(query, dns_server, proxy_url)
                else:
                    # Direct UDP query (no proxy)
                    response = dns.query.udp(query, dns_server, timeout=5)

                # Parse response
                results[rtype] = []
                for rrset in response.answer:
                    for rdata in rrset:
                        if rtype == 'MX':
                            results[rtype].append(f"{rdata.preference} {rdata.exchange}")
                        elif rtype == 'SOA':
                            results[rtype].append(f"{rdata.mname} {rdata.rname}")
                        elif rtype == 'CAA':
                            results[rtype].append(caa_record_text(rdata))
                        else:
                            results[rtype].append(str(rdata))

            except Exception as e:
                logger.debug(f"DNS query for {rtype} failed: {e}")
                pass

        return results

    return await asyncio.to_thread(query_dns)


def format_dns_results(dns_results):
    """Format DNS results for output"""
    lines = []
    lines.append("=== DNS Records ===")

    if dns_results:
        for rtype, records in sorted(dns_results.items()):
            if records:
                lines.append(f"{rtype} Records:")

                # In the same order on every check, whatever order the server answered in
                sorted_records = sorted_dns_records(rtype, records)

                # Output sorted records
                for record in sorted_records:
                    lines.append(f"  {record}")
    else:
        lines.append("No DNS records found")

    lines.append("")
    return '\n'.join(lines)
