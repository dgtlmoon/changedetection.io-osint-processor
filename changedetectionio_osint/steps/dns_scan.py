"""
DNS Reconnaissance Step
"""

import asyncio
from loguru import logger
from .base import ScanStep
from .registry import register_step
from .stable import sorted_dns_records


@register_step
class DNSScanStep(ScanStep):
    """DNS record queries (A, AAAA, MX, NS, TXT, SOA, CAA)"""

    name = "DNS Records"
    order = 10

    async def scan(self, context: dict):
        """Perform DNS reconnaissance"""
        hostname = context['hostname']
        dns_resolver = context['dns_resolver']
        watch_uuid = context.get('watch_uuid')
        update_signal = context.get('update_signal')

        if update_signal and watch_uuid:
            update_signal.send(watch_uuid=watch_uuid, status="DNS")

        def query_dns():
            results = {}
            record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'SOA', 'CAA']

            for rtype in record_types:
                try:
                    answers = dns_resolver.resolve(hostname, rtype)
                    results[rtype] = []
                    for rdata in answers:
                        if rtype == 'MX':
                            results[rtype].append(f"{rdata.preference} {rdata.exchange}")
                        elif rtype == 'SOA':
                            results[rtype].append(f"{rdata.mname} {rdata.rname}")
                        elif rtype == 'CAA':
                            results[rtype].append(f"{rdata.flags} {rdata.tag} {rdata.value}")
                        else:
                            results[rtype].append(str(rdata))
                except Exception as e:
                    logger.debug(f"DNS query for {rtype} failed: {e}")
                    pass

            return results

        return await asyncio.to_thread(query_dns)

    def format_results(self, dns_results):
        """Format DNS results"""
        lines = []
        lines.append("=== DNS Records ===")

        if dns_results and not isinstance(dns_results, Exception):
            for rtype, records in sorted(dns_results.items()):
                if records:
                    lines.append(f"{rtype} Records:")

                    # In the same order on every check, whatever order the server answered in
                    sorted_records = sorted_dns_records(rtype, records)

                    for record in sorted_records:
                        lines.append(f"  {record}")
        else:
            lines.append("No DNS records found")

        lines.append("")
        return '\n'.join(lines)
