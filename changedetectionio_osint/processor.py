"""
OSINT Reconnaissance Processor - Configurable Execution Mode

Extends text_json_diff for comprehensive reconnaissance using:
- dnspython: Fast DNS queries
- python-whois: WHOIS lookups
- requests: HTTP response fingerprinting
- SSLyze: SSL/TLS certificate analysis
- asyncio: Fast parallel port scanning
- Traceroute: Network path analysis
- BGP: AS/routing information

Execution mode is configurable via MODE setting ("serial" or "parallel").
All DNS operations use the configured DNS_SERVER.
"""

import asyncio
import ipaddress
import socket
from loguru import logger
from urllib.parse import urlparse
from requests.structures import CaseInsensitiveDict
from blinker import signal

# Import all scan step modules (alias to avoid conflicts with dnspython)
from .steps import dns as dns_step
from .steps import whois_lookup
from .steps import http_fingerprint
from .steps import tls_analysis
from .steps import portscan
from .steps import traceroute
from .steps import bgp as bgp_step
from .steps import mac_lookup
from .steps import os_detection
from .steps import email_security
from .steps import dnssec
from .steps import ssh_fingerprint
from .steps import smtp_fingerprint

# ============================================================================
# CONFIGURATION
# ============================================================================

# Execution Mode: "serial" or "parallel"
# serial: Steps run one after another (safer, easier to debug, default)
# parallel: All steps run simultaneously (faster, 4-5x speedup)
MODE = "serial"

# DNS Server Configuration
# This DNS server will be used for ALL DNS lookups
# TODO: Make this a user setting in the future
DNS_SERVER = "8.8.8.8"

# Import the text_json_diff processor to extend it
from changedetectionio.processors.text_json_diff.processor import perform_site_check as text_json_diff_processor

# Translation marker for extraction
def _(x): return x
name = _('OSINT Reconnaissance')
description = _('Comprehensive reconnaissance: DNS, DNSSEC, SPF/DMARC/DKIM, WHOIS, HTTP, TLS, SSH, SMTP, Ports, Traceroute, BGP')
del _
processor_weight = -50
list_badge_text = "OSINT"


# For a check that scans all ports, see max_runtime_seconds
ALL_PORTS_MAX_RUNTIME_SECONDS = 900


class perform_site_check(text_json_diff_processor):
    """
    OSINT Reconnaissance processor that extends text_json_diff.

    Reconnaissance steps (configurable MODE: serial or parallel):
    - DNS queries (A, AAAA, MX, NS, TXT, SOA, CAA)
    - DNSSEC validation (cryptographic signatures, chain of trust)
    - Email security (SPF, DMARC, DKIM records)
    - WHOIS lookups
    - HTTP response fingerprinting (CDN/WAF detection, redirect chains)
    - SSL/TLS certificate analysis
    - SSH fingerprinting (banner, version, host keys, algorithms)
    - SMTP fingerprinting (encryption, authentication, capabilities)
    - Port scanning
    - Traceroute (last N hops)
    - BGP/ASN information

    All DNS operations use the configured DNS_SERVER for consistent resolution.

    Configuration:
    - MODE = "serial" (default) or "parallel" (4-5x faster)
    - DNS_SERVER = "8.8.8.8" (used for all DNS operations)
    """

    @property
    def max_runtime_seconds(self):
        """
        How long changedetection.io lets a check take, None is its own default (5 minutes).

        All ports of a slow host take up to about 6 minutes (see steps/portscan.py), plus the other steps.
        """
        config = self.get_extra_watch_config('osint_recon.json')
        if config.get('enable_portscan') and config.get('portscan_range') == 'all':
            return ALL_PORTS_MAX_RUNTIME_SECONDS
        return None

    async def call_browser(self, preferred_proxy_id=None):
        """
        Override the browser call to perform OSINT reconnaissance.

        Runs scan steps in serial (default) or parallel mode based on MODE setting.
        Serial: Steps run sequentially, safer and easier to debug
        Parallel: Steps run concurrently, 4-5x faster
        """
        url = self.watch.link
        watch_uuid = self.watch.get('uuid')

        # Signal for status updates to UI
        update_signal = signal('watch_small_status_comment')

        # Load processor-specific configuration from watch data directory
        processor_config = self.get_extra_watch_config('osint_recon.json')

        # Get configuration values (with defaults)
        scan_mode = processor_config.get('scan_mode', MODE)
        dns_server = processor_config.get('dns_server', DNS_SERVER) or DNS_SERVER

        # Get enabled/disabled scan steps (all enabled by default)
        enable_dns = processor_config.get('enable_dns', True)
        enable_whois = processor_config.get('enable_whois', True)
        enable_http = processor_config.get('enable_http', True)
        enable_tls = processor_config.get('enable_tls', True)
        tls_vulnerability_scan = processor_config.get('tls_vulnerability_scan', False)
        enable_portscan = processor_config.get('enable_portscan', False)
        portscan_ports = portscan.ports_for_range(processor_config.get('portscan_range'))
        enable_traceroute = processor_config.get('enable_traceroute', True)
        enable_bgp = processor_config.get('enable_bgp', True)
        enable_os_detection = processor_config.get('enable_os_detection', True)
        enable_email_security = processor_config.get('enable_email_security', True)
        enable_dnssec = processor_config.get('enable_dnssec', True)
        enable_ssh = processor_config.get('enable_ssh', True)
        enable_smtp = processor_config.get('enable_smtp', True)
        smtp_ehlo_hostname = processor_config.get('smtp_ehlo_hostname', 'localhost.localdomain') or 'localhost.localdomain'
        whois_expire_warning_days = processor_config.get('whois_expire_warning_days', 3)
        tls_expire_warning_days = processor_config.get('tls_expire_warning_days', 3)

        logger.info(f"Running OSINT reconnaissance on {url} (mode: {scan_mode}, DNS: {dns_server})")
        update_signal.send(watch_uuid=watch_uuid, status="Starting")

        # Validate URL
        if not url or not url.startswith(('http://', 'https://')):
            raise ValueError(f"Invalid URL for OSINT: {url}")

        # Parse URL to get hostname
        parsed = urlparse(url)
        hostname = parsed.netloc or parsed.hostname
        if not hostname:
            raise ValueError(f"Could not extract hostname from URL: {url}")

        port = parsed.port or (443 if parsed.scheme == 'https' else 80)

        # Get proxy configuration if available
        proxy_url = None
        if preferred_proxy_id:
            proxy_url = self.datastore.proxy_list.get(preferred_proxy_id).get('url')

            # OSINT plugin ONLY supports SOCKS5 proxies
            # HTTP/HTTPS proxies don't work for raw socket operations (SSH, SMTP, port scan)
            if proxy_url and proxy_url.strip():  # Check if proxy is set and not empty
                if not proxy_url.lower().startswith('socks5://'):
                    raise ValueError(
                        f"OSINT Reconnaissance processor only supports SOCKS5 proxies. "
                        f"Got '{proxy_url}' but expected 'socks5://...'. "
                        f"HTTP/HTTPS proxies are not supported for raw socket operations (SSH, SMTP, port scanning). "
                        f"Please configure a SOCKS5 proxy or use 'No proxy' for this watch."
                    )
                logger.info(f"Using SOCKS5 proxy '{proxy_url}' for OSINT reconnaissance")

        try:
            import dns.resolver
            import dns.reversename

            # Create DNS resolver with configured DNS server
            dns_resolver = dns.resolver.Resolver()
            dns_resolver.nameservers = [dns_server]
            logger.debug(f"Using DNS server: {dns_server} for all operations")

            # Resolve IP address first (needed by several steps)
            # Check if hostname is already an IP address
            dns_resolution_failed = False
            dns_error_message = None
            try:
                ipaddress.ip_address(hostname)
                # It's already an IP address, no DNS resolution needed
                ip_address = hostname
                logger.debug(f"Input is already an IP address: {ip_address}")
            except ValueError:
                # Not an IP address, needs DNS resolution
                try:
                    answers = dns_resolver.resolve(hostname, 'A')
                    ip_address = str(answers[0])
                except:
                    # Fallback to AAAA if no A record
                    try:
                        answers = dns_resolver.resolve(hostname, 'AAAA')
                        ip_address = str(answers[0])
                    except Exception as dns_error:
                        # DNS resolution failed - continue with checks that don't require IP
                        dns_resolution_failed = True
                        dns_error_message = str(dns_error)
                        ip_address = None
                        logger.warning(f"Could not resolve hostname {hostname}: {dns_error_message}")
                        logger.info("Continuing with checks that don't require IP address (WHOIS, HTTP, TLS, Email Security, DNSSEC, SSH, SMTP)")
                        update_signal.send(watch_uuid=watch_uuid, status="DNS resolution failed, continuing...")

            if ip_address:
                logger.debug(f"Resolved {hostname} to {ip_address}")

            # Reverse DNS lookup (only if we have an IP)
            reverse_dns = "No PTR record"
            if ip_address:
                try:
                    rev_name = dns.reversename.from_address(ip_address)
                    answers = dns_resolver.resolve(rev_name, 'PTR')
                    reverse_dns = str(answers[0])
                except:
                    reverse_dns = "No PTR record"

            # =================================================================
            # RUN SCAN STEPS (SERIAL OR PARALLEL BASED ON MODE)
            # =================================================================

            # Track which steps are skipped due to SOCKS5 incompatibility or DNS failure
            skipped_steps = []
            using_socks5_proxy = bool(proxy_url and proxy_url.strip())

            # Add DNS resolution failure notice to skipped steps
            if dns_resolution_failed:
                skipped_steps.append(("DNS Resolution", f"Failed to resolve {hostname}: {dns_error_message}"))

            if scan_mode == "parallel":
                logger.info("Starting PARALLEL reconnaissance scans...")

                # DNS must run first if SMTP is enabled (needs MX records)
                # Run DNS first, then everything else in parallel
                # Check SOCKS5 compatibility
                if enable_dns:
                    if using_socks5_proxy and not dns_step.supports_socks5:
                        logger.info(f"Skipping DNS scan - does not support SOCKS5 proxy")
                        skipped_steps.append(("DNS Records", "DNS queries not compatible with SOCKS5"))
                        dns_results = None
                    else:
                        dns_results = await dns_step.scan_dns(hostname, dns_resolver, proxy_url, watch_uuid, update_signal)
                else:
                    dns_results = None

                # Get MX records for SMTP scanning
                mx_records = []
                if dns_results and isinstance(dns_results, dict):
                    mx_records = dns_results.get('MX', [])

                # Build list of remaining scans to run in parallel
                # Check SOCKS5 compatibility for each scan
                scans = []

                # WHOIS
                if enable_whois:
                    if using_socks5_proxy and not whois_lookup.supports_socks5:
                        skipped_steps.append(("WHOIS Lookup", "WHOIS protocol (port 43) not compatible with SOCKS5"))
                    else:
                        scans.append(whois_lookup.scan_whois(hostname, watch_uuid, update_signal))

                # HTTP Fingerprinting
                if enable_http:
                    if using_socks5_proxy and not http_fingerprint.supports_socks5:
                        skipped_steps.append(("HTTP Fingerprinting", "HTTP client does not support SOCKS5"))
                    else:
                        scans.append(http_fingerprint.scan_http(url, dns_resolver, proxy_url, watch_uuid, update_signal))

                # TLS Analysis
                if enable_tls and parsed.scheme == 'https':
                    if using_socks5_proxy and not tls_analysis.supports_socks5:
                        skipped_steps.append(("SSL/TLS Analysis", "Direct TLS connections not compatible with SOCKS5"))
                    else:
                        scans.append(tls_analysis.scan_tls(hostname, port, watch_uuid, update_signal, tls_vulnerability_scan))
                elif enable_tls:
                    scans.append(asyncio.sleep(0))  # Placeholder for TLS when not HTTPS

                # Port Scanning
                if enable_portscan:
                    if not ip_address:
                        skipped_steps.append(("Port Scanning", "Requires IP address (DNS resolution failed)"))
                    elif using_socks5_proxy and not portscan.supports_socks5:
                        skipped_steps.append(("Port Scanning", "Raw socket port scanning not compatible with SOCKS5"))
                    else:
                        scans.append(portscan.scan_ports(ip_address, portscan_ports, watch_uuid, update_signal))

                # Traceroute
                if enable_traceroute:
                    if not ip_address:
                        skipped_steps.append(("Traceroute", "Requires IP address (DNS resolution failed)"))
                    elif using_socks5_proxy and not traceroute.supports_socks5:
                        skipped_steps.append(("Traceroute", "ICMP/UDP traceroute not compatible with SOCKS5"))
                    else:
                        scans.append(traceroute.scan_traceroute(ip_address, dns_resolver, traceroute.TRACEROUTE_LAST_HOPS, watch_uuid, update_signal))

                # BGP/ASN
                if enable_bgp:
                    if not ip_address:
                        skipped_steps.append(("BGP/ASN Information", "Requires IP address (DNS resolution failed)"))
                    elif using_socks5_proxy and not bgp_step.supports_socks5:
                        skipped_steps.append(("BGP/ASN Information", "BGP lookups not compatible with SOCKS5 proxy"))
                    else:
                        scans.append(bgp_step.scan_bgp(ip_address, watch_uuid, update_signal))

                # OS Detection
                if enable_os_detection:
                    if not ip_address:
                        skipped_steps.append(("OS Detection", "Requires IP address (DNS resolution failed)"))
                    elif using_socks5_proxy and not os_detection.supports_socks5:
                        skipped_steps.append(("OS Detection", "TTL-based fingerprinting requires raw sockets, incompatible with SOCKS5"))
                    else:
                        scans.append(os_detection.scan_os(ip_address, watch_uuid, update_signal))

                # Email Security
                if enable_email_security:
                    if using_socks5_proxy and not email_security.supports_socks5:
                        skipped_steps.append(("Email Security (SPF/DMARC/DKIM)", "DNS-based queries (UDP) not compatible with SOCKS5"))
                    else:
                        scans.append(email_security.scan_email_security(hostname, dns_resolver, watch_uuid, update_signal))

                # DNSSEC
                if enable_dnssec:
                    if using_socks5_proxy and not dnssec.supports_socks5:
                        skipped_steps.append(("DNSSEC Validation", "DNS queries (UDP) not compatible with SOCKS5"))
                    else:
                        scans.append(dnssec.scan_dnssec(hostname, dns_resolver, watch_uuid, update_signal))

                # SSH Fingerprinting
                if enable_ssh:
                    if using_socks5_proxy and not ssh_fingerprint.supports_socks5:
                        skipped_steps.append(("SSH Fingerprinting", "SSH connections not compatible with SOCKS5"))
                    else:
                        scans.append(ssh_fingerprint.scan_ssh(hostname, 22, 5, proxy_url, watch_uuid, update_signal))

                # SMTP Fingerprinting
                if enable_smtp:
                    if using_socks5_proxy and not smtp_fingerprint.supports_socks5:
                        skipped_steps.append(("SMTP/Email Server Fingerprinting", "SMTP connections not compatible with SOCKS5"))
                    else:
                        scans.append(smtp_fingerprint.scan_smtp_mx_records(mx_records, dns_resolver, [25, 587, 465], 5, proxy_url, smtp_ehlo_hostname, watch_uuid, update_signal))

                # MAC address lookup (always enabled for local network detection)
                if not ip_address:
                    skipped_steps.append(("MAC Address Lookup", "Requires IP address (DNS resolution failed)"))
                elif using_socks5_proxy and not mac_lookup.supports_socks5:
                    skipped_steps.append(("MAC Address Lookup", "Layer 2 local network only, not compatible with SOCKS5"))
                else:
                    scans.append(mac_lookup.scan_mac(ip_address, watch_uuid, update_signal))

                # Launch all remaining scans concurrently
                if scans:
                    results = await asyncio.gather(*scans, return_exceptions=True)

                    # Unpack results based on which scans were enabled
                    # Note: dns_results already populated above
                    idx = 0
                    whois_data = results[idx] if enable_whois else None
                    idx += 1 if enable_whois else 0
                    http_fingerprint_data = results[idx] if enable_http else None
                    idx += 1 if enable_http else 0
                    tls_results = results[idx] if enable_tls else None
                    idx += 1 if enable_tls else 0
                    open_ports = results[idx] if enable_portscan else None
                    idx += 1 if enable_portscan else 0
                    traceroute_hops = results[idx] if enable_traceroute else None
                    idx += 1 if enable_traceroute else 0
                    bgp_data = results[idx] if enable_bgp else None
                    idx += 1 if enable_bgp else 0
                    os_data = results[idx] if enable_os_detection else None
                    idx += 1 if enable_os_detection else 0
                    email_security_data = results[idx] if enable_email_security else None
                    idx += 1 if enable_email_security else 0
                    dnssec_data = results[idx] if enable_dnssec else None
                    idx += 1 if enable_dnssec else 0
                    ssh_data = results[idx] if enable_ssh else None
                    idx += 1 if enable_ssh else 0
                    smtp_data = results[idx] if enable_smtp else None
                    idx += 1 if enable_smtp else 0
                    mac_data = results[idx]  # Always runs
                else:
                    # No scans enabled
                    dns_results = whois_data = http_fingerprint_data = tls_results = None
                    open_ports = traceroute_hops = bgp_data = os_data = mac_data = None
                    email_security_data = dnssec_data = ssh_data = smtp_data = None

            else:  # scan_mode == "serial"
                logger.info("Starting SERIAL reconnaissance scans...")

                # Run each enabled step sequentially with SOCKS5 compatibility checks

                # DNS
                if enable_dns:
                    if using_socks5_proxy and not dns_step.supports_socks5:
                        skipped_steps.append(("DNS Records", "DNS queries not compatible with SOCKS5"))
                        dns_results = None
                    else:
                        dns_results = await dns_step.scan_dns(hostname, dns_resolver, proxy_url, watch_uuid, update_signal)
                else:
                    dns_results = None

                # Get MX records for SMTP scanning
                mx_records = []
                if dns_results and isinstance(dns_results, dict):
                    mx_records = dns_results.get('MX', [])

                # WHOIS
                if enable_whois:
                    if using_socks5_proxy and not whois_lookup.supports_socks5:
                        skipped_steps.append(("WHOIS Lookup", "WHOIS protocol (port 43) not compatible with SOCKS5"))
                        whois_data = None
                    else:
                        whois_data = await whois_lookup.scan_whois(hostname, watch_uuid, update_signal)
                else:
                    whois_data = None

                # HTTP Fingerprinting
                if enable_http:
                    if using_socks5_proxy and not http_fingerprint.supports_socks5:
                        skipped_steps.append(("HTTP Fingerprinting", "HTTP client does not support SOCKS5"))
                        http_fingerprint_data = None
                    else:
                        http_fingerprint_data = await http_fingerprint.scan_http(url, dns_resolver, proxy_url, watch_uuid, update_signal)
                else:
                    http_fingerprint_data = None

                # TLS Analysis
                if enable_tls and parsed.scheme == 'https':
                    if using_socks5_proxy and not tls_analysis.supports_socks5:
                        skipped_steps.append(("SSL/TLS Analysis", "Direct TLS connections not compatible with SOCKS5"))
                        tls_results = None
                    else:
                        tls_results = await tls_analysis.scan_tls(hostname, port, watch_uuid, update_signal, tls_vulnerability_scan)
                else:
                    tls_results = None

                # Port Scanning
                if enable_portscan:
                    if not ip_address:
                        skipped_steps.append(("Port Scanning", "Requires IP address (DNS resolution failed)"))
                        open_ports = None
                    elif using_socks5_proxy and not portscan.supports_socks5:
                        skipped_steps.append(("Port Scanning", "Raw socket port scanning not compatible with SOCKS5"))
                        open_ports = None
                    else:
                        open_ports = await portscan.scan_ports(ip_address, portscan_ports, watch_uuid, update_signal)
                else:
                    open_ports = None

                # Traceroute
                if enable_traceroute:
                    if not ip_address:
                        skipped_steps.append(("Traceroute", "Requires IP address (DNS resolution failed)"))
                        traceroute_hops = None
                    elif using_socks5_proxy and not traceroute.supports_socks5:
                        skipped_steps.append(("Traceroute", "ICMP/UDP traceroute not compatible with SOCKS5"))
                        traceroute_hops = None
                    else:
                        traceroute_hops = await traceroute.scan_traceroute(ip_address, dns_resolver, traceroute.TRACEROUTE_LAST_HOPS, watch_uuid, update_signal)
                else:
                    traceroute_hops = None

                # BGP/ASN
                if enable_bgp:
                    if not ip_address:
                        skipped_steps.append(("BGP/ASN Information", "Requires IP address (DNS resolution failed)"))
                        bgp_data = None
                    elif using_socks5_proxy and not bgp_step.supports_socks5:
                        skipped_steps.append(("BGP/ASN Information", "BGP lookups not compatible with SOCKS5 proxy"))
                        bgp_data = None
                    else:
                        bgp_data = await bgp_step.scan_bgp(ip_address, watch_uuid, update_signal)
                else:
                    bgp_data = None

                # OS Detection
                if enable_os_detection:
                    if not ip_address:
                        skipped_steps.append(("OS Detection", "Requires IP address (DNS resolution failed)"))
                        os_data = None
                    elif using_socks5_proxy and not os_detection.supports_socks5:
                        skipped_steps.append(("OS Detection", "TTL-based fingerprinting requires raw sockets, incompatible with SOCKS5"))
                        os_data = None
                    else:
                        os_data = await os_detection.scan_os(ip_address, watch_uuid, update_signal)
                else:
                    os_data = None

                # Email Security
                if enable_email_security:
                    if using_socks5_proxy and not email_security.supports_socks5:
                        skipped_steps.append(("Email Security (SPF/DMARC/DKIM)", "DNS-based queries (UDP) not compatible with SOCKS5"))
                        email_security_data = None
                    else:
                        email_security_data = await email_security.scan_email_security(hostname, dns_resolver, watch_uuid, update_signal)
                else:
                    email_security_data = None

                # DNSSEC
                if enable_dnssec:
                    if using_socks5_proxy and not dnssec.supports_socks5:
                        skipped_steps.append(("DNSSEC Validation", "DNS queries (UDP) not compatible with SOCKS5"))
                        dnssec_data = None
                    else:
                        dnssec_data = await dnssec.scan_dnssec(hostname, dns_resolver, watch_uuid, update_signal)
                else:
                    dnssec_data = None

                # SSH Fingerprinting
                if enable_ssh:
                    if using_socks5_proxy and not ssh_fingerprint.supports_socks5:
                        skipped_steps.append(("SSH Fingerprinting", "SSH connections not compatible with SOCKS5"))
                        ssh_data = None
                    else:
                        ssh_data = await ssh_fingerprint.scan_ssh(hostname, 22, 5, proxy_url, watch_uuid, update_signal)
                else:
                    ssh_data = None

                # SMTP Fingerprinting
                if enable_smtp:
                    if using_socks5_proxy and not smtp_fingerprint.supports_socks5:
                        skipped_steps.append(("SMTP/Email Server Fingerprinting", "SMTP connections not compatible with SOCKS5"))
                        smtp_data = None
                    else:
                        smtp_data = await smtp_fingerprint.scan_smtp_mx_records(mx_records, dns_resolver, [25, 587, 465], 5, proxy_url, smtp_ehlo_hostname, watch_uuid, update_signal)
                else:
                    smtp_data = None

                # MAC address lookup (always enabled for local network detection)
                if not ip_address:
                    skipped_steps.append(("MAC Address Lookup", "Requires IP address (DNS resolution failed)"))
                    mac_data = None
                elif using_socks5_proxy and not mac_lookup.supports_socks5:
                    skipped_steps.append(("MAC Address Lookup", "Layer 2 local network only, not compatible with SOCKS5"))
                    mac_data = None
                else:
                    mac_data = await mac_lookup.scan_mac(ip_address, watch_uuid, update_signal)

            logger.info(f"All scans completed ({scan_mode} mode), formatting output...")

            # =================================================================
            # FORMAT ALL RESULTS
            # =================================================================

            # Build header
            header_lines = []
            header_lines.append(f"Target: {url}")
            header_lines.append(f"Hostname: {hostname}")
            if ip_address:
                header_lines.append(f"IP Address: {ip_address}")
                header_lines.append(f"Reverse DNS: {reverse_dns}")
            else:
                header_lines.append(f"IP Address: Unable to resolve (DNS lookup failed)")
                if dns_error_message:
                    header_lines.append(f"DNS Error: {dns_error_message}")

            # Show proxy if configured
            if proxy_url and proxy_url.strip():
                header_lines.append(f"SOCKS5 Proxy: {proxy_url}")

            # Add MAC address if available (local network only)
            if mac_data and not isinstance(mac_data, Exception) and mac_data.get('mac_address'):
                header_lines.append(f"MAC Address: {mac_data['mac_address']}")
                if mac_data.get('vendor'):
                    header_lines.append(f"MAC Vendor: {mac_data['vendor']}")

            # Show skipped steps if using SOCKS5 proxy or DNS resolution failed
            if skipped_steps:
                header_lines.append("")
                if dns_resolution_failed:
                    header_lines.append("⚠ SOME STEPS SKIPPED:")
                else:
                    header_lines.append("⚠ STEPS SKIPPED DUE TO SOCKS5 PROXY:")
                for step_name, reason in skipped_steps:
                    header_lines.append(f"  ✗ {step_name} - {reason}")

            header_lines.append("")

            # Format all sections
            sections = {}

            # BGP/ASN section (shows first since it's network-level info)
            if bgp_data and not isinstance(bgp_data, Exception):
                sections["BGP / ASN Information"] = bgp_step.format_bgp_results(bgp_data)

            # DNS section
            if dns_results and not isinstance(dns_results, Exception):
                sections["DNS Records"] = dns_step.format_dns_results(dns_results)

            # DNSSEC section
            if dnssec_data and not isinstance(dnssec_data, Exception):
                sections["DNSSEC Validation"] = dnssec.format_dnssec_results(dnssec_data)

            # Email Security section
            if email_security_data and not isinstance(email_security_data, Exception):
                sections["Email Security (SPF/DMARC/DKIM)"] = email_security.format_email_security_results(email_security_data)

            # WHOIS section
            if whois_data and not isinstance(whois_data, Exception):
                sections["WHOIS Information"] = whois_lookup.format_whois_results(whois_data, whois_expire_warning_days)

            # HTTP fingerprint section
            if http_fingerprint_data and not isinstance(http_fingerprint_data, Exception):
                sections["HTTP Response Fingerprint"] = http_fingerprint.format_http_results(http_fingerprint_data, parsed)

            # TLS/SSL section (only for HTTPS)
            if parsed.scheme == 'https' and tls_results and not isinstance(tls_results, Exception) and tls_results:
                sections["SSL/TLS Analysis (SSLyze)"] = tls_analysis.format_tls_results(tls_results, tls_expire_warning_days, watch_uuid, update_signal)

            # SSH fingerprint section
            if ssh_data and not isinstance(ssh_data, Exception):
                sections["SSH Server Fingerprint"] = ssh_fingerprint.format_ssh_results(ssh_data, 22)

            # SMTP fingerprint section
            if smtp_data and not isinstance(smtp_data, Exception):
                sections["SMTP/Email Server Fingerprint"] = smtp_fingerprint.format_smtp_results(smtp_data)

            # Traceroute section
            if traceroute_hops and not isinstance(traceroute_hops, Exception):
                sections["Traceroute (Last N Hops)"] = traceroute.format_traceroute_results(traceroute_hops)

            # Port scan section
            if open_ports is not None and not isinstance(open_ports, Exception):
                sections["Port Scan"] = portscan.format_portscan_results(open_ports)

            # OS detection section
            if os_data and not isinstance(os_data, Exception):
                sections["Operating System Detection"] = os_detection.format_os_results(os_data)

            # Combine header and sorted sections
            output_parts = header_lines.copy()

            # Sort sections alphabetically and append
            for section_name in sorted(sections.keys()):
                output_parts.append(sections[section_name])

            output = '\n'.join(output_parts)

            # Format output for better readability
            output = self._format_output_for_diff(output, url)

            # Set the content in our fetcher
            self.fetcher.content = output

            # Set some basic headers
            if not hasattr(self.fetcher, 'headers') or self.fetcher.headers is None or not isinstance(self.fetcher.headers, dict):
                self.fetcher.headers = CaseInsensitiveDict()
            elif not isinstance(self.fetcher.headers, CaseInsensitiveDict):
                self.fetcher.headers = CaseInsensitiveDict(self.fetcher.headers)

            self.fetcher.headers['content-type'] = 'text/plain; charset=utf-8'

            # Mark as successful fetch
            if not hasattr(self.fetcher, 'status_code') or self.fetcher.status_code is None:
                self.fetcher.status_code = 200

            update_signal.send(watch_uuid=watch_uuid, status="Done")
            logger.info(f"OSINT reconnaissance completed successfully, captured {len(output)} bytes")

        except ImportError as e:
            error_msg = (
                f"Required packages not found. Please install them:\n"
                f"  pip install dnspython python-whois sslyze\n"
                f"Error: {str(e)}"
            )
            logger.error(error_msg)
            raise Exception(error_msg)

        except Exception as e:
            import traceback
            logger.error(f"OSINT reconnaissance error: {str(e)}")
            logger.error(f"Traceback: {traceback.format_exc()}")
            raise

    @staticmethod
    def _format_output_for_diff(text, url):
        """
        Format OSINT output for better readability in diff view.
        """
        lines = []

        # Add header
        lines.append("=" * 70)
        lines.append(f"OSINT Reconnaissance Report ({MODE.capitalize()} Mode)")
        lines.append("=" * 70)
        lines.append(f"Target URL: {url}")
        lines.append("=" * 70)
        lines.append("")

        # Process the output
        for line in text.split('\n'):
            if line.startswith('==='):
                # Section headers
                lines.append("")
                lines.append("-" * 70)
                lines.append(line.replace('===', '##'))
                lines.append("-" * 70)
            else:
                # Indent content for readability
                if line and not line.startswith(('Target:', 'Hostname:', 'IP Address:')):
                    lines.append(f"  {line}")
                else:
                    lines.append(line)

        # Add footer
        lines.append("")
        lines.append("=" * 70)
        lines.append("End of Report")
        lines.append("=" * 70)

        return '\n'.join(lines)
