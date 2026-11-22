"""Unified Command Line Interface dispatcher for Recon OSINT Arsenal."""

import argparse
import os
import sys
from pathlib import Path
from typing import List, Optional

_src_dir = str(Path(__file__).resolve().parent.parent)
if _src_dir not in sys.path:
    sys.path.insert(0, _src_dir)

from recon_osint.tools.port_vulnerability_scanner import build_parser as parse_port, main as main_port
from recon_osint.tools.subdomain_dns_enum import build_parser as parse_subdomain, main as main_subdomain
from recon_osint.tools.http_security_header_auditor import build_parser as parse_header, main as main_header
from recon_osint.tools.whois_asn_lookup import build_parser as parse_whois, main as main_whois
from recon_osint.tools.tls_cert_transparency_auditor import build_parser as parse_tls, main as main_tls
from recon_osint.tools.web_tech_stack_fingerprinter import build_parser as parse_tech, main as main_tech
from recon_osint.tools.email_osint_harvester import build_parser as parse_email, main as main_email
from recon_osint.tools.dns_zone_transfer_checker import build_parser as parse_axfr, main as main_axfr
from recon_osint.tools.cve_service_correlator import build_parser as parse_cve, main as main_cve
from recon_osint.tools.ip_reputation_aggregator import build_parser as parse_reputation, main as main_reputation


def build_parser() -> argparse.ArgumentParser:
    """Build unified multi-command argument parser."""
    parser = argparse.ArgumentParser(
        prog="recon-cli",
        description="Recon OSINT Arsenal: Network reconnaissance and OSINT intelligence CLI suite.",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available reconnaissance subcommands")

    subparsers.add_parser("port-scan", parents=[parse_port()], add_help=False, help="TCP port scanner and banner grabber")
    subparsers.add_parser("subdomain", parents=[parse_subdomain()], add_help=False, help="Subdomain DNS enumeration engine")
    subparsers.add_parser("headers", parents=[parse_header()], add_help=False, help="HTTP security header auditor")
    subparsers.add_parser("whois", parents=[parse_whois()], add_help=False, help="WHOIS and RDAP network query client")
    subparsers.add_parser("tls-cert", parents=[parse_tls()], add_help=False, help="TLS certificate transparency and SAN auditor")
    subparsers.add_parser("fingerprint", parents=[parse_tech()], add_help=False, help="Web technology stack fingerprinter")
    subparsers.add_parser("email-harvest", parents=[parse_email()], add_help=False, help="Corporate email address harvester")
    subparsers.add_parser("axfr-check", parents=[parse_axfr()], add_help=False, help="DNS AXFR zone transfer checker")
    subparsers.add_parser("cve-correlate", parents=[parse_cve()], add_help=False, help="Correlate service banners with known CVEs")
    subparsers.add_parser("ip-reputation", parents=[parse_reputation()], add_help=False, help="DNSBL IP threat reputation aggregator")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Unified CLI dispatch routine."""
    if argv is None:
        argv = sys.argv[1:]

    parser = build_parser()
    if not argv or argv[0] in ("-h", "--help"):
        parser.print_help()
        return 0

    command_map = {
        "port-scan": main_port,
        "subdomain": main_subdomain,
        "headers": main_header,
        "whois": main_whois,
        "tls-cert": main_tls,
        "fingerprint": main_tech,
        "email-harvest": main_email,
        "axfr-check": main_axfr,
        "cve-correlate": main_cve,
        "ip-reputation": main_reputation,
    }

    subcommand = argv[0]
    if subcommand in command_map:
        return command_map[subcommand](argv[1:])

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
