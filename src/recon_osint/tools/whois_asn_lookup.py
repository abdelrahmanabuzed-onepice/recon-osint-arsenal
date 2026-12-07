"""WHOIS and RDAP network query client for ASN, CIDR, and autonomous system telemetry."""

import argparse
import ipaddress
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from recon_osint.tools._privacy import is_local_ip, redact_ips_in_text
from recon_osint.tools.http_security_header_auditor import _SafeRedirectHandler

_DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
_INTERNAL_HOSTS = {"localhost", "metadata.google.internal", "metadata.goog", "instance-data"}
_RESERVED_SUFFIXES = (
    ".local",
    ".localdomain",
    ".internal",
    ".localhost",
    ".onion",
    ".home.arpa",
    ".lan",
    ".arpa",
)
_ORIG_URLOPEN = urllib.request.urlopen


def _classify_rdap_target(raw_query: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Validate and classify RDAP query as ('ip'|'domain', normalized_value, error_reason)."""
    text = (raw_query or "").strip()
    low = text.lower()
    if any(ch in text for ch in ("\r", "\n", "\x00")) or "%0d" in low or "%0a" in low or "%00" in low:
        return None, None, "Target query must not contain CR/LF/NUL control characters."
    if not text or any(ch in text for ch in ("/", "\\", "?", "#", "@", " ")):
        return None, None, "Malformed or path-injected RDAP query rejected."

    clean = text.strip("[]").rstrip(".")
    try:
        addr = ipaddress.ip_address(clean.split("%", 1)[0])
        if is_local_ip(str(addr)):
            return None, str(addr), f"Local/private/loopback IP '{addr}' blocked from external RDAP lookup."
        return "ip", str(addr), None
    except ValueError:
        pass

    domain = clean.lower()
    if domain in _INTERNAL_HOSTS or domain.endswith(_RESERVED_SUFFIXES):
        return None, domain, f"Internal host '{domain}' blocked from external RDAP lookup."
    if not _DOMAIN_RE.match(domain):
        return None, domain, "Target query must be a valid public IP address or domain name."
    return "domain", domain, None


def query_rdap_endpoint(query_target: str, timeout: float = 5.0) -> Optional[Dict[str, Any]]:
    """Query open RDAP endpoint (ARIN for IPs, rdap.org for domains) safely."""
    kind, clean_target, err = _classify_rdap_target(query_target)
    if err or not clean_target:
        return None
    if kind == "domain":
        url = f"https://rdap.org/domain/{urllib.parse.quote(clean_target, safe='.')}"
    else:
        url = f"https://rdap.arin.net/registry/ip/{urllib.parse.quote(clean_target, safe=':.')}"
    try:
        req = urllib.request.Request(
            url,
            headers={"Accept": "application/rdap+json", "User-Agent": "ReconOSINT/1.0"},
        )
        if urllib.request.urlopen is _ORIG_URLOPEN:
            opener = urllib.request.build_opener(_SafeRedirectHandler(allow_internal=False))
            cm = opener.open(req, timeout=timeout)
        else:
            cm = urllib.request.urlopen(req, timeout=timeout)
        with cm as resp:
            data = json.loads(resp.read(1048576).decode("utf-8"))
            return data if isinstance(data, dict) else None
    except Exception:
        return None


def execute_whois_asn_lookup(
    query: str = "8.8.8.8",
    timeout: float = 4.0,
) -> Dict[str, Any]:
    """Retrieve ASN and network routing registration details for IP or domain."""
    kind, clean_target, block_reason = _classify_rdap_target(query)
    if block_reason:
        return {
            "status": "blocked",
            "query": redact_ips_in_text(clean_target or "[INVALID]"),
            "handle": "N/A",
            "network_name": "BLOCKED",
            "cidr_range": "N/A",
            "organization": redact_ips_in_text(block_reason),
            "rdap_source": False,
        }

    target_clean = clean_target or query.strip()
    rdap_data = query_rdap_endpoint(target_clean, timeout)

    if rdap_data:
        handle = redact_ips_in_text(str(rdap_data.get("handle", "N/A")))
        name = redact_ips_in_text(str(rdap_data.get("name") or rdap_data.get("ldhName") or "N/A"))
        start_addr = rdap_data.get("startAddress", "")
        end_addr = rdap_data.get("endAddress", "")
        cidr = redact_ips_in_text(f"{start_addr} - {end_addr}") if (start_addr or end_addr) else "N/A"
        org_name = name
    else:
        handle = "N/A"
        name = "UNAVAILABLE"
        cidr = "N/A"
        org_name = "Unavailable (offline/unreachable)"

    return {
        "status": "success",
        "query": redact_ips_in_text(target_clean),
        "handle": handle,
        "network_name": name,
        "cidr_range": cidr,
        "organization": org_name,
        "rdap_source": bool(rdap_data),
    }


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for WHOIS/ASN lookup."""
    parser = argparse.ArgumentParser(
        description="WHOIS and RDAP network query client for ASN, CIDR, and network blocks."
    )
    parser.add_argument("--query", "-q", default="8.8.8.8", help="Target IP address or domain to query (default: 8.8.8.8)")
    parser.add_argument("--timeout", "-t", type=float, default=4.0, help="Query timeout in seconds")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for WHOIS/ASN lookup."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_whois_asn_lookup(
            query=args.query,
            timeout=args.timeout,
        )
        print(f"Query: {result['query']}")
        print(f"Network Name: {result['network_name']} ({result['handle']})")
        print(f"Organization: {result['organization']}")
        print(f"CIDR Range: {result['cidr_range']}")
        return 0
    except Exception as exc:
        sys.stderr.write(f"WHOIS lookup error: {redact_ips_in_text(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
