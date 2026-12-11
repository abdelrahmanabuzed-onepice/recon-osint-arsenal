"""Subdomain enumeration and DNS resolution engine with wildcard detection."""

import argparse
import socket
import sys
from typing import Any, Dict, List, Optional

from recon_osint.tools._privacy import (
    has_control_or_encoded_ctl,
    redact_ip_address,
    redact_ips_in_text,
)


def check_wildcard_domain(base_domain: str) -> Optional[str]:
    """Test if domain utilizes wildcard DNS resolution by querying an arbitrary nonce."""
    random_sub = f"wildcard-check-nonce-992182741.{base_domain}"
    try:
        ip = socket.gethostbyname(random_sub)
        return ip
    except socket.gaierror:
        return None


def resolve_subdomain(sub: str, base_domain: str) -> Optional[Dict[str, Any]]:
    """Attempt DNS resolution for candidate subdomain."""
    fqdn = f"{sub}.{base_domain}"
    try:
        ip = socket.gethostbyname(fqdn)
        return {"subdomain": sub, "fqdn": fqdn, "ip": redact_ip_address(ip), "_raw_ip": ip}
    except socket.gaierror:
        return None


def execute_subdomain_dns_enum(
    domain: str = "example.com",
    wordlist: Optional[List[str]] = None,
    check_wildcard: bool = True,
) -> Dict[str, Any]:
    """Enumerate subdomains using wordlist DNS queries."""
    if not isinstance(domain, str) or has_control_or_encoded_ctl(domain):
        return {
            "status": "error",
            "domain": redact_ips_in_text(domain.strip()) if isinstance(domain, str) else "[INVALID]",
            "wildcard_detected": False,
            "wildcard_ip": None,
            "scanned_words_count": 0,
            "discovered_count": 0,
            "discovered_subdomains": [],
            "error": "Invalid or control-character target domain supplied.",
        }
    clean_domain = domain.strip().lower().strip(".")
    if (
        not clean_domain
        or any(ch.isspace() for ch in clean_domain)
        or any(tok in clean_domain for tok in ("@", "/", "\\", "?", "#", ";"))
    ):
        return {
            "status": "error",
            "domain": redact_ips_in_text(clean_domain),
            "wildcard_detected": False,
            "wildcard_ip": None,
            "scanned_words_count": 0,
            "discovered_count": 0,
            "discovered_subdomains": [],
            "error": "Invalid or control-character target domain supplied.",
        }
    if wordlist is not None and (isinstance(wordlist, (str, bytes)) or not isinstance(wordlist, (list, tuple, set))):
        return {
            "status": "error",
            "domain": redact_ips_in_text(clean_domain),
            "wildcard_detected": False,
            "wildcard_ip": None,
            "scanned_words_count": 0,
            "discovered_count": 0,
            "discovered_subdomains": [],
            "error": "wordlist must be a sequence of subdomain label strings.",
        }

    default_words = [
        "www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2",
        "smtp", "secure", "vpn", "m", "shop", "ftp", "dev", "api", "test",
    ]
    candidates = wordlist if wordlist is not None else default_words

    raw_wildcard_ip = check_wildcard_domain(clean_domain) if check_wildcard else None

    discovered_subdomains: List[Dict[str, Any]] = []
    seen_subs: set[str] = set()

    for word in candidates:
        if not isinstance(word, str) or has_control_or_encoded_ctl(word):
            continue
        sub = word.strip().lower()
        if (
            not sub
            or sub in seen_subs
            or any(ch.isspace() for ch in sub)
            or any(tok in sub for tok in ("@", "/", "\\", "?", "#", ";"))
        ):
            continue
        seen_subs.add(sub)
        record = resolve_subdomain(sub, clean_domain)
        if record:
            raw_ip = record.pop("_raw_ip", record["ip"])
            record["wildcard_match"] = bool(raw_wildcard_ip and raw_ip == raw_wildcard_ip)
            discovered_subdomains.append(record)

    return {
        "status": "success",
        "domain": redact_ips_in_text(clean_domain),
        "wildcard_detected": bool(raw_wildcard_ip),
        "wildcard_ip": redact_ip_address(raw_wildcard_ip) if raw_wildcard_ip else None,
        "scanned_words_count": len(candidates),
        "discovered_count": len(discovered_subdomains),
        "discovered_subdomains": discovered_subdomains,
    }


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for subdomain enumerator."""
    parser = argparse.ArgumentParser(
        description="Subdomain enumeration and DNS resolution engine with wildcard detection."
    )
    parser.add_argument("--domain", "-d", default="example.com", help="Target apex domain (e.g. example.com)")
    parser.add_argument("--wordlist", "-w", nargs="+", help="Custom wordlist items for subdomain generation")
    parser.add_argument(
        "--no-wildcard-check",
        dest="check_wildcard",
        action="store_false",
        help="Disable wildcard DNS detection probe",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for subdomain enumerator."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_subdomain_dns_enum(
            domain=args.domain,
            wordlist=args.wordlist,
            check_wildcard=args.check_wildcard,
        )
        print(f"Domain: {result['domain']} | Wildcard DNS: {result['wildcard_detected']}")
        print(f"Discovered Subdomains: {result['discovered_count']}/{result['scanned_words_count']}")
        for d in result["discovered_subdomains"]:
            wc_note = " (Wildcard)" if d.get("wildcard_match") else ""
            print(f"  - {d['fqdn']} -> {d['ip']}{wc_note}")
        return 0
    except Exception as exc:
        sys.stderr.write(f"Subdomain enumerator error: {redact_ips_in_text(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
