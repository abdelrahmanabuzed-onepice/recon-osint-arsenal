"""Subdomain enumeration and DNS resolution engine with wildcard detection."""

import argparse
import socket
import sys
from typing import Any, Dict, List, Optional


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
        return {"subdomain": sub, "fqdn": fqdn, "ip": ip}
    except socket.gaierror:
        return None


def execute_subdomain_dns_enum(
    domain: str = "example.com",
    wordlist: Optional[List[str]] = None,
    check_wildcard: bool = True,
) -> Dict[str, Any]:
    """Enumerate subdomains using wordlist DNS queries."""
    clean_domain = domain.strip().lower()
    default_words = [
        "www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2",
        "smtp", "secure", "vpn", "m", "shop", "ftp", "dev", "api", "test",
    ]
    candidates = wordlist or default_words

    wildcard_ip = None
    if check_wildcard:
        wildcard_ip = check_wildcard_domain(clean_domain)

    discovered_subdomains: List[Dict[str, Any]] = []

    for word in candidates:
        sub = word.strip().lower()
        if not sub:
            continue
        record = resolve_subdomain(sub, clean_domain)
        if record:
            if wildcard_ip and record["ip"] == wildcard_ip:
                # Matches wildcard resolution IP
                record["wildcard_match"] = True
            else:
                record["wildcard_match"] = False
            discovered_subdomains.append(record)

    return {
        "status": "success",
        "domain": clean_domain,
        "wildcard_detected": bool(wildcard_ip),
        "wildcard_ip": wildcard_ip,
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
        sys.stderr.write(f"Subdomain enumerator error: {exc}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
