"""IP reputation aggregator and DNSBL threat indicator evaluation engine."""

from __future__ import annotations

import argparse
import ipaddress
import socket
import sys
import threading
from typing import Any, Dict, List, Optional

from recon_osint.tools._privacy import is_local_ip, redact_ip_address, redact_ips_in_text

_DNSBL_TIMEOUT_LOCK = threading.Lock()


DNSBL_ZONES = [
    "zen.spamhaus.org",
    "b.barracudacentral.org",
    "bl.spamcop.net",
    "dnsbl.sorbs.net",
]


def reverse_ip_for_dnsbl(ip_str: str) -> Optional[str]:
    """Convert valid IPv4 (or ::ffff:-mapped IPv4) address into reversed octet string for DNSBL query."""
    clean = (ip_str or "").strip().strip("[]").split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is None:
            return None
        addr = addr.ipv4_mapped
    return ".".join(reversed(str(addr).split(".")))


def query_single_dnsbl(reversed_ip: str, zone: str, timeout: float = 2.0) -> Dict[str, Any]:
    """Query a specific DNSBL zone for an IP listing."""
    query_fqdn = f"{reversed_ip}.{zone}"
    with _DNSBL_TIMEOUT_LOCK:
        old_timeout = socket.getdefaulttimeout()
        try:
            socket.setdefaulttimeout(timeout)
            resolved_ip = socket.gethostbyname(query_fqdn)
            # Listing confirmed if resolved to 127.0.0.x
            is_listed = resolved_ip.startswith("127.0.0.")
            return {
                "zone": zone,
                "listed": is_listed,
                "return_code": resolved_ip,
            }
        except socket.gaierror:
            return {"zone": zone, "listed": False, "return_code": None}
        except Exception as exc:
            return {"zone": zone, "listed": False, "error": redact_ips_in_text(str(exc))}
        finally:
            socket.setdefaulttimeout(old_timeout)


def execute_ip_reputation_aggregator(
    ip_address: str = "127.0.0.1",
    check_dnsbl: bool = True,
    timeout: float = 2.0,
) -> Dict[str, Any]:
    """Evaluate IP threat score and query active DNSBL reputation feeds."""
    raw = ip_address or ""
    low_raw = raw.lower()
    if any(ch in raw for ch in ("\r", "\n", "\x00")) or "%0d" in low_raw or "%0a" in low_raw or "%00" in low_raw:
        return {
            "status": "error",
            "ip": None,
            "error": "IP input contains forbidden control characters (CRLF/NUL).",
            "threat_score": 0,
            "threat_level": "UNKNOWN",
            "dnsbl_queries_count": 0,
            "dnsbl_listings_count": 0,
            "dnsbl_results": [],
        }

    clean_ip = raw.strip().strip("[]").split("%", 1)[0]
    try:
        ipaddress.ip_address(clean_ip)
    except ValueError:
        return {
            "status": "error",
            "ip": redact_ips_in_text(raw.strip()),
            "error": "Invalid IPv4 or IPv6 address supplied.",
            "threat_score": 0,
            "threat_level": "UNKNOWN",
            "dnsbl_queries_count": 0,
            "dnsbl_listings_count": 0,
            "dnsbl_results": [],
        }

    is_private = is_local_ip(clean_ip)

    rev_ip = reverse_ip_for_dnsbl(clean_ip)
    dnsbl_results: List[Dict[str, Any]] = []

    if check_dnsbl and rev_ip and not is_private:
        for zone in DNSBL_ZONES:
            res = query_single_dnsbl(rev_ip, zone, timeout=timeout)
            dnsbl_results.append(res)
    else:
        for zone in DNSBL_ZONES:
            dnsbl_results.append({"zone": zone, "listed": False, "return_code": None, "note": "Clean / Private Range"})

    listed_count = sum(1 for r in dnsbl_results if r.get("listed"))
    threat_score = min(100, listed_count * 30)

    if threat_score >= 60:
        threat_level = "HIGH"
    elif threat_score >= 30:
        threat_level = "ELEVATED"
    else:
        threat_level = "CLEAN"

    return {
        "status": "success",
        "ip": redact_ip_address(clean_ip),
        "is_private_or_loopback": is_private,
        "threat_score": threat_score,
        "threat_level": threat_level,
        "dnsbl_queries_count": len(dnsbl_results),
        "dnsbl_listings_count": listed_count,
        "dnsbl_results": dnsbl_results,
    }


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for IP reputation aggregator."""
    parser = argparse.ArgumentParser(
        description="IP reputation aggregator and DNSBL threat indicator evaluation engine."
    )
    parser.add_argument("--ip", "-i", default="127.0.0.1", help="Target IP address to evaluate (default: 127.0.0.1)")
    parser.add_argument("--timeout", "-t", type=float, default=2.0, help="DNSBL query timeout in seconds")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for IP reputation aggregator."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_ip_reputation_aggregator(
            ip_address=args.ip,
            timeout=args.timeout,
        )
        print(f"Target IP: {result['ip']} | Threat Level: {result['threat_level']} (Score: {result['threat_score']}/100)")
        print(f"DNSBL Feeds Audited: {result['dnsbl_queries_count']} (Listings: {result['dnsbl_listings_count']})")
        for d in result["dnsbl_results"]:
            status = "LISTED (Threat Indicator)" if d.get("listed") else "CLEAN"
            print(f"  - {d['zone']}: {status}")
        return 0
    except Exception as exc:
        sys.stderr.write(f"Reputation aggregator error: {exc}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
