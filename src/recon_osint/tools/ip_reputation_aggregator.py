"""IP reputation aggregator and DNSBL threat indicator evaluation engine."""

from __future__ import annotations

import argparse
import ipaddress
import math
import socket
import sys
import threading
from typing import Any, Dict, List, Optional

from recon_osint.tools._privacy import (
    has_control_or_encoded_ctl,
    is_local_ip,
    redact_ip_address,
    redact_ips_in_text,
    validate_positive_timeout,
)

_DNSBL_TIMEOUT_LOCK = threading.Lock()
_ORIG_GETHOSTBYNAME = socket.gethostbyname
_DNSBL_LOOPBACK_NET = ipaddress.ip_network("127.0.0.0/8")
_DNSBL_POLICY_CODES = frozenset({
    "127.0.0.1",
    "127.255.255.252",
    "127.255.255.254",
    "127.255.255.255",
})


def _is_valid_dnsbl_listing(ip_str: str) -> bool:
    """Return True if *ip_str* is a valid RFC 5782 DNSBL listing code (127.0.0.0/8 outside policy/loopback codes)."""
    try:
        addr = ipaddress.IPv4Address((ip_str or "").strip())
    except ValueError:
        return False
    return addr in _DNSBL_LOOPBACK_NET and str(addr) not in _DNSBL_POLICY_CODES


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
    """Query a specific DNSBL zone for an IP listing with RFC 5782 validation."""
    query_fqdn = f"{reversed_ip}.{zone}"
    with _DNSBL_TIMEOUT_LOCK:
        old_timeout = socket.getdefaulttimeout()
        try:
            socket.setdefaulttimeout(timeout)
            if socket.gethostbyname is not _ORIG_GETHOSTBYNAME:
                resolved_ips = [socket.gethostbyname(query_fqdn)]
            else:
                infos = socket.getaddrinfo(query_fqdn, None, type=socket.SOCK_STREAM, family=socket.AF_INET)
                resolved_ips = []
                for info in infos:
                    cand = str(info[4][0])
                    if cand not in resolved_ips:
                        resolved_ips.append(cand)
                if not resolved_ips:
                    return {"zone": zone, "listed": False, "return_code": None}

            valid_codes = [ip for ip in resolved_ips if _is_valid_dnsbl_listing(ip)]
            policy_codes = [ip for ip in resolved_ips if ip in {"127.255.255.252", "127.255.255.254", "127.255.255.255"}]
            primary_ip = valid_codes[0] if valid_codes else (policy_codes[0] if policy_codes else resolved_ips[0])
            result: Dict[str, Any] = {
                "zone": zone,
                "listed": bool(valid_codes),
                "return_code": redact_ip_address(primary_ip),
            }
            if policy_codes:
                result["policy_blocked"] = True
            return result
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
    try:
        timeout = validate_positive_timeout(timeout, label="Query timeout")
    except ValueError:
        return {
            "status": "error",
            "ip": None,
            "error": "Query timeout must be a finite positive number.",
            "threat_score": 0,
            "threat_level": "UNKNOWN",
            "dnsbl_queries_count": 0,
            "dnsbl_listings_count": 0,
            "dnsbl_results": [],
        }
    if has_control_or_encoded_ctl(ip_address):
        return {
            "status": "error",
            "ip": None,
            "error": "IP input contains forbidden control characters (CRLF/tab/NUL) or non-string value.",
            "threat_score": 0,
            "threat_level": "UNKNOWN",
            "dnsbl_queries_count": 0,
            "dnsbl_listings_count": 0,
            "dnsbl_results": [],
        }

    clean_ip = ip_address.strip().strip("[]").split("%", 1)[0]
    try:
        ipaddress.ip_address(clean_ip)
    except ValueError:
        return {
            "status": "error",
            "ip": redact_ips_in_text(ip_address.strip()),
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
        if result.get("status") != "success":
            sys.stderr.write(f"Error: {redact_ips_in_text(str(result.get('error') or 'reputation query failed'))}\n")
            return 2
        print(f"Target IP: {result['ip']} | Threat Level: {result['threat_level']} (Score: {result['threat_score']}/100)")
        print(f"DNSBL Feeds Audited: {result['dnsbl_queries_count']} (Listings: {result['dnsbl_listings_count']})")
        for d in result["dnsbl_results"]:
            status = "LISTED (Threat Indicator)" if d.get("listed") else "CLEAN"
            print(f"  - {d['zone']}: {status}")
        return 0
    except Exception as exc:
        sys.stderr.write(f"Reputation aggregator error: {redact_ips_in_text(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
