"""IP reputation aggregator and DNSBL threat indicator evaluation engine."""

import argparse
import socket
import sys
from typing import Any, Dict, List, Optional


def redact_ip_address(ip_str: str) -> str:
    """Mask public IP addresses to protect user network privacy."""
    if not ip_str or ip_str in ("127.0.0.1", "::1", "localhost"):
        return ip_str
    parts = ip_str.split(".")
    if len(parts) == 4:
        try:
            p0, p1 = int(parts[0]), int(parts[1])
            if p0 == 10 or (p0 == 172 and 16 <= p1 <= 31) or (p0 == 192 and p1 == 168):
                return ip_str
        except ValueError:
            pass
    return "[REDACTED-IP]"


DNSBL_ZONES = [
    "zen.spamhaus.org",
    "b.barracudacentral.org",
    "bl.spamcop.net",
    "dnsbl.sorbs.net",
]


def reverse_ip_for_dnsbl(ip_str: str) -> Optional[str]:
    """Convert IPv4 address into reversed octet string for DNSBL query."""
    parts = ip_str.strip().split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return ".".join(reversed(parts))
    return None


def query_single_dnsbl(reversed_ip: str, zone: str, timeout: float = 2.0) -> Dict[str, Any]:
    """Query a specific DNSBL zone for an IP listing."""
    query_fqdn = f"{reversed_ip}.{zone}"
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
        return {"zone": zone, "listed": False, "error": str(exc)}
    finally:
        socket.setdefaulttimeout(old_timeout)


def execute_ip_reputation_aggregator(
    ip_address: str = "127.0.0.1",
    check_dnsbl: bool = True,
    timeout: float = 2.0,
) -> Dict[str, Any]:
    """Evaluate IP threat score and query active DNSBL reputation feeds."""
    clean_ip = ip_address.strip()
    is_private = clean_ip in ("127.0.0.1", "::1", "localhost") or clean_ip.startswith(("10.", "192.168."))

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
