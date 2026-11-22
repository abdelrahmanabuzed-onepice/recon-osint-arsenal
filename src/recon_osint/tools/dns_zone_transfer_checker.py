"""DNS AXFR zone transfer auditor for misconfigured authoritative nameservers."""

import argparse
import socket
import struct
import sys
from typing import Any, Dict, List, Optional


def build_dns_axfr_query(domain: str) -> bytes:
    """Construct standard RFC 1035 AXFR query packet (QTYPE=252, QCLASS=1) with 2-byte TCP length prefix."""
    tx_id = 0x1337
    flags = 0x0000  # Standard query
    qdcount = 1
    ancount = 0
    nscount = 0
    arcount = 0

    header = struct.pack("!HHHHHH", tx_id, flags, qdcount, ancount, nscount, arcount)

    # Encode domain into DNS labels
    qname = b""
    for part in domain.strip(".").split("."):
        encoded_part = part.encode("ascii")
        qname += bytes([len(encoded_part)]) + encoded_part
    qname += b"\x00"

    qtype = 252  # AXFR
    qclass = 1   # IN
    question = qname + struct.pack("!HH", qtype, qclass)

    payload = header + question
    prefix = struct.pack("!H", len(payload))
    return prefix + payload


def test_axfr_transfer(nameserver_ip: str, domain: str, timeout: float = 3.0) -> Dict[str, Any]:
    """Test TCP port 53 on nameserver for AXFR response."""
    axfr_packet = build_dns_axfr_query(domain)
    vulnerable = False
    records_received = 0
    error_msg = None

    try:
        with socket.create_connection((nameserver_ip, 53), timeout=timeout) as sock:
            sock.sendall(axfr_packet)
            raw_len = sock.recv(2)
            if len(raw_len) == 2:
                resp_len = struct.unpack("!H", raw_len)[0]
                resp_data = sock.recv(resp_len)
                if len(resp_data) >= 6:
                    flags = struct.unpack("!H", resp_data[2:4])[0]
                    rcode = flags & 0x000F
                    ancount = struct.unpack("!H", resp_data[6:8])[0] if len(resp_data) >= 8 else 0
                    # RCODE 0 = NoError, RCODE 5 = Refused
                    if rcode == 0 and ancount > 0:
                        vulnerable = True
                        records_received = ancount
    except Exception as exc:
        error_msg = str(exc)

    return {
        "nameserver": nameserver_ip,
        "vulnerable": vulnerable,
        "records_received": records_received,
        "error": error_msg,
    }


def execute_dns_zone_transfer_checker(
    domain: str = "example.com",
    nameservers: Optional[List[str]] = None,
    timeout: float = 3.0,
) -> Dict[str, Any]:
    """Audit authoritative nameservers for DNS AXFR zone transfer vulnerabilities."""
    clean_domain = domain.strip().lower()
    target_ns = nameservers or ["8.8.8.8", "1.1.1.1"]

    ns_results: List[Dict[str, Any]] = []
    vulnerable_count = 0

    for ns in target_ns:
        try:
            ns_ip = socket.gethostbyname(ns)
        except socket.gaierror:
            ns_ip = ns
        res = test_axfr_transfer(ns_ip, clean_domain, timeout=timeout)
        res["nameserver_host"] = ns
        if res["vulnerable"]:
            vulnerable_count += 1
        ns_results.append(res)

    return {
        "status": "success",
        "domain": clean_domain,
        "nameservers_tested_count": len(target_ns),
        "vulnerable_count": vulnerable_count,
        "axfr_open": vulnerable_count > 0,
        "results": ns_results,
    }


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for zone transfer checker."""
    parser = argparse.ArgumentParser(
        description="DNS AXFR zone transfer auditor for misconfigured authoritative nameservers."
    )
    parser.add_argument("--domain", "-d", default="example.com", help="Target domain name (default: example.com)")
    parser.add_argument("--nameservers", "-n", nargs="+", help="Nameserver IP addresses or hostnames to test")
    parser.add_argument("--timeout", "-t", type=float, default=3.0, help="Socket timeout in seconds")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for zone transfer checker."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_dns_zone_transfer_checker(
            domain=args.domain,
            nameservers=args.nameservers,
            timeout=args.timeout,
        )
        print(f"Domain: {result['domain']} | AXFR Open: {result['axfr_open']}")
        print(f"Nameservers Tested: {result['nameservers_tested_count']} (Vulnerable: {result['vulnerable_count']})")
        for r in result["results"]:
            status_text = "VULNERABLE (Zone Leak)" if r["vulnerable"] else "SECURE (Refused/Closed)"
            print(f"  - NS {r['nameserver_host']} ({r['nameserver']}): {status_text}")
        return 0
    except Exception as exc:
        sys.stderr.write(f"Zone transfer checker error: {exc}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
