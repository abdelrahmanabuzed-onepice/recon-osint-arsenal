"""DNS AXFR zone transfer auditor for misconfigured authoritative nameservers."""

from __future__ import annotations

import argparse
import socket
import struct
import sys
from typing import Any, Dict, List, Optional

from recon_osint.tools._privacy import (
    has_control_or_encoded_ctl,
    redact_ip_address,
    redact_ips_in_text,
    validate_positive_timeout,
)
from recon_osint.tools.http_security_header_auditor import _is_unconditionally_blocked_ip


def build_dns_axfr_query(domain: str) -> bytes:
    """Construct standard RFC 1035 AXFR query packet (QTYPE=252, QCLASS=1) with 2-byte TCP length prefix."""
    raw = domain or ""
    if has_control_or_encoded_ctl(raw):
        raise ValueError("Invalid domain name supplied for DNS AXFR query.")
    clean = raw.strip().strip(".")
    if not clean or len(clean) > 253:
        raise ValueError("Invalid domain name supplied for DNS AXFR query.")

    tx_id = 0x1337
    flags = 0x0000  # Standard query
    qdcount = 1
    ancount = 0
    nscount = 0
    arcount = 0

    header = struct.pack("!HHHHHH", tx_id, flags, qdcount, ancount, nscount, arcount)

    # Encode domain into DNS labels cleanly (supports IDNA and rejects oversized/empty labels)
    qname = b""
    labels = clean.split(".")
    for part in labels:
        if not part:
            raise ValueError("Invalid empty DNS label in domain name.")
        encoded_part = part.encode("idna")
        if not 1 <= len(encoded_part) <= 63:
            raise ValueError(f"DNS label length out of range (1..63 bytes): {part!r}")
        qname += bytes([len(encoded_part)]) + encoded_part
    qname += b"\x00"

    qtype = 252  # AXFR
    qclass = 1   # IN
    question = qname + struct.pack("!HH", qtype, qclass)

    payload = header + question
    prefix = struct.pack("!H", len(payload))
    return prefix + payload


def _recv_exact(sock: socket.socket, length: int) -> bytes:
    """Read up to *length* bytes across fragmented TCP packets cleanly."""
    chunks: List[bytes] = []
    remaining = max(0, int(length))
    while remaining > 0:
        piece = sock.recv(min(remaining, 4096))
        if not piece:
            break
        chunks.append(piece)
        remaining -= len(piece)
    return b"".join(chunks)


def test_axfr_transfer(nameserver_ip: str, domain: str, timeout: float = 3.0) -> Dict[str, Any]:
    """Test TCP port 53 on nameserver for AXFR response safely."""
    timeout = validate_positive_timeout(timeout, label="Socket timeout")
    safe_ns = redact_ip_address(nameserver_ip)
    if not isinstance(nameserver_ip, str) or has_control_or_encoded_ctl(nameserver_ip) or _is_unconditionally_blocked_ip(nameserver_ip):
        return {
            "nameserver": safe_ns,
            "vulnerable": False,
            "records_received": 0,
            "error": "Blocked cloud metadata, control-char, or unspecified IP target.",
        }

    axfr_packet = build_dns_axfr_query(domain)
    vulnerable = False
    records_received = 0
    error_msg: Optional[str] = None

    try:
        with socket.create_connection((nameserver_ip, 53), timeout=timeout) as sock:
            sock.sendall(axfr_packet)
            raw_len = _recv_exact(sock, 2)
            if len(raw_len) == 2:
                resp_len = struct.unpack("!H", raw_len)[0]
                if 0 < resp_len <= 65535:
                    resp_data = _recv_exact(sock, resp_len)
                    if len(resp_data) >= 8:
                        flags = struct.unpack("!H", resp_data[2:4])[0]
                        rcode = flags & 0x000F
                        ancount = struct.unpack("!H", resp_data[6:8])[0]
                        # RCODE 0 = NoError, RCODE 5 = Refused
                        if rcode == 0 and ancount > 0:
                            vulnerable = True
                            records_received = ancount
    except Exception as exc:
        error_msg = redact_ips_in_text(str(exc))

    return {
        "nameserver": safe_ns,
        "vulnerable": vulnerable,
        "records_received": records_received,
        "error": error_msg,
    }


def _resolve_nameserver_ip(ns: str) -> str:
    """Resolve nameserver hostname via IPv4/IPv6 getaddrinfo, falling back cleanly."""
    clean = (ns or "").strip().strip("[]")
    try:
        infos = socket.getaddrinfo(clean, 53, type=socket.SOCK_STREAM)
        if infos:
            return str(infos[0][4][0])
    except OSError:
        pass
    return clean


def execute_dns_zone_transfer_checker(
    domain: str = "example.com",
    nameservers: Optional[List[str]] = None,
    timeout: float = 3.0,
) -> Dict[str, Any]:
    """Audit authoritative nameservers for DNS AXFR zone transfer vulnerabilities."""
    if not isinstance(domain, str):
        return {
            "status": "error",
            "domain": "[INVALID]",
            "nameservers_tested_count": 0,
            "vulnerable_count": 0,
            "axfr_open": False,
            "results": [],
            "error": "Invalid or non-string target domain supplied.",
        }
    clean_domain = domain.strip().lower()
    try:
        timeout = validate_positive_timeout(timeout, label="Socket timeout")
    except ValueError:
        return {
            "status": "error",
            "domain": redact_ips_in_text(clean_domain),
            "nameservers_tested_count": 0,
            "vulnerable_count": 0,
            "axfr_open": False,
            "results": [],
            "error": "Socket timeout must be a finite positive number.",
        }
    if has_control_or_encoded_ctl(domain) or not clean_domain.strip("."):
        return {
            "status": "error",
            "domain": redact_ips_in_text(clean_domain),
            "nameservers_tested_count": 0,
            "vulnerable_count": 0,
            "axfr_open": False,
            "results": [],
            "error": "Invalid or empty target domain supplied.",
        }

    try:
        build_dns_axfr_query(clean_domain)
    except ValueError as exc:
        return {
            "status": "error",
            "domain": redact_ips_in_text(clean_domain),
            "nameservers_tested_count": 0,
            "vulnerable_count": 0,
            "axfr_open": False,
            "results": [],
            "error": redact_ips_in_text(str(exc)),
        }

    if nameservers is not None and (
        isinstance(nameservers, (str, bytes)) or not isinstance(nameservers, (list, tuple, set))
    ):
        return {
            "status": "error",
            "domain": clean_domain,
            "nameservers_tested_count": 0,
            "vulnerable_count": 0,
            "axfr_open": False,
            "results": [],
            "error": "nameservers must be a sequence of hostname or IP strings.",
        }

    target_ns = nameservers or ["8.8.8.8", "1.1.1.1"]

    ns_results: List[Dict[str, Any]] = []
    vulnerable_count = 0

    for ns in target_ns:
        if not isinstance(ns, str) or has_control_or_encoded_ctl(ns) or any(tok in ns for tok in ("@", "/", "\\", "?", "#", ";")):
            ns_results.append({
                "nameserver": "[INVALID]",
                "nameserver_host": redact_ips_in_text(ns.strip()) if isinstance(ns, str) else "[INVALID]",
                "vulnerable": False,
                "records_received": 0,
                "error": "Nameserver contains forbidden control characters or invalid delimiters.",
            })
            continue
        norm_ns = ns.strip().strip("[]").lower().rstrip(".")
        if norm_ns in {"metadata.google.internal", "metadata.goog", "metadata.azure.internal", "metadata.tencentyun.com", "instance-data", "metadata"} or norm_ns.endswith((".local", ".internal", ".onion", ".localdomain", ".home.arpa", ".lan", ".arpa")):
            ns_results.append({
                "nameserver": "[BLOCKED]",
                "nameserver_host": redact_ips_in_text(ns.strip()),
                "vulnerable": False,
                "records_received": 0,
                "error": "Blocked cloud metadata or restricted nameserver host.",
            })
            continue
        blocked_addr: Optional[str] = None
        if _is_unconditionally_blocked_ip(norm_ns):
            blocked_addr = norm_ns
        else:
            try:
                for info in socket.getaddrinfo(norm_ns, 53, type=socket.SOCK_STREAM):
                    cand_ip = str(info[4][0])
                    if _is_unconditionally_blocked_ip(cand_ip):
                        blocked_addr = cand_ip
                        break
            except OSError:
                pass
        if blocked_addr is not None:
            res = {
                "nameserver": redact_ip_address(blocked_addr),
                "vulnerable": False,
                "records_received": 0,
                "error": "Blocked cloud metadata or unspecified IP target.",
            }
        else:
            ns_ip = _resolve_nameserver_ip(ns)
            if _is_unconditionally_blocked_ip(ns_ip):
                res = {
                    "nameserver": redact_ip_address(ns_ip),
                    "vulnerable": False,
                    "records_received": 0,
                    "error": "Blocked cloud metadata or unspecified IP target.",
                }
            else:
                res = test_axfr_transfer(ns_ip, clean_domain, timeout=timeout)
        res["nameserver_host"] = redact_ips_in_text(str(ns))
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
        return 0 if result["status"] == "success" else 1
    except Exception as exc:
        sys.stderr.write(f"Zone transfer checker error: {redact_ips_in_text(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
