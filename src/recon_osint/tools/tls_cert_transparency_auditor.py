"""TLS certificate transparency auditor, validity inspector, and SAN extraction tool."""

from __future__ import annotations

import argparse
import datetime
import ipaddress
import logging
import os
import re
import socket
import ssl
import sys
from typing import Any, Dict, List, Optional

from recon_osint.tools._privacy import (
    has_control_or_encoded_ctl,
    is_local_ip,
    redact_ip_address,
    redact_ips_in_text,
    validate_positive_timeout,
)

logger = logging.getLogger(__name__)

_WEAK_TLS_VERSIONS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
_WEAK_TLS_CIPHER_RE = re.compile(
    r"(?:^|[-_])(?:EXP(?:ORT)?|ADH|AECDH|RC2|RC4|DES(?:[-_]CBC3)?|3DES|NULL|MD5)(?:$|[-_])",
    re.IGNORECASE,
)
_CLOUD_METADATA_HOSTS = {
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "metadata.tencentyun.com",
    "instance-data",
    "metadata",
}
_TLS_INTERCEPTION_SIGNATURES = (
    ("avast web/mail shield", "Avast Web/Mail Shield"),
    ("avg web/mail shield", "AVG Web/Mail Shield"),
    ("kaspersky", "Kaspersky Anti-Virus Personal Root"),
    ("bitdefender", "Bitdefender SSL Scan"),
    ("eset ssl", "ESET SSL Filter"),
    ("zscaler", "Zscaler Inspection Proxy"),
    ("netskope", "Netskope Proxy"),
    ("fortinet", "Fortinet SSL Inspection"),
    ("sophos", "Sophos SSL Inspection"),
    ("palo alto", "Palo Alto SSL Decryption"),
    ("do_not_trust_fiddlerroot", "Fiddler Root Proxy"),
    ("charles proxy", "Charles Proxy Root"),
    ("mitmproxy", "mitmproxy SSL Inspection"),
    ("burp suite", "PortSwigger Burp CA"),
)


def detect_tls_interception(issuer: Dict[str, str]) -> Optional[str]:
    """Identify local AV/corporate SSL inspection proxies from issuer metadata."""
    joined = " ".join(str(issuer.get(k) or "") for k in ("organizationName", "commonName", "organizationalUnitName")).lower()
    if not joined:
        return None
    for needle, vendor in _TLS_INTERCEPTION_SIGNATURES:
        if needle in joined:
            return vendor
    return None


def _resolve_verify_ssl(explicit: Optional[bool]) -> bool:
    """Resolve TLS verification posture with strict verified-by-default semantics."""
    if explicit is not None:
        return explicit
    env_flag = os.environ.get("RECON_TLS_VERIFY", "1").strip().lower()
    return env_flag not in {"0", "false", "no", "off"}


def _parse_cert_expiry(not_after: str) -> Dict[str, Any]:
    """Compute remaining validity days and expiry flags from OpenSSL GMT timestamps."""
    if not not_after:
        return {"days_until_expiry": None, "is_expired": None, "expiring_soon": False}
    try:
        expiry_dt = datetime.datetime.strptime(not_after.strip(), "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=datetime.timezone.utc
        )
        now_dt = datetime.datetime.now(datetime.timezone.utc)
        days = int((expiry_dt - now_dt).total_seconds() // 86400)
        return {
            "days_until_expiry": days,
            "is_expired": days < 0,
            "expiring_soon": 0 <= days <= 30,
        }
    except ValueError as exc:
        logger.warning(
            "Unable to parse certificate notAfter timestamp %s: %s",
            redact_ips_in_text(str(not_after)),
            redact_ips_in_text(str(exc)),
        )
        return {"days_until_expiry": None, "is_expired": None, "expiring_soon": False}


def _safe_target_display(hostname: str) -> str:
    """Mask raw public IPv4/IPv6 host inputs while preserving domain names."""
    clean = hostname.strip().lower()
    if not clean:
        return clean
    try:
        import ipaddress
        ipaddress.ip_address(clean)
        return redact_ip_address(clean)
    except ValueError:
        return clean


def execute_tls_cert_transparency_auditor(
    hostname: str = "example.com",
    port: int = 443,
    timeout: float = 3.0,
    verify_ssl: Optional[bool] = None,
) -> Dict[str, Any]:
    """Connect to TLS endpoint with verified TLS by default, inspect SANs, issuer, and expiry."""
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Port must be between 1 and 65535, got {port!r}")
    timeout = validate_positive_timeout(timeout, label="TLS timeout")
    if not isinstance(hostname, str) or has_control_or_encoded_ctl(hostname):
        raise ValueError("Target hostname contains forbidden control characters (CRLF/tab/NUL)")
    clean_host = hostname.strip().lower().rstrip(".")
    unbracketed = clean_host[1:-1] if clean_host.startswith("[") and clean_host.endswith("]") else clean_host
    if not unbracketed or any(ch.isspace() for ch in unbracketed) or any(tok in unbracketed for tok in ("@", "/", "\\", "?", "#", ";")):
        raise ValueError("Target hostname cannot be empty or contain whitespace/delimiters")
    if unbracketed in _CLOUD_METADATA_HOSTS or unbracketed.endswith((".local", ".internal", ".onion", ".localdomain", ".home.arpa", ".lan", ".arpa")):
        raise ValueError(f"Refusing cloud metadata or reserved host: {unbracketed!r}")
    ip_tok = unbracketed.split("%", 1)[0]
    addr = None
    try:
        addr = ipaddress.ip_address(ip_tok)
    except ValueError:
        try:
            addr = ipaddress.IPv4Address(socket.inet_aton(ip_tok))
        except OSError:
            addr = None
    if addr is not None:
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        if addr.is_link_local or addr.is_unspecified or addr.is_multicast or str(addr) in {"100.100.100.200", "168.63.129.16", "192.0.0.192", "fd00:ec2::254"}:
            raise ValueError(f"Refusing link-local/metadata/unspecified IP: {redact_ip_address(str(addr))}")
    else:
        try:
            for info in socket.getaddrinfo(unbracketed, port, type=socket.SOCK_STREAM):
                res_ip = str(info[4][0]).split("%", 1)[0]
                res_addr = ipaddress.ip_address(res_ip)
                if isinstance(res_addr, ipaddress.IPv6Address) and res_addr.ipv4_mapped is not None:
                    res_addr = res_addr.ipv4_mapped
                if res_addr.is_link_local or res_addr.is_unspecified or res_addr.is_multicast or str(res_addr) in {"100.100.100.200", "168.63.129.16", "192.0.0.192", "fd00:ec2::254"}:
                    raise ValueError(f"Hostname resolved to blocked metadata/unspecified IP: {redact_ip_address(str(res_addr))}")
        except OSError:
            pass
    clean_host = unbracketed
    sni_host = clean_host.split("%", 1)[0]
    use_verify = _resolve_verify_ssl(verify_ssl)

    ctx = ssl.create_default_context()
    if not use_verify:
        logger.warning("RECON_TLS_VERIFY/verify_ssl disabled certificate verification for TLS audit")
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    live_captured = False
    tls_verified = False
    error_message: Optional[str] = None
    cert_info: Dict[str, Any] = {}

    try:
        with socket.create_connection((clean_host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni_host) as ssock:
                live_captured = True
                tls_verified = bool(use_verify and ctx.verify_mode == ssl.CERT_REQUIRED)
                peer_dict = ssock.getpeercert() or {}

                sans = [redact_ips_in_text(str(entry[1])) for entry in peer_dict.get("subjectAltName", []) if len(entry) > 1]
                issuer_dict: Dict[str, str] = {}
                for group in peer_dict.get("issuer", []):
                    for item in group:
                        if isinstance(item, tuple) and len(item) == 2:
                            issuer_dict[item[0]] = item[1]

                cert_info = {
                    "subject": peer_dict.get("subject"),
                    "issuer": issuer_dict,
                    "san_list": sans,
                    "valid_from": peer_dict.get("notBefore", ""),
                    "valid_until": peer_dict.get("notAfter", ""),
                    "cipher": ssock.cipher(),
                    "tls_version": ssock.version(),
                }
    except ssl.SSLError as exc:
        error_message = redact_ips_in_text(f"TLS handshake/verification failed: {exc}")
        logger.warning("TLS audit failed for target: %s", error_message)
    except (OSError, socket.error, ValueError) as exc:
        error_message = redact_ips_in_text(f"TLS endpoint unreachable: {exc}")
        logger.warning("TLS audit connection error: %s", error_message)

    expiry_meta = _parse_cert_expiry(cert_info.get("valid_until", ""))
    tls_version = cert_info.get("tls_version")
    sans = cert_info.get("san_list", [])
    wildcard_sans = [s for s in sans if s.startswith("*.")]

    warnings: List[str] = []
    if tls_version in _WEAK_TLS_VERSIONS:
        warnings.append(f"Deprecated TLS protocol negotiated: {tls_version}")
    if expiry_meta["is_expired"] is True:
        warnings.append("Certificate is expired")
    elif expiry_meta["expiring_soon"]:
        warnings.append(f"Certificate expires in {expiry_meta['days_until_expiry']} day(s)")
    if error_message:
        warnings.append(error_message)

    issuer_map = cert_info.get("issuer", {})
    interception_vendor = detect_tls_interception(issuer_map)
    if interception_vendor:
        warnings.append(f"TLS inspection proxy detected ({interception_vendor})")

    cipher_tuple = cert_info.get("cipher")
    cipher_suite = cipher_tuple[0] if isinstance(cipher_tuple, (tuple, list)) and cipher_tuple else None
    weak_cipher = bool(cipher_suite and _WEAK_TLS_CIPHER_RE.search(str(cipher_suite)))
    if weak_cipher:
        warnings.append(f"Weak TLS cipher suite negotiated: {cipher_suite}")

    return {
        "status": "success",
        "target_host": _safe_target_display(clean_host),
        "port": port,
        "live_tls_captured": live_captured,
        "tls_verified": tls_verified,
        "tls_version": tls_version,
        "cipher_suite": cipher_suite,
        "weak_cipher": weak_cipher,
        "tls_interception_detected": interception_vendor is not None,
        "tls_interception_vendor": interception_vendor,
        "issuer": issuer_map,
        "san_count": len(sans),
        "subject_alt_names": sans,
        "wildcard_san_count": len(wildcard_sans),
        "valid_until": cert_info.get("valid_until"),
        "days_until_expiry": expiry_meta["days_until_expiry"],
        "is_expired": expiry_meta["is_expired"],
        "expiring_soon": expiry_meta["expiring_soon"],
        "warnings": warnings,
        "error": error_message,
    }


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for TLS certificate auditor."""
    parser = argparse.ArgumentParser(
        description="TLS certificate transparency auditor, validity inspector, and SAN extraction tool."
    )
    parser.add_argument("--host", "-H", default="example.com", help="Target hostname to inspect (default: example.com)")
    parser.add_argument("--port", "-p", type=int, default=443, help="TLS port number (default: 443)")
    parser.add_argument("--timeout", "-t", type=float, default=3.0, help="Socket timeout in seconds")
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Allow unverified TLS inspection (for diagnostics only; suppresses certificate chain)",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for TLS certificate auditor."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_tls_cert_transparency_auditor(
            hostname=args.host,
            port=args.port,
            timeout=args.timeout,
            verify_ssl=False if args.insecure else None,
        )
        print(
            f"Host: {result['target_host']}:{result['port']} "
            f"(Protocol: {result['tls_version'] or 'N/A'}, Verified: {result['tls_verified']})"
        )
        print(f"Issuer: {result['issuer'].get('organizationName', 'Unavailable')}")
        print(f"SAN Count: {result['san_count']} | Valid Until: {result['valid_until'] or 'Unavailable'}")
        for warn in result["warnings"]:
            print(f"  [WARN] {warn}")
        return 0
    except Exception as exc:
        sys.stderr.write(f"TLS auditor error: {redact_ips_in_text(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
