"""CVE service correlator mapping banner versions to known vulnerability patterns."""

from __future__ import annotations

import argparse
import re
import sys
from typing import Any, Dict, List, Optional, Tuple

from recon_osint.tools._privacy import redact_ips_in_text

# Curated reference signature database of historical high-impact CVEs
KNOWN_CVE_DATABASE = [
    {
        "service": "OpenSSH",
        "regex": r"OpenSSH[_\s/-]([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:p[0-9]+)?)",
        "vulnerabilities": [
            {"cve": "CVE-2024-6387", "name": "regreSSHion", "affected": "< 9.8", "severity": "CRITICAL", "score": 8.1},
            {"cve": "CVE-2023-38408", "name": "PKCS#11 Forwarding RCE", "affected": "< 9.3p2", "severity": "CRITICAL", "score": 9.8},
            {"cve": "CVE-2018-15473", "name": "User Enumeration", "affected": "< 7.7", "severity": "MEDIUM", "score": 5.3},
        ],
    },
    {
        "service": "Apache",
        "regex": r"Apache(?:/|\s+)([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
        "vulnerabilities": [
            {"cve": "CVE-2021-41773", "name": "Path Traversal & RCE", "affected": "== 2.4.49", "severity": "CRITICAL", "score": 9.8},
            {"cve": "CVE-2021-42013", "name": "Path Traversal Bypass", "affected": "== 2.4.50", "severity": "CRITICAL", "score": 9.8},
        ],
    },
    {
        "service": "Nginx",
        "regex": r"nginx(?:/|\s+)([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
        "vulnerabilities": [
            {"cve": "CVE-2021-23017", "name": "Resolver 1-byte Memwrite", "affected": "< 1.20.1", "severity": "HIGH", "score": 7.7},
            {"cve": "CVE-2018-16843", "name": "HTTP/2 Memory Leak", "affected": "< 1.15.6", "severity": "MEDIUM", "score": 5.3},
        ],
    },
    {
        "service": "Exim",
        "regex": r"Exim(?:/|\s+)([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
        "vulnerabilities": [
            {"cve": "CVE-2020-28018", "name": "21Nails Executable Memory", "affected": "< 4.94.2", "severity": "CRITICAL", "score": 9.8},
        ],
    },
]

_AFFECTED_RE = re.compile(r"^\s*(==|<=|>=|<|>)\s*([0-9][0-9A-Za-z._-]*)\s*$")


def _parse_version_tuple(ver_str: str) -> Tuple[int, ...]:
    """Convert version tokens like '9.3p2' or '2.4.49' into comparable integer tuples."""
    nums = [int(part) for part in re.findall(r"\d+", ver_str or "")]
    return tuple(nums)


def _version_matches_affected(detected_version: str, affected_expr: str) -> bool:
    """Evaluate whether *detected_version* strictly satisfies an affected version constraint."""
    m = _AFFECTED_RE.match(affected_expr or "")
    if not m:
        return False
    op, constraint_ver = m.group(1), m.group(2)
    det_tup = _parse_version_tuple(detected_version)
    con_tup = _parse_version_tuple(constraint_ver)
    if not det_tup or not con_tup:
        return False

    width = max(len(det_tup), len(con_tup))
    a = det_tup + (0,) * (width - len(det_tup))
    b = con_tup + (0,) * (width - len(con_tup))

    if op == "==":
        return a == b
    if op == "<":
        return a < b
    if op == "<=":
        return a <= b
    if op == ">":
        return a > b
    if op == ">=":
        return a >= b
    return False


def execute_cve_service_correlator(
    banner: Optional[str] = None,
    service_name: Optional[str] = None,
    version: Optional[str] = None,
) -> Dict[str, Any]:
    """Correlate explicit software banner versions against CVE constraints without version-blind FPs."""
    if banner is not None and not isinstance(banner, str):
        raise ValueError("banner must be a string.")
    if service_name is not None and not isinstance(service_name, str):
        raise ValueError("service_name must be a string.")
    if version is not None and not isinstance(version, str):
        raise ValueError("version must be a string.")

    matched_entry: Optional[Dict[str, Any]] = None
    matched_service: Optional[str] = None
    extracted_version: Optional[str] = version.strip() if version and version.strip() else None
    clean_svc_arg = service_name.strip().lower() if service_name and service_name.strip() else None

    target_text = banner or f"{service_name or ''} {version or ''}"

    for entry in KNOWN_CVE_DATABASE:
        svc = entry["service"]
        if clean_svc_arg and (
            clean_svc_arg == svc.lower()
            or (len(clean_svc_arg) >= 3 and clean_svc_arg in svc.lower())
        ):
            matched_entry = entry
            matched_service = svc
            if not extracted_version:
                match = re.search(entry["regex"], target_text, re.IGNORECASE)
                if match:
                    extracted_version = match.group(1)
            break

        match = re.search(entry["regex"], target_text, re.IGNORECASE)
        if match:
            matched_entry = entry
            matched_service = svc
            extracted_version = match.group(1)
            break

    if not matched_service and banner:
        for entry in KNOWN_CVE_DATABASE:
            if entry["service"].lower() in banner.lower():
                matched_entry = entry
                matched_service = entry["service"]
                break

    matched_cves: List[Dict[str, Any]] = []
    correlation_note: Optional[str] = None
    if matched_entry is not None:
        if extracted_version:
            matched_cves = [
                vuln
                for vuln in matched_entry["vulnerabilities"]
                if _version_matches_affected(extracted_version, vuln.get("affected", ""))
            ]
        else:
            correlation_note = (
                "Service identified without an explicit version token; skipped version-blind CVE matching to prevent false positives."
            )

    return {
        "status": "success",
        "input_banner": redact_ips_in_text(banner) if banner else None,
        "matched_service": matched_service or "Unknown",
        "extracted_version": extracted_version,
        "version_verified": bool(extracted_version),
        "note": correlation_note,
        "vulnerabilities_matched_count": len(matched_cves),
        "vulnerabilities": matched_cves,
    }


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for CVE service correlator."""
    parser = argparse.ArgumentParser(
        description="CVE service correlator mapping banner versions to known vulnerability patterns."
    )
    parser.add_argument("--banner", "-b", help="Raw service banner string (e.g. 'SSH-2.0-OpenSSH_8.2p1')")
    parser.add_argument("--service", "-s", help="Software service name (e.g. OpenSSH, Apache, Nginx)")
    parser.add_argument("--version", "-v", help="Software version string (e.g. 2.4.49)")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for CVE service correlator."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.banner and not args.service:
        args.banner = "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5"

    try:
        result = execute_cve_service_correlator(
            banner=args.banner,
            service_name=args.service,
            version=args.version,
        )
        print(f"Service: {result['matched_service']} (Version: {result['extracted_version'] or 'N/A'})")
        print(f"Correlated Vulnerabilities: {result['vulnerabilities_matched_count']}")
        for v in result["vulnerabilities"]:
            print(f"  - [{v['severity']} {v['score']}] {v['cve']}: {v['name']} (Affects: {v['affected']})")
        return 0
    except Exception as exc:
        sys.stderr.write(f"CVE correlator error: {redact_ips_in_text(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
