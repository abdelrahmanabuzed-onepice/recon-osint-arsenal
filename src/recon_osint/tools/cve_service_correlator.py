"""CVE service correlator mapping banner versions to known vulnerability patterns."""

import argparse
import re
import sys
from typing import Any, Dict, List, Optional

# Curated reference signature database of historical high-impact CVEs
KNOWN_CVE_DATABASE = [
    {
        "service": "OpenSSH",
        "regex": r"OpenSSH[_-]([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
        "vulnerabilities": [
            {"cve": "CVE-2024-6387", "name": "regreSSHion", "affected": "< 9.8", "severity": "CRITICAL", "score": 8.1},
            {"cve": "CVE-2023-38408", "name": "PKCS#11 Forwarding RCE", "affected": "< 9.3p2", "severity": "CRITICAL", "score": 9.8},
            {"cve": "CVE-2018-15473", "name": "User Enumeration", "affected": "< 7.7", "severity": "MEDIUM", "score": 5.3},
        ],
    },
    {
        "service": "Apache",
        "regex": r"Apache/([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
        "vulnerabilities": [
            {"cve": "CVE-2021-41773", "name": "Path Traversal & RCE", "affected": "== 2.4.49", "severity": "CRITICAL", "score": 9.8},
            {"cve": "CVE-2021-42013", "name": "Path Traversal Bypass", "affected": "== 2.4.50", "severity": "CRITICAL", "score": 9.8},
        ],
    },
    {
        "service": "Nginx",
        "regex": r"nginx/([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
        "vulnerabilities": [
            {"cve": "CVE-2021-23017", "name": "Resolver 1-byte Memwrite", "affected": "< 1.20.1", "severity": "HIGH", "score": 7.7},
            {"cve": "CVE-2018-16843", "name": "HTTP/2 Memory Leak", "affected": "< 1.15.6", "severity": "MEDIUM", "score": 5.3},
        ],
    },
    {
        "service": "Exim",
        "regex": r"Exim ([0-9]+\.[0-9]+)",
        "vulnerabilities": [
            {"cve": "CVE-2020-28018", "name": "21Nails Executable Memory", "affected": "< 4.94.2", "severity": "CRITICAL", "score": 9.8},
        ],
    },
]


def execute_cve_service_correlator(
    banner: Optional[str] = None,
    service_name: Optional[str] = None,
    version: Optional[str] = None,
) -> Dict[str, Any]:
    """Correlate software service name or banner string against known CVE vulnerability patterns."""
    matched_service = None
    extracted_version = version
    matched_cves: List[Dict[str, Any]] = []

    target_text = banner or f"{service_name or ''} {version or ''}"

    for entry in KNOWN_CVE_DATABASE:
        svc = entry["service"]
        if service_name and service_name.lower() in svc.lower():
            matched_service = svc
            matched_cves.extend(entry["vulnerabilities"])
            break

        match = re.search(entry["regex"], target_text, re.IGNORECASE)
        if match:
            matched_service = svc
            extracted_version = match.group(1)
            matched_cves.extend(entry["vulnerabilities"])
            break

    if not matched_service and banner:
        # Fallback heuristic search
        for entry in KNOWN_CVE_DATABASE:
            if entry["service"].lower() in banner.lower():
                matched_service = entry["service"]
                matched_cves.extend(entry["vulnerabilities"])
                break

    return {
        "status": "success",
        "input_banner": banner,
        "matched_service": matched_service or "Unknown",
        "extracted_version": extracted_version,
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
        sys.stderr.write(f"CVE correlator error: {exc}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
