"""HTTP security header auditor and security posture scoring engine."""

from __future__ import annotations

import argparse
import ipaddress
import logging
import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

from recon_osint.tools._privacy import is_local_ip, redact_ips_in_text

logger = logging.getLogger(__name__)

SECURITY_HEADER_SPEC = {
    "strict-transport-security": {
        "name": "Strict-Transport-Security (HSTS)",
        "score_weight": 25,
        "recommendation": "Enforce HTTPS communication and mitigate man-in-the-middle attacks.",
    },
    "content-security-policy": {
        "name": "Content-Security-Policy (CSP)",
        "score_weight": 25,
        "recommendation": "Restrict authorized script, style, and media sources to prevent XSS.",
    },
    "x-frame-options": {
        "name": "X-Frame-Options",
        "score_weight": 15,
        "recommendation": "Prevent clickjacking by restricting framing to DENY or SAMEORIGIN.",
    },
    "x-content-type-options": {
        "name": "X-Content-Type-Options",
        "score_weight": 15,
        "recommendation": "Set to nosniff to stop browsers from MIME-type sniffing.",
    },
    "referrer-policy": {
        "name": "Referrer-Policy",
        "score_weight": 10,
        "recommendation": "Restrict URI leakages in referrer headers (e.g. strict-origin-when-cross-origin).",
    },
    "permissions-policy": {
        "name": "Permissions-Policy",
        "score_weight": 10,
        "recommendation": "Disable unused browser APIs (geolocation, camera, microphone).",
    },
}


def _evaluate_header_weaknesses(normalized: Dict[str, str]) -> List[Dict[str, Any]]:
    """Audit header directive quality for weak/insecure configurations."""
    weaknesses: List[Dict[str, Any]] = []

    hsts = normalized.get("strict-transport-security", "")
    if hsts:
        m_age = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
        if not m_age or int(m_age.group(1)) < 31536000:
            weaknesses.append({
                "header": "Strict-Transport-Security (HSTS)",
                "issue": "HSTS max-age is missing or below 1 year (31536000s).",
                "penalty": 10,
            })

    csp = normalized.get("content-security-policy", "")
    if csp:
        csp_low = csp.lower()
        if "'unsafe-inline'" in csp_low or "'unsafe-eval'" in csp_low:
            weaknesses.append({
                "header": "Content-Security-Policy (CSP)",
                "issue": "CSP permits 'unsafe-inline' or 'unsafe-eval', weakening XSS defense.",
                "penalty": 10,
            })
        elif re.search(r"(?:^|;)\s*(?:default-src|script-src)(?:\s+[^;]*?)?\s+\*(?:\s|;|$)", csp_low):
            weaknesses.append({
                "header": "Content-Security-Policy (CSP)",
                "issue": "CSP uses wildcard '*' source in default-src or script-src.",
                "penalty": 10,
            })

    xcto = normalized.get("x-content-type-options", "").strip().lower()
    if xcto and xcto != "nosniff":
        weaknesses.append({
            "header": "X-Content-Type-Options",
            "issue": f"Expected 'nosniff' directive, found '{xcto}'.",
            "penalty": 10,
        })

    ref_policy = normalized.get("referrer-policy", "").strip().lower()
    if ref_policy == "unsafe-url":
        weaknesses.append({
            "header": "Referrer-Policy",
            "issue": "Referrer-Policy uses 'unsafe-url', leaking full URLs cross-origin.",
            "penalty": 5,
        })

    acao = normalized.get("access-control-allow-origin", "").strip()
    acac = normalized.get("access-control-allow-credentials", "").strip().lower()
    if acao == "*" and acac == "true":
        weaknesses.append({
            "header": "CORS Policy",
            "issue": "Wildcard Access-Control-Allow-Origin paired with Allow-Credentials=true.",
            "penalty": 15,
        })

    return weaknesses


def audit_headers_dictionary(headers_dict: Dict[str, str]) -> Dict[str, Any]:
    """Score headers and evaluate both presence and directive strength of defense headers."""
    normalized = {k.lower(): v for k, v in headers_dict.items()}
    total_score = 0
    present_headers: List[Dict[str, Any]] = []
    missing_headers: List[Dict[str, Any]] = []

    for header_key, spec in SECURITY_HEADER_SPEC.items():
        if header_key in normalized:
            val = normalized[header_key]
            total_score += spec["score_weight"]
            present_headers.append({
                "header": spec["name"],
                "value": val,
                "weight": spec["score_weight"],
            })
        else:
            missing_headers.append({
                "header": spec["name"],
                "weight": spec["score_weight"],
                "recommendation": spec["recommendation"],
            })

    weaknesses = _evaluate_header_weaknesses(normalized)
    penalty = sum(w["penalty"] for w in weaknesses)
    total_score = max(0, total_score - penalty)

    if total_score >= 85:
        grade = "A"
    elif total_score >= 70:
        grade = "B"
    elif total_score >= 50:
        grade = "C"
    elif total_score >= 30:
        grade = "D"
    else:
        grade = "F"

    return {
        "score": total_score,
        "grade": grade,
        "present_headers": present_headers,
        "missing_headers": missing_headers,
        "weaknesses": weaknesses,
    }


_CLOUD_METADATA_HOSTS = {"metadata.google.internal", "metadata.goog", "instance-data"}
_IMDS_V4_NET = ipaddress.ip_network("169.254.0.0/16")
_IMDS_EC2_V6 = ipaddress.ip_address("fd00:ec2::254")
_ORIG_URLOPEN = urllib.request.urlopen


def _is_unconditionally_blocked_ip(ip_str: str) -> bool:
    """Return True for cloud IMDS link-local, EC2 IPv6 metadata, or unspecified addresses."""
    clean = (ip_str or "").strip().strip("[]").split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return False
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    if addr.is_unspecified:
        return True
    if isinstance(addr, ipaddress.IPv4Address):
        return addr in _IMDS_V4_NET
    return addr == _IMDS_EC2_V6 or addr.is_link_local


def _validate_external_target_url(target_url: str, *, allow_internal: bool = False) -> Optional[str]:
    """Reject CR/LF/NUL, non-HTTP(S) schemes, cloud metadata/unspecified targets, and internal SSRF."""
    low_raw = (target_url or "").lower()
    if any(ch in (target_url or "") for ch in ("\r", "\n", "\x00")) or "%0d" in low_raw or "%0a" in low_raw or "%00" in low_raw:
        return "Target URL must not contain CR/LF/NUL control characters."
    try:
        parsed = urllib.parse.urlsplit(target_url.strip())
    except ValueError:
        return "Malformed URL rejected."
    if parsed.scheme.lower() not in ("http", "https"):
        return f"Unsupported URL scheme '{parsed.scheme}' blocked; only http/https allowed."
    hostname = (parsed.hostname or "").strip().rstrip(".").lower()
    if not hostname:
        return "Missing target hostname."
    if hostname in _CLOUD_METADATA_HOSTS or hostname.endswith(".internal"):
        return f"Cloud metadata or internal hostname '{hostname}' blocked by SSRF guard."
    if _is_unconditionally_blocked_ip(hostname):
        return f"Link-local metadata or unspecified IP target '{hostname}' blocked by SSRF guard."
    resolved_ips: List[str] = []
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        try:
            infos = socket.getaddrinfo(hostname, parsed.port or 443, type=socket.SOCK_STREAM)
        except OSError:
            infos = []
        for info in infos:
            resolved_ip = info[4][0]
            if _is_unconditionally_blocked_ip(resolved_ip):
                return f"Hostname resolved to blocked metadata/unspecified address '{redact_ips_in_text(resolved_ip)}'; blocked by SSRF guard."
            resolved_ips.append(resolved_ip)
    if allow_internal:
        return None
    if hostname == "localhost" or hostname.endswith((".local", ".localdomain", ".onion", ".home.arpa", ".lan", ".arpa")):
        return f"Internal or reserved hostname '{hostname}' blocked by SSRF guard."
    if is_local_ip(hostname):
        return f"Internal or loopback IP target '{hostname}' blocked by SSRF guard."
    for resolved_ip in resolved_ips:
        if is_local_ip(resolved_ip):
            return f"Hostname resolved to internal address '{resolved_ip}'; blocked by SSRF guard."
    return None


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validate every HTTP redirect hop against SSRF rules before following."""

    def __init__(self, *, allow_internal: bool = False) -> None:
        self.allow_internal = allow_internal

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        ssrf_reason = _validate_external_target_url(newurl, allow_internal=self.allow_internal)
        if ssrf_reason:
            raise urllib.error.URLError(f"Redirect blocked by SSRF guard: {ssrf_reason}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def execute_http_security_header_auditor(
    url: str = "https://example.com",
    custom_headers: Optional[Dict[str, str]] = None,
    timeout: float = 5.0,
    verify_ssl: Optional[bool] = None,
    allow_internal: bool = False,
) -> Dict[str, Any]:
    """Retrieve HTTP headers from URL with verified TLS or analyze custom headers dictionary."""
    if custom_headers is not None:
        analysis = audit_headers_dictionary(custom_headers)
        return {
            "status": "success",
            "target": "custom_headers",
            "status_code": 200,
            "live_headers_captured": True,
            **analysis,
        }

    raw_input = url.strip()
    target_url = raw_input if "://" in raw_input else f"https://{raw_input}"
    ssrf_reason = _validate_external_target_url(target_url, allow_internal=allow_internal)
    if ssrf_reason:
        return {
            "status": "blocked",
            "target": redact_ips_in_text(target_url),
            "status_code": 0,
            "live_headers_captured": False,
            "error": redact_ips_in_text(ssrf_reason),
            **audit_headers_dictionary({}),
        }

    use_verify = (
        verify_ssl
        if verify_ssl is not None
        else os.environ.get("RECON_TLS_VERIFY", "1").strip().lower() not in {"0", "false", "no", "off"}
    )
    ssl_ctx = ssl.create_default_context()
    if not use_verify:
        logger.warning("RECON_TLS_VERIFY/verify_ssl disabled TLS certificate checks for HTTP header audit")
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

    live_captured = False
    error_message: Optional[str] = None
    headers: Dict[str, str] = {}
    status_code = 0

    try:
        req = urllib.request.Request(
            target_url,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ReconOSINT/1.0"},
        )
        if urllib.request.urlopen is _ORIG_URLOPEN:
            opener = urllib.request.build_opener(
                _SafeRedirectHandler(allow_internal=allow_internal),
                urllib.request.HTTPSHandler(context=ssl_ctx),
            )
            cm = opener.open(req, timeout=timeout)
        else:
            cm = urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx)
        with cm as response:
            headers = dict(response.info().items())
            status_code = response.getcode()
            live_captured = True
    except urllib.error.HTTPError as exc:
        headers = dict(exc.headers.items()) if exc.headers else {}
        status_code = exc.code
        live_captured = True
    except (urllib.error.URLError, OSError, ssl.SSLError, ValueError) as exc:
        error_message = redact_ips_in_text(f"HTTP header inspection failed: {exc}")
        logger.warning("%s", error_message)

    analysis = audit_headers_dictionary(headers)
    return {
        "status": "success" if live_captured else "error",
        "target": redact_ips_in_text(target_url),
        "status_code": status_code,
        "live_headers_captured": live_captured,
        "error": error_message,
        **analysis,
    }


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for header auditor."""
    parser = argparse.ArgumentParser(
        description="HTTP security header auditor and posture scoring engine."
    )
    parser.add_argument("--url", "-u", default="https://example.com", help="Target URL to inspect (default: https://example.com)")
    parser.add_argument("--timeout", "-t", type=float, default=5.0, help="Connection timeout in seconds")
    parser.add_argument("--allow-internal", action="store_true", help="Allow loopback/private network targets")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for header auditor."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_http_security_header_auditor(
            url=args.url,
            timeout=args.timeout,
            allow_internal=args.allow_internal,
        )
        print(f"Target: {result['target']} (Status: {result['status_code']})")
        print(f"Security Posture Score: {result['score']}/100 [Grade: {result['grade']}]")
        print(f"Configured Headers: {len(result['present_headers'])}")
        print(f"Missing Critical Headers: {len(result['missing_headers'])}")
        for weak in result.get("weaknesses", []):
            print(f"  [WEAK] {weak['header']}: {weak['issue']}")
        return 0
    except Exception as exc:
        sys.stderr.write(f"Header auditor error: {exc}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
