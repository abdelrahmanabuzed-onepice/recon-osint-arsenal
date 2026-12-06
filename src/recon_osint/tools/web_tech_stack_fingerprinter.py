"""Web technology stack fingerprinter for frameworks, web servers, and CMS identification."""

from __future__ import annotations

import argparse
import logging
import os
import re
import ssl
import sys
import urllib.request
from typing import Any, Dict, List, Optional

from recon_osint.tools._privacy import redact_ips_in_text
from recon_osint.tools.http_security_header_auditor import (
    _SafeRedirectHandler,
    _validate_external_target_url,
)

logger = logging.getLogger(__name__)
_ORIG_URLOPEN = urllib.request.urlopen

FINGERPRINT_RULES = [
    {"name": "WordPress", "type": "CMS", "html": [r"/wp-content/", r"/wp-includes/", r'name="generator" content="WordPress']},
    {"name": "Django", "type": "Framework", "headers": {"Set-Cookie": r"csrftoken="}},
    {"name": "Laravel", "type": "Framework", "headers": {"Set-Cookie": r"laravel_session="}},
    {"name": "React", "type": "Frontend", "html": [r"data-reactroot", r"react-dom"]},
    {"name": "Vue.js", "type": "Frontend", "html": [r"data-v-[a-f0-9]+", r"v-cloak"]},
    {"name": "Nginx", "type": "Server", "headers": {"Server": r"nginx"}},
    {"name": "Apache", "type": "Server", "headers": {"Server": r"Apache"}},
    {"name": "Cloudflare", "type": "CDN", "headers": {"Server": r"cloudflare", "cf-ray": r".*"}},
    {"name": "FastAPI", "type": "Framework", "html": [r"Swagger UI", r"Redoc"], "headers": {"server": r"uvicorn"}},
]


def fingerprint_components(headers: Dict[str, str], html_content: str) -> List[Dict[str, str]]:
    """Evaluate HTTP headers and HTML markup against fingerprint signature database."""
    detected: List[Dict[str, str]] = []
    norm_headers = {k.lower(): v for k, v in headers.items()}

    for rule in FINGERPRINT_RULES:
        matched = False
        # Check header rules (header must be present before regex evaluation)
        if "headers" in rule:
            for hk, pattern in rule["headers"].items():
                hk_lower = hk.lower()
                if hk_lower not in norm_headers:
                    continue
                val = norm_headers[hk_lower]
                if re.search(pattern, val, re.IGNORECASE):
                    matched = True
                    break

        # Check HTML rules
        if not matched and "html" in rule and html_content:
            for pattern in rule["html"]:
                if re.search(pattern, html_content, re.IGNORECASE):
                    matched = True
                    break

        if matched:
            detected.append({"name": rule["name"], "type": rule["type"]})

    return detected


def execute_web_tech_stack_fingerprinter(
    url: Optional[str] = None,
    raw_html: Optional[str] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 4.0,
    verify_ssl: Optional[bool] = None,
    allow_internal: bool = False,
) -> Dict[str, Any]:
    """Fingerprint web technology stack components with SSRF/redirect guards and privacy scrubbing."""
    resp_headers = headers or {}
    resp_body = raw_html or ""
    fetch_error: Optional[str] = None
    safe_url = redact_ips_in_text(url) if url else url

    if url and not raw_html and not headers:
        raw_input = url.strip()
        target_url = raw_input if "://" in raw_input else f"https://{raw_input}"
        ssrf_reason = _validate_external_target_url(target_url, allow_internal=allow_internal)
        if ssrf_reason:
            return {
                "status": "blocked",
                "url": redact_ips_in_text(target_url),
                "technologies_found_count": 0,
                "technologies": [],
                "server_banner": None,
                "error": redact_ips_in_text(ssrf_reason),
            }

        use_verify = (
            verify_ssl
            if verify_ssl is not None
            else os.environ.get("RECON_TLS_VERIFY", "1").strip().lower() not in {"0", "false", "no", "off"}
        )
        ssl_ctx = ssl.create_default_context()
        if not use_verify:
            logger.warning("RECON_TLS_VERIFY/verify_ssl disabled TLS checks for tech stack fingerprinting")
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE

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
                resp_headers = dict(response.info().items())
                raw_bytes = response.read(65536)
                resp_body = raw_bytes.decode("utf-8", errors="replace")
        except Exception as exc:
            fetch_error = redact_ips_in_text(str(exc))

    detected_technologies = fingerprint_components(resp_headers, resp_body)
    raw_banner = resp_headers.get("Server") or resp_headers.get("server")

    result: Dict[str, Any] = {
        "status": "error" if fetch_error else "success",
        "url": safe_url,
        "technologies_found_count": len(detected_technologies),
        "technologies": detected_technologies,
        "server_banner": redact_ips_in_text(raw_banner) if raw_banner else raw_banner,
    }
    if fetch_error:
        result["error"] = fetch_error
    return result


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for tech stack fingerprinter."""
    parser = argparse.ArgumentParser(
        description="Web technology stack fingerprinter for frameworks, web servers, and CMS."
    )
    parser.add_argument("--url", "-u", default="https://example.com", help="Target URL to fingerprint (default: https://example.com)")
    parser.add_argument("--timeout", "-t", type=float, default=4.0, help="Connection timeout in seconds")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for tech stack fingerprinter."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_web_tech_stack_fingerprinter(
            url=args.url,
            timeout=args.timeout,
        )
        print(f"URL: {result['url'] or 'Direct Payload'} | Server: {result['server_banner']}")
        print(f"Identified Technologies: {result['technologies_found_count']}")
        for tech in result["technologies"]:
            print(f"  - [{tech['type']}] {tech['name']}")
        return 0
    except Exception as exc:
        sys.stderr.write(f"Fingerprinter error: {exc}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
