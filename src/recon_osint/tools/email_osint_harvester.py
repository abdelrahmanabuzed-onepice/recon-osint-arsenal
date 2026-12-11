"""Email OSINT harvester for domain mentions, contact addresses, and corporate mailbox discovery."""

from __future__ import annotations

import argparse
import logging
import os
import re
import ssl
import sys
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Set

from recon_osint.tools._privacy import (
    has_control_or_encoded_ctl,
    redact_ips_in_text,
    validate_positive_timeout,
)
from recon_osint.tools.http_security_header_auditor import (
    _SafeRedirectHandler,
    _validate_external_target_url,
)

logger = logging.getLogger(__name__)

EMAIL_REGEX = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")
_ORIG_URLOPEN = urllib.request.urlopen


def extract_emails_from_text(text: str, filter_domain: Optional[str] = None) -> List[str]:
    """Extract and deduplicate valid email addresses matching domain criteria."""
    if not isinstance(text, str) or not text:
        return []
    if filter_domain is not None and (not isinstance(filter_domain, str) or has_control_or_encoded_ctl(filter_domain)):
        raise ValueError("filter_domain must be a clean domain string without control characters.")
    matches = EMAIL_REGEX.findall(text)
    clean_set: Set[str] = set()

    # Asset extensions and package version false positives (e.g. react@18.2.0) to discard
    ignored_extensions = (
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".webp",
        ".avif",
        ".ico",
        ".woff",
        ".woff2",
        ".css",
        ".js",
        ".map",
    )

    norm_filter = filter_domain.strip().rstrip(".").lower() if filter_domain is not None else ""
    for raw in matches:
        clean = raw.strip().lower().rstrip(".")
        if any(clean.endswith(ext) for ext in ignored_extensions):
            continue
        domain_part = clean.rsplit("@", 1)[-1]
        tld = domain_part.rsplit(".", 1)[-1] if "." in domain_part else ""
        if len(tld) < 2 or (not tld.isalpha() and not (tld.startswith("xn--") and len(tld) > 4)):
            continue
        if norm_filter:
            if clean.endswith(f"@{norm_filter}") or clean.endswith(f".{norm_filter}"):
                clean_set.add(clean)
        else:
            clean_set.add(clean)

    return sorted(list(clean_set))


def execute_email_osint_harvester(
    target_domain: Optional[str] = None,
    url: Optional[str] = None,
    raw_html: Optional[str] = None,
    timeout: float = 4.0,
    verify_ssl: Optional[bool] = None,
    allow_internal: bool = False,
) -> Dict[str, Any]:
    """Harvest email addresses from targeted web endpoints (SSRF-guarded) or supplied markup."""
    content_text = raw_html if isinstance(raw_html, str) else ""
    safe_url = redact_ips_in_text(url.strip()) if isinstance(url, str) and url else None

    if url is not None and not raw_html:
        if not isinstance(url, str) or has_control_or_encoded_ctl(url):
            return {
                "status": "blocked",
                "target_domain": target_domain,
                "url": redact_ips_in_text(url.strip()) if isinstance(url, str) else "[INVALID]",
                "emails_found_count": 0,
                "emails": [],
                "error": "Target URL must not contain control characters (CRLF/tab/NUL).",
            }
        try:
            timeout = validate_positive_timeout(timeout, label="HTTP timeout")
        except ValueError as exc:
            return {
                "status": "error",
                "target_domain": target_domain,
                "url": safe_url,
                "emails_found_count": 0,
                "emails": [],
                "error": str(exc),
            }
        raw_input = url.strip()
        target_url = raw_input if "://" in raw_input else f"https://{raw_input}"
        safe_url = redact_ips_in_text(target_url)
        ssrf_reason = _validate_external_target_url(target_url, allow_internal=allow_internal)
        if ssrf_reason:
            return {
                "status": "blocked",
                "target_domain": target_domain,
                "url": safe_url,
                "emails_found_count": 0,
                "emails": [],
                "error": redact_ips_in_text(ssrf_reason),
            }

        use_verify = (
            verify_ssl
            if verify_ssl is not None
            else os.environ.get("RECON_TLS_VERIFY", "1").strip().lower() not in {"0", "false", "no", "off"}
        )
        ssl_ctx = ssl.create_default_context()
        if not use_verify:
            logger.warning("RECON_TLS_VERIFY/verify_ssl disabled TLS verification for email harvester")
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
                content_text = response.read(262144).decode("utf-8", errors="replace")
        except (urllib.error.URLError, OSError, ssl.SSLError, ValueError) as exc:
            err_msg = redact_ips_in_text(f"HTTP fetch failed for {safe_url}: {exc}")
            logger.warning("%s", err_msg)
            return {
                "status": "error",
                "target_domain": target_domain,
                "url": safe_url,
                "emails_found_count": 0,
                "emails": [],
                "error": err_msg,
            }

    discovered_emails = extract_emails_from_text(content_text, filter_domain=target_domain)

    return {
        "status": "success",
        "target_domain": target_domain,
        "url": safe_url,
        "emails_found_count": len(discovered_emails),
        "emails": discovered_emails,
    }


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for email harvester."""
    parser = argparse.ArgumentParser(
        description="Email OSINT harvester for domain mentions and contact mailbox discovery."
    )
    parser.add_argument("--domain", "-d", help="Filter discovered emails to target domain (e.g. example.com)")
    parser.add_argument("--url", "-u", default="https://example.com", help="Target URL to scrape (default: https://example.com)")
    parser.add_argument("--timeout", "-t", type=float, default=4.0, help="HTTP connection timeout in seconds")
    parser.add_argument("--allow-internal", action="store_true", help="Allow loopback/private network targets")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for email harvester."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_email_osint_harvester(
            target_domain=args.domain,
            url=args.url,
            timeout=args.timeout,
            allow_internal=args.allow_internal,
        )
        print(f"Target URL: {result['url'] or 'Direct Payload'} (Domain Filter: {result['target_domain'] or 'None'})")
        print(f"Discovered Email Addresses: {result['emails_found_count']}")
        for email in result["emails"]:
            print(f"  - {email}")
        if result.get("error"):
            sys.stderr.write(f"[!] Error: {redact_ips_in_text(str(result['error']))}\n")
        return 0 if result["status"] == "success" else 1
    except Exception as exc:
        sys.stderr.write(f"Email harvester error: {redact_ips_in_text(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
