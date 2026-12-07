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

from recon_osint.tools._privacy import redact_ips_in_text
from recon_osint.tools.http_security_header_auditor import (
    _SafeRedirectHandler,
    _validate_external_target_url,
)

logger = logging.getLogger(__name__)

EMAIL_REGEX = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")
_ORIG_URLOPEN = urllib.request.urlopen


def extract_emails_from_text(text: str, filter_domain: Optional[str] = None) -> List[str]:
    """Extract and deduplicate valid email addresses matching domain criteria."""
    matches = EMAIL_REGEX.findall(text)
    clean_set: Set[str] = set()

    # Image file extensions and false positives to discard
    ignored_extensions = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp")

    for raw in matches:
        clean = raw.strip().lower().rstrip(".")
        if any(clean.endswith(ext) for ext in ignored_extensions):
            continue
        if filter_domain:
            if clean.endswith(f"@{filter_domain.lower()}") or clean.endswith(f".{filter_domain.lower()}"):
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
    content_text = raw_html or ""
    safe_url = redact_ips_in_text(url.strip()) if url else None

    if url and not raw_html:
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
        return 0 if result["status"] == "success" else 1
    except Exception as exc:
        sys.stderr.write(f"Email harvester error: {redact_ips_in_text(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
