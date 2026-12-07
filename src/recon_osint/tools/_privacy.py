"""Shared IP and secret privacy helpers for recon_osint tools."""

from __future__ import annotations

import ipaddress
import re

_LOCAL_IPV4_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
)

_LOCAL_IPV6_NETWORKS = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)

_IPV4_TEXT_RE = re.compile(r"(?<!\d)(?<!\d\.)(\d{1,3}(?:\.\d{1,3}){3})(?!\d|\.\d)")
_IPV6_TEXT_RE = re.compile(
    r"(?<![A-Za-z0-9:.])"
    r"(?:(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|"
    r"::(?:ffff:(?:\d{1,3}\.){3}\d{1,3}|"
    r"(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4}|1))"
    r"(?![A-Za-z0-9:.])"
)
_USERINFO_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@]+)@")
_AUTH_HEADER_RE = re.compile(
    r"(?i)("
    r"\b(?:Proxy-)?Authorization[\"']?\s*:\s*[\"']?(?:(?:Bearer|Basic|Token)\s+)?"
    r"|\b(?:X-Goog-Api-Key|X-Api-Key|Api-Key)[\"']?\s*:\s*[\"']?"
    r"|\bBearer\s+"
    r"|\b(?:Basic|Token)\s+(?=(?-i:[A-Za-z0-9._\-~+/=]*(?:[\d_\-~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")(?!\[REDACTED\b|(?:Bearer|Basic|Token)\s+\[REDACTED\b)([^\s,;'\"\]]+)"
)
_SECRET_KV_RE = re.compile(
    r"(?i)("
    r"--(?:password|passwd|pwd|token|secret|secret[_-]?key|private[_-]?key|client[_-]?secret|x-api-key|x-goog-api-key|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|auth[_-]?token|auth)\s*(?:=|\s+)\s*[\"']?"
    r"|\b(?:password|passwd|pwd|token|secret|secret[_-]?key|private[_-]?key|client[_-]?secret|x-api-key|x-goog-api-key|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|auth[_-]?token|auth)[\"']?\s*[:=]\s*[\"']?"
    r")(?!\[REDACTED\b)([^\s,;'\"\]]+)"
)
_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}|gsk_[A-Za-z0-9_-]{12,}|"
    r"pplx-[A-Za-z0-9_-]{12,}|nvapi-[A-Za-z0-9_-]{12,}|csk-[A-Za-z0-9_-]{12,}|"
    r"AQ\.[A-Za-z0-9_-]{12,}|SG\.[A-Za-z0-9_-]{12,}(?:\.[A-Za-z0-9_-]{12,})?|hf_[A-Za-z0-9_-]{12,}|"
    r"gh[pousr]_[A-Za-z0-9_-]{12,}|github_pat_[A-Za-z0-9_]{12,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16})\b"
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|$|;))([^/\r\n\s\"';]+)"
)
_WIN_USER_PATH_RE = re.compile(
    r"(?i)([A-Z]:[\\/]+Users[\\/]+)(?!(?:Public|Default(?:\s+User)?|All Users|<USER>|\[REDACTED-USER\])(?:[\\/]|$|;))([^\\/\r\n\"';]+)"
)


def is_local_ip(ip_str: str) -> bool:
    """Return True if *ip_str* is loopback or an explicit RFC1918/link-local/ULA address."""
    if not ip_str:
        return False
    clean = ip_str.strip().strip("[]").split("%", 1)[0]
    if clean.lower() == "localhost":
        return True
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address):
        mapped = addr.ipv4_mapped
        if mapped is not None:
            addr = mapped
        else:
            return addr.is_unspecified or any(addr in net for net in _LOCAL_IPV6_NETWORKS)
    return addr.is_unspecified or any(addr in net for net in _LOCAL_IPV4_NETWORKS)


def redact_ip_address(ip_str: str) -> str:
    """Mask public IPv4/IPv6 addresses to protect user network privacy."""
    if not ip_str or ip_str.strip().lower() == "localhost":
        return ip_str
    try:
        ipaddress.ip_address(ip_str.strip().strip("[]").split("%", 1)[0])
    except ValueError:
        return "[REDACTED-IP]"
    return ip_str if is_local_ip(ip_str) else "[REDACTED-IP]"


def redact_ips_in_text(text: str) -> str:
    """Scrub URL creds, bearer/provider API tokens, Windows user profiles, and public IPv4/IPv6."""
    if not text:
        return text

    cleaned = _USERINFO_RE.sub(r"\1[REDACTED]@", text)
    cleaned = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _SECRET_KV_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _TOKEN_PREFIX_RE.sub("[REDACTED]", cleaned)
    cleaned = _WIN_USER_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)
    cleaned = _LINUX_HOME_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)

    def _replace_v4(match: re.Match[str]) -> str:
        candidate = match.group(1)
        try:
            ipaddress.IPv4Address(candidate)
        except ValueError:
            return candidate
        return candidate if is_local_ip(candidate) else "[REDACTED-IP]"

    def _replace_v6(match: re.Match[str]) -> str:
        candidate = match.group(0)
        try:
            ipaddress.IPv6Address(candidate.strip("[]").split("%", 1)[0])
        except ValueError:
            return candidate
        return candidate if is_local_ip(candidate) else "[REDACTED-IP]"

    cleaned = _IPV6_TEXT_RE.sub(_replace_v6, cleaned)
    return _IPV4_TEXT_RE.sub(_replace_v4, cleaned)


sanitize_osint_text = redact_ips_in_text


