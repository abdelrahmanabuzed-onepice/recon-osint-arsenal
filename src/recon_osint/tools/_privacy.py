"""Shared IP and secret privacy helpers for recon_osint tools."""

from __future__ import annotations

import ipaddress
import math
import re

_LOCAL_IPV4_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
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
_BRACKETED_IPV6_RE = re.compile(r"\[([0-9A-Fa-f:.]{2,45})(?:%[A-Za-z0-9._-]+)?\]")
_IPV6_TEXT_RE = re.compile(
    r"(?<![A-Za-z0-9:.])"
    r"((?:(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|"
    r"::(?:ffff:(?:\d{1,3}\.){3}\d{1,3}|"
    r"(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4}|1))(?:%[A-Za-z0-9._-]+)?)"
    r"(?![A-Za-z0-9:.])"
)
_USERINFO_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@?#]+)@")
_NONNUMERIC_PORT_USERINFO_RE = re.compile(
    r"(?i)(nonnumeric port:\s*['\"]?)((?!\[REDACTED\b)[^/'\"@\s]+@)"
)
_AUTH_HEADER_RE = re.compile(
    r"(?i)("
    r"\b(?:Proxy-)?Authorization[\"']?\s*:\s*[\"']?(?:(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+)?"
    r"|\b(?:X-Goog-Api-Key|X-Api-Key|Api-Key|ApiKey|X-Auth-Token|X-CSRF-Token|X-XSRF-Token)[\"']?\s*:\s*[\"']?"
    r"|(?<!-)\bBearer\s+"
    r"|(?<=-)\bBearer\s+(?=(?-i:[A-Za-z0-9._\-~+/=]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r"|(?<!-)\b(?:Basic|Token|ApiKey|Api-Key)\s+(?=(?-i:[A-Za-z0-9._\-~+/=]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")(?!\[REDACTED\b|(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+\[REDACTED\b)([^\s&,;'\"\}\])]+)"
)
_KV_SECRET_KEYS = (
    r"password|passwd|pwd|token|secret|secret[_-]?key|private[_-]?key|client[_-]?secret|"
    r"x[-_]api[-_]key|x[-_]goog[-_]api[-_]key|x[-_]auth[-_]token|x[-_]csrf[-_]token|"
    r"x?[_-]?csrftoken|x?[_-]?xsrf[_-]?token|db[-_]?password|proxy[-_]pass(?:word)?|"
    r"smtp[-_]pass(?:word)?|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|"
    r"auth[_-]?token|session[_-]?token|id[_-]?token|csrf[_-]?token|auth"
)
_SECRET_KV_RE = re.compile(
    r"(?i)("
    r"(?:^|(?<=[\s(\[{,;\"'=]))--?(?:" + _KV_SECRET_KEYS + r")\s*(?:=|\s+)\s*[\"']?"
    r"|(?<![A-Za-z0-9_-])(?:" + _KV_SECRET_KEYS + r")[\"']?\s*[:=]\s*[\"']?"
    r"|(?<=-)(?<!\bnon-)\b(?:" + _KV_SECRET_KEYS
    + r")[\"']?\s*[:=]\s*[\"']?(?=(?-i:[^\s\"'&,;\}\])]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")(?!\[REDACTED\b|(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+\[REDACTED\b)([^\s&,;'\"\}\])]+)"
)
_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}|gsk_[A-Za-z0-9_-]{12,}|"
    r"pplx-[A-Za-z0-9_-]{12,}|nvapi-[A-Za-z0-9_-]{12,}|csk-[A-Za-z0-9_-]{12,}|"
    r"AQ\.[A-Za-z0-9_-]{12,}|SG\.(?:[A-Za-z0-9_-]{12,}(?:\.[A-Za-z0-9_-]+)?|[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,})|hf_[A-Za-z0-9_-]{12,}|"
    r"gh[pousr]_[A-Za-z0-9_-]{12,}|github_pat_[A-Za-z0-9_]{12,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16})\b"
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|$|;|,|\]|\}|\)|\"|'|\s))([^/\r\n\s\"';\]\},)]+)"
)
_WIN_USER_PATH_RE = re.compile(
    r"(?i)([A-Z]:[\\/]+Users[\\/]+)(?!(?:Public|Default(?:\s+User)?|All Users|<USER>|\[REDACTED-USER\])(?:[\\/]|$|;|,|\]|\}|\)|\"|'|\s))([^\\/\r\n\"';\]\},)]+)"
)


def has_control_or_encoded_ctl(raw: object) -> bool:
    """Return True if *raw* contains ASCII C0/DEL control bytes or percent-encoded CRLF/tab/NUL."""
    if not isinstance(raw, str):
        return True
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return True
    low = raw.lower()
    return any(tok in low for tok in ("%00", "%09", "%0a", "%0d"))


def validate_positive_timeout(value: float, *, label: str = "timeout") -> float:
    """Validate that a timeout parameter is a finite positive number (never bool/NaN/Inf)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} must be a finite positive number.")
    val = float(value)
    if not math.isfinite(val) or val <= 0:
        raise ValueError(f"{label} must be a finite positive number.")
    return val


def is_local_ip(ip_str: str) -> bool:
    """Return True if *ip_str* is loopback or an explicit RFC1918/link-local/ULA address."""
    if not isinstance(ip_str, str) or not ip_str:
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
    if not isinstance(ip_str, str):
        return "[REDACTED-IP]"
    if not ip_str or ip_str.strip().lower() == "localhost":
        return ip_str
    try:
        ipaddress.ip_address(ip_str.strip().strip("[]").split("%", 1)[0])
    except ValueError:
        return "[REDACTED-IP]"
    return ip_str if is_local_ip(ip_str) else "[REDACTED-IP]"


def redact_ips_in_text(text: str) -> str:
    """Scrub URL creds, bearer/provider API tokens, Windows user profiles, and public IPv4/IPv6."""
    if text is None:
        return ""
    if not isinstance(text, str):
        text = str(text)
    if not text:
        return text

    cleaned = _USERINFO_RE.sub(r"\1[REDACTED]@", text)
    cleaned = _NONNUMERIC_PORT_USERINFO_RE.sub(r"\1[REDACTED]@", cleaned)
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
        full_tok = match.group(0)
        bare = (match.group(1) if match.lastindex else full_tok).strip("[]").split("%", 1)[0]
        try:
            ipaddress.IPv6Address(bare)
        except ValueError:
            return full_tok
        return full_tok if is_local_ip(bare) else "[REDACTED-IP]"

    cleaned = _BRACKETED_IPV6_RE.sub(_replace_v6, cleaned)
    cleaned = _IPV6_TEXT_RE.sub(_replace_v6, cleaned)
    return _IPV4_TEXT_RE.sub(_replace_v4, cleaned)


sanitize_osint_text = redact_ips_in_text


