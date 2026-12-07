"""Unit tests for all 10 recon OSINT tools."""

import pytest

from recon_osint.tools.port_vulnerability_scanner import execute_port_vulnerability_scanner
from recon_osint.tools.subdomain_dns_enum import execute_subdomain_dns_enum
from recon_osint.tools.http_security_header_auditor import execute_http_security_header_auditor
from recon_osint.tools.whois_asn_lookup import execute_whois_asn_lookup
from recon_osint.tools.tls_cert_transparency_auditor import execute_tls_cert_transparency_auditor
from recon_osint.tools.web_tech_stack_fingerprinter import execute_web_tech_stack_fingerprinter
from recon_osint.tools.email_osint_harvester import execute_email_osint_harvester
from recon_osint.tools.dns_zone_transfer_checker import execute_dns_zone_transfer_checker
from recon_osint.tools.cve_service_correlator import execute_cve_service_correlator
from recon_osint.tools.ip_reputation_aggregator import execute_ip_reputation_aggregator


def test_port_vulnerability_scanner():
    res = execute_port_vulnerability_scanner(target_host="127.0.0.1", ports=[80, 443])
    assert res["status"] == "success"
    assert "open_ports" in res
    assert "target_ip" in res


def test_subdomain_dns_enum():
    res = execute_subdomain_dns_enum(domain="example.com", wordlist=["www"], check_wildcard=False)
    assert res["status"] == "success"
    assert "discovered_subdomains" in res


def test_http_security_header_auditor():
    sample_headers = {
        "Strict-Transport-Security": "max-age=31536000",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
    }
    res = execute_http_security_header_auditor(custom_headers=sample_headers)
    assert res["status"] == "success"
    assert res["score"] >= 50
    assert "grade" in res


def test_whois_asn_lookup():
    res = execute_whois_asn_lookup(query="8.8.8.8")
    assert res["status"] == "success"
    assert "organization" in res


def test_tls_cert_transparency_auditor():
    res = execute_tls_cert_transparency_auditor(hostname="example.com")
    assert res["status"] == "success"
    assert "san_count" in res


def test_web_tech_stack_fingerprinter():
    sample_html = '<div id="__next" data-reactroot=""><h1>Next App</h1></div>'
    res = execute_web_tech_stack_fingerprinter(raw_html=sample_html, headers={"Server": "nginx"})
    assert res["status"] == "success"
    assert res["technologies_found_count"] >= 1


def test_email_osint_harvester():
    sample_text = "Contact sales@company.com or press@company.com for news."
    res = execute_email_osint_harvester(target_domain="company.com", raw_html=sample_text)
    assert res["status"] == "success"
    assert res["emails_found_count"] == 2
    assert "sales@company.com" in res["emails"]


def test_dns_zone_transfer_checker():
    res = execute_dns_zone_transfer_checker(domain="example.com", nameservers=["8.8.8.8"])
    assert res["status"] == "success"
    assert "axfr_open" in res


def test_cve_service_correlator():
    res = execute_cve_service_correlator(banner="SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5")
    assert res["status"] == "success"
    assert res["matched_service"] == "OpenSSH"
    assert res["vulnerabilities_matched_count"] >= 1


def test_ip_reputation_aggregator():
    res = execute_ip_reputation_aggregator(ip_address="127.0.0.1", check_dnsbl=False)
    assert res["status"] == "success"
    assert res["threat_level"] == "CLEAN"


def test_port_scanner_dns_failure_does_not_fallback_to_localhost(monkeypatch):
    """Verify unresolved hostnames report error instead of scanning 127.0.0.1."""
    import socket
    monkeypatch.setattr(socket, "gethostbyname", lambda _h: (_ for _ in ()).throw(socket.gaierror("NXDOMAIN")))
    res = execute_port_vulnerability_scanner(target_host="nonexistent.invalid", ports=[80])
    assert res["status"] == "error"
    assert res["target_ip"] is None
    assert res["open_ports_count"] == 0


def test_web_tech_fingerprinter_offline_no_simulated_stack(monkeypatch):
    """Verify fetch errors return error state without fabricated Nginx/Next.js banners."""
    import urllib.request
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **kw: (_ for _ in ()).throw(OSError("offline")))
    res = execute_web_tech_stack_fingerprinter(url="https://unreachable.invalid")
    assert res["status"] == "error"
    assert res["technologies_found_count"] == 0
    assert res["server_banner"] is None


def test_whois_asn_lookup_offline_does_not_fabricate_google(monkeypatch):
    """Verify offline RDAP returns unavailable placeholder rather than Google LLC for arbitrary targets."""
    from recon_osint.tools import whois_asn_lookup as wal
    monkeypatch.setattr(wal, "query_rdap_endpoint", lambda *_a, **_kw: None)
    res = execute_whois_asn_lookup(query="192.0.2.99")
    assert res["query"] == "[REDACTED-IP]"
    assert res["rdap_source"] is False
    assert "Google" not in res["organization"]


def test_tls_auditor_verified_default_offline_no_fabrication_and_weak_proto(monkeypatch):
    import socket
    import ssl
    from recon_osint.tools import tls_cert_transparency_auditor as tls_mod

    observed_contexts = []
    real_create = ssl.create_default_context

    def _spy_ctx():
        ctx = real_create()
        observed_contexts.append(ctx)
        return ctx

    monkeypatch.setattr(ssl, "create_default_context", _spy_ctx)
    monkeypatch.setattr(
        socket,
        "create_connection",
        lambda *_a, **_kw: (_ for _ in ()).throw(OSError("connect 203.0.113.88 refused")),
    )

    offline_res = execute_tls_cert_transparency_auditor(hostname="203.0.113.88")
    assert observed_contexts[-1].verify_mode == ssl.CERT_REQUIRED
    assert observed_contexts[-1].check_hostname is True
    assert offline_res["target_host"] == "[REDACTED-IP]"
    assert offline_res["live_tls_captured"] is False
    assert offline_res["tls_verified"] is False
    assert offline_res["san_count"] == 0
    assert offline_res["issuer"] == {}
    assert "DigiCert" not in str(offline_res["issuer"])
    assert "203.0.113.88" not in (offline_res["error"] or "")

    class _FakeSSLSock:
        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

        def getpeercert(self):
            return {
                "subject": ((("commonName", "app.example.test"),),),
                "issuer": ((("organizationName", "Test Authority"),),),
                "subjectAltName": (("DNS", "*.example.test"), ("DNS", "example.test")),
                "notBefore": "Jan  1 00:00:00 2020 GMT",
                "notAfter": "Jan  1 00:00:00 2021 GMT",
            }

        def cipher(self):
            return ("TLS_RSA_WITH_AES_128_CBC_SHA", "TLSv1.1", 128)

        def version(self):
            return "TLSv1.1"

    class _FakeCtx:
        verify_mode = ssl.CERT_REQUIRED
        check_hostname = True

        def wrap_socket(self, _sock, server_hostname=None):
            return _FakeSSLSock()

    class _FakeSock:
        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

    monkeypatch.setattr(ssl, "create_default_context", lambda: _FakeCtx())
    monkeypatch.setattr(socket, "create_connection", lambda *_a, **_kw: _FakeSock())

    live_res = execute_tls_cert_transparency_auditor(hostname="app.example.test")
    assert live_res["live_tls_captured"] is True
    assert live_res["tls_verified"] is True
    assert live_res["wildcard_san_count"] == 1
    assert live_res["is_expired"] is True
    assert any("Deprecated TLS" in w for w in live_res["warnings"])
    assert any("expired" in w.lower() for w in live_res["warnings"])


def test_http_header_auditor_directive_quality_and_offline_redaction(monkeypatch):
    import urllib.request

    weak_headers = {
        "Strict-Transport-Security": "max-age=60",
        "Content-Security-Policy": "default-src * 'unsafe-inline' 'unsafe-eval'",
        "X-Content-Type-Options": "nosniff",
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Credentials": "true",
    }
    weak_res = execute_http_security_header_auditor(custom_headers=weak_headers)
    assert len(weak_res["weaknesses"]) == 3
    # Base score = 25 (HSTS) + 25 (CSP) + 15 (XCTO) = 65; penalties = 10 + 10 + 15 = 35 -> 30
    assert weak_res["score"] == 30
    assert weak_res["grade"] == "D"

    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda *_a, **_kw: (_ for _ in ()).throw(OSError("dial 198.51.100.44 failed")),
    )
    offline = execute_http_security_header_auditor(url="https://198.51.100.44/admin")
    assert offline["status"] == "error"
    assert offline["live_headers_captured"] is False
    assert offline["target"] == "https://[REDACTED-IP]/admin"
    assert "[REDACTED-IP]" in (offline["error"] or "")
    assert "198.51.100.44" not in (offline["error"] or "")


def test_privacy_ipv6_ssrf_guard_and_reputation_private_ranges(monkeypatch):
    from recon_osint.tools._privacy import is_local_ip, redact_ip_address, redact_ips_in_text

    assert is_local_ip("::ffff:192.168.1.50") is True
    assert is_local_ip("172.16.4.12") is True
    assert is_local_ip("169.254.169.254") is True
    assert is_local_ip("2001:4860:4860::8888") is False
    assert redact_ip_address("2001:4860:4860::8888") == "[REDACTED-IP]"
    assert redact_ip_address("::ffff:203.0.113.9") == "[REDACTED-IP]"
    assert redact_ip_address("fe80::1") == "fe80::1"

    raw = (
        r"10:12:45 peer=2001:4860:4860::8888 mapped=::ffff:203.0.113.9 "
        r"local=::1 lan=fe80::1 ula=fd12:3456:789a::1 "
        r"https://admin:Pass99@example.com/api https://ghp_secretToken123456@github.com/x "
        r"--api-key=secretCli12 Bearer bear99 C:\Users\abdelrahman\Desktop\a.txt C:\Users\Public\ok.txt"
    )
    once = redact_ips_in_text(raw)
    twice = redact_ips_in_text(once)
    assert once == twice
    assert "10:12:45" in once
    assert "2001:4860:4860::8888" not in once
    assert "::ffff:203.0.113.9" not in once
    assert "[REDACTED-IP]" in once
    assert "::1" in once
    assert "fe80::1" in once
    assert "fd12:3456:789a::1" in once
    assert "Pass99" not in once
    assert "ghp_secretToken123456" not in once
    assert "secretCli12" not in once
    assert "bear99" not in once
    assert r"C:\Users\[REDACTED-USER]\Desktop\a.txt" in once
    assert r"C:\Users\Public\ok.txt" in once
    assert "abdelrahman" not in once

    # RFC1918 172.16/12 & IMDS 169.254/16 must skip live DNSBL queries
    rep_172 = execute_ip_reputation_aggregator(ip_address="172.16.10.5", check_dnsbl=True)
    assert rep_172["is_private_or_loopback"] is True
    assert rep_172["dnsbl_results"][0].get("note") == "Clean / Private Range"

    rep_imds = execute_ip_reputation_aggregator(ip_address="169.254.169.254", check_dnsbl=True)
    assert rep_imds["is_private_or_loopback"] is True
    assert rep_imds["ip"] == "169.254.169.254"

    # SSRF guard blocks metadata, loopback, and non-HTTP schemes without calling urlopen
    called = []
    import urllib.request

    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **kw: called.append(a))
    for bad_url in (
        "file:///etc/passwd",
        "http://169.254.169.254/latest/meta-data",
        "http://127.0.0.1:8080/health",
        "http://[::1]:8000/",
    ):
        res = execute_http_security_header_auditor(url=bad_url)
        assert res["status"] == "blocked"
        assert res["live_headers_captured"] is False
    assert called == []


def test_cve_version_precision_no_false_positives_and_tls_interception(monkeypatch):
    from recon_osint.tools._privacy import redact_ips_in_text

    # Patched Apache 2.4.62 must match ZERO 2.4.49/2.4.50 CVEs
    patched = execute_cve_service_correlator(banner="Apache/2.4.62 (Ubuntu) on 198.51.100.77")
    assert patched["matched_service"] == "Apache"
    assert patched["extracted_version"] == "2.4.62"
    assert patched["vulnerabilities_matched_count"] == 0
    assert "198.51.100.77" not in patched["input_banner"]
    assert "[REDACTED-IP]" in patched["input_banner"]

    # Unversioned Apache banner must NEVER emit version-blind CVE false positives
    unversioned = execute_cve_service_correlator(banner="Apache")
    assert unversioned["matched_service"] == "Apache"
    assert unversioned["version_verified"] is False
    assert unversioned["vulnerabilities_matched_count"] == 0
    assert "false positives" in (unversioned["note"] or "").lower()

    # Exact vulnerable Apache version 2.4.49 matches ONLY CVE-2021-41773
    vuln = execute_cve_service_correlator(service_name="Apache", version="2.4.49")
    assert [v["cve"] for v in vuln["vulnerabilities"]] == ["CVE-2021-41773"]

    # Patched OpenSSH 9.9p1 matches ZERO historical CVEs
    ssh_ok = execute_cve_service_correlator(banner="SSH-2.0-OpenSSH_9.9p1")
    assert ssh_ok["vulnerabilities_matched_count"] == 0

    # TLS auditor blocks CRLF and metadata targets before socket creation
    with pytest.raises(ValueError, match="control characters"):
        execute_tls_cert_transparency_auditor(hostname="example.com\r\n")
    with pytest.raises(ValueError, match="cloud metadata"):
        execute_tls_cert_transparency_auditor(hostname="metadata.google.internal")

    fwd_scrub = redact_ips_in_text("C:/Users/abdelrahman/loot.txt C:/Users/All Users/cfg.ini x-api-key=secret99")
    assert "C:/Users/[REDACTED-USER]/loot.txt" in fwd_scrub
    assert "C:/Users/All Users/cfg.ini" in fwd_scrub
    assert "secret99" not in fwd_scrub
    assert redact_ips_in_text(fwd_scrub) == fwd_scrub


def test_privacy_proxy_auth_quoted_kv_and_prose_preservation():
    from recon_osint.tools._privacy import redact_ips_in_text

    raw = (
        "Proxy-Authorization: Basic dXNlcjpwYXNz "
        "X-Api-Key: api_99 "
        "password=\"qSecret!\" client_secret='sec_12' "
        "github_pat_1234567890ab Basic docs stay untouched"
    )
    once = redact_ips_in_text(raw)
    assert redact_ips_in_text(once) == once
    assert "dXNlcjpwYXNz" not in once
    assert "api_99" not in once
    assert "qSecret!" not in once
    assert "sec_12" not in once
    assert "github_pat_1234567890ab" not in once
    assert "Basic docs stay untouched" in once


def test_whois_rdap_validation_and_http_header_trailing_dot_redirect_ssrf(monkeypatch):
    import urllib.request
    from recon_osint.tools.whois_asn_lookup import execute_whois_asn_lookup

    for bad in ("127.0.0.1", "10.0.0.1", "8.8.8.8/../domain/x", "localhost", "evil.local"):
        blocked = execute_whois_asn_lookup(query=bad)
        assert blocked["status"] == "blocked"
        assert blocked["rdap_source"] is False

    # Valid domain query retains hostname and uses domain RDAP path cleanly (offline mocked)
    seen_urls = []
    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=5.0: seen_urls.append(req.full_url) or (_ for _ in ()).throw(OSError("offline")))
    dom_res = execute_whois_asn_lookup(query="example.com.")
    assert dom_res["status"] == "success"
    assert dom_res["query"] == "example.com"
    assert seen_urls == ["https://rdap.org/domain/example.com"]

    # Trailing-dot metadata, metadata.goog, and CRLF must be blocked before network I/O
    for ssrf_url in (
        "http://metadata.google.internal./computeMetadata/v1/",
        "http://metadata.goog/computeMetadata/v1/",
        "https://example.com/ok%0d%0aSet-Cookie:a=1",
    ):
        hdr_res = execute_http_security_header_auditor(url=ssrf_url)
        assert hdr_res["status"] == "blocked"
        assert hdr_res["live_headers_captured"] is False

    # Redirect toward internal/metadata endpoints must be blocked by _SafeRedirectHandler
    import urllib.error
    from recon_osint.tools.http_security_header_auditor import _SafeRedirectHandler

    monkeypatch.undo()
    handler = _SafeRedirectHandler(allow_internal=False)
    dummy_req = urllib.request.Request("https://example.com/start")
    with pytest.raises(urllib.error.URLError, match="SSRF guard"):
        handler.redirect_request(dummy_req, None, 302, "Found", {}, "http://169.254.169.254/latest/meta-data/")
    with pytest.raises(urllib.error.URLError, match="SSRF guard"):
        handler.redirect_request(dummy_req, None, 302, "Found", {}, "http://metadata.goog/computeMetadata/v1/")


def test_privacy_prose_linux_home_unconditional_imds_and_fingerprinter_ssrf(monkeypatch):
    import socket
    import threading
    from recon_osint.tools._privacy import is_local_ip, redact_ips_in_text
    from recon_osint.tools.http_security_header_auditor import _SafeRedirectHandler

    assert is_local_ip("0.0.0.0") is True
    assert is_local_ip("::") is True

    sample = (
        "Token bucket ok; Basic docs ready; bind=0.0.0.0:8080; home=/home/abdelrahman/bin; "
        "--password=\"qSec!\" {\"client_secret\": \"sec_12345\", \"Proxy-Authorization\": \"Basic dXNlcjpwYXNz\"} "
        "x-goog-api-key: raw_goog_1 Authorization: raw_hdr_2 "
        "ci=ghs_serviceToken1234 pat=github_pat_1234567890abcd hf=hf_abcdef123456"
    )
    once = redact_ips_in_text(sample)
    assert redact_ips_in_text(once) == once
    assert "Token bucket ok" in once
    assert "Basic docs ready" in once
    assert "bind=0.0.0.0:8080" in once
    assert "/home/[REDACTED-USER]/bin" in once
    assert "abdelrahman" not in once
    assert "--password=\"[REDACTED]\"" in once
    assert "\"client_secret\": \"[REDACTED]\"" in once
    assert "\"Proxy-Authorization\": \"Basic [REDACTED]\"" in once
    for leaked in ("qSec!", "sec_12345", "dXNlcjpwYXNz", "raw_goog_1", "raw_hdr_2", "ghs_serviceToken1234", "github_pat_1234567890abcd", "hf_abcdef123456"):
        assert leaked not in once

    # Cloud IMDS & unspecified IP SSRF must be unconditionally blocked even with allow_internal=True
    for imds_url in (
        "http://169.254.169.254/latest/meta-data/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://0.0.0.0:8080/admin",
    ):
        hdr_res = execute_http_security_header_auditor(url=imds_url, allow_internal=True)
        assert hdr_res["status"] == "blocked"
        fp_res = execute_web_tech_stack_fingerprinter(url=imds_url, allow_internal=True)
        assert fp_res["status"] == "blocked"

    # Non-allow_internal blocks localhost/file before touching network, while allow_internal=True allows 127.0.0.1 loopback server
    for blocked_url in ("http://127.0.0.1:8000/", "file:///etc/passwd", "https://example.com/ok%0d%0a"):
        fp_blk = execute_web_tech_stack_fingerprinter(url=blocked_url)
        assert fp_blk["status"] == "blocked"

    # Start loopback HTTP mock returning Nginx + React headers/HTML and public IP server banner
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def _serve_fp():
        conn, _ = srv.accept()
        with conn:
            _ = conn.recv(1024)
            conn.sendall(
                b"HTTP/1.1 200 OK\r\n"
                b"Server: nginx/203.0.113.77\r\n"
                b"Content-Type: text/html\r\n"
                b"Connection: close\r\n\r\n"
                b"<div data-reactroot>App</div>"
            )

    t = threading.Thread(target=_serve_fp, daemon=True)
    t.start()
    try:
        fp_ok = execute_web_tech_stack_fingerprinter(url=f"http://127.0.0.1:{port}/", allow_internal=True, timeout=2.0)
        assert fp_ok["status"] == "success"
        names = {item["name"] for item in fp_ok["technologies"]}
        assert "Nginx" in names and "React" in names
        assert "203.0.113.77" not in (fp_ok["server_banner"] or "")
        assert "[REDACTED-IP]" in (fp_ok["server_banner"] or "")
    finally:
        srv.close()
        t.join(timeout=1.0)


def test_port_scanner_ssrf_dnsbl_validation_csp_wildcard_and_cli_secret_privacy(monkeypatch):
    import socket
    import threading
    from recon_osint.tools._privacy import redact_ips_in_text
    from recon_osint.tools.http_security_header_auditor import audit_headers_dictionary
    from recon_osint.tools.ip_reputation_aggregator import reverse_ip_for_dnsbl

    # Privacy CLI whitespace secret_key + short sk- token + preserved :: / 0.0.0.0
    txt = redact_ips_in_text("--secret-key mySKey99 sk-proj-short123456 :: 0.0.0.0 198.51.100.77")
    assert txt == redact_ips_in_text(txt)
    assert "mySKey99" not in txt
    assert "sk-proj-short123456" not in txt
    assert ":: 0.0.0.0" in txt
    assert "[REDACTED-IP]" in txt and "198.51.100.77" not in txt

    # HTTP header CSP wildcard detection & reserved suffix SSRF blocking
    csp_res = audit_headers_dictionary({"Content-Security-Policy": "default-src 'self'; script-src * https:"})
    assert any("wildcard" in w["issue"].lower() for w in csp_res["weaknesses"])
    for resv in ("https://service.onion/", "https://host.home.arpa/", "http://bad.localdomain/"):
        blk_hdr = execute_http_security_header_auditor(url=resv)
        assert blk_hdr["status"] == "blocked"

    # Port scanner blocks metadata/CRLF/reserved hosts + invalid ports, and redacts public banner IP
    for bad_host in ("169.254.169.254", "metadata.google.internal", "100.100.100.200", "host.onion", "host\r\n"):
        blk = execute_port_vulnerability_scanner(target_host=bad_host, ports=[80])
        assert blk["status"] == "blocked"
    bad_ports = execute_port_vulnerability_scanner(target_host="127.0.0.1", ports=[0, 70000])
    assert bad_ports["status"] == "error"

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv_port = srv.getsockname()[1]

    def _serve_banner():
        conn, _ = srv.accept()
        with conn:
            conn.sendall(b"220 mail.example (203.0.113.88) ESMTP Ready\r\n")

    t = threading.Thread(target=_serve_banner, daemon=True)
    t.start()
    try:
        scan_ok = execute_port_vulnerability_scanner(target_host="127.0.0.1", ports=[srv_port], timeout=2.0)
        assert scan_ok["status"] == "success"
        assert scan_ok["open_ports_count"] == 1
        banner = scan_ok["open_ports"][0]["banner"] or ""
        assert "203.0.113.88" not in banner
        assert "[REDACTED-IP]" in banner
    finally:
        srv.close()
        t.join(timeout=1.0)

    # IP reputation input validation + IPv4-mapped DNSBL reversal
    assert reverse_ip_for_dnsbl("999.999.999.999") is None
    assert reverse_ip_for_dnsbl("::ffff:198.51.100.12") == "12.100.51.198"
    bad_rep = execute_ip_reputation_aggregator(ip_address="999.999.999.999", check_dnsbl=False)
    assert bad_rep["status"] == "error"
    crlf_rep = execute_ip_reputation_aggregator(ip_address="127.0.0.1\r\n", check_dnsbl=False)
    assert crlf_rep["status"] == "error"


def test_cycle_236_privacy_email_ssrf_honest_failure_dns_axfr_and_cve_extraction(monkeypatch):
    import socket
    import struct
    import threading
    import urllib.request
    from recon_osint.tools._privacy import redact_ips_in_text
    from recon_osint.tools.dns_zone_transfer_checker import (
        build_dns_axfr_query,
        test_axfr_transfer,
    )

    # 1. Privacy regex fixes: filename/dot IPv4 redaction, 5-octet preservation, private_key, bracket/semicolon limits
    raw = (
        r"[--private-key priv_9911] auth=AQ.Abcdef123456 sg=SG.Abcdef123456 file=host_203.0.113.5.log "
        r"oid=1.2.3.4.5 PATH=C:\Users\abdelrahman\bin;C:\Users\<USER>\ok;/home/abdelrahman/bin;/home/<USER>/ok"
    )
    cleaned = redact_ips_in_text(raw)
    assert redact_ips_in_text(cleaned) == cleaned
    for leaked in ("priv_9911", "AQ.Abcdef123456", "SG.Abcdef123456", "203.0.113.5", "abdelrahman"):
        assert leaked not in cleaned
    assert r"[--private-key [REDACTED]]" in cleaned
    assert "[REDACTED-IP].log" in cleaned
    assert "oid=1.2.3.4.5" in cleaned
    assert r"C:\Users\[REDACTED-USER]\bin;C:\Users\<USER>\ok" in cleaned
    assert "/home/[REDACTED-USER]/bin;/home/<USER>/ok" in cleaned

    # 2. Email OSINT harvester SSRF guard & honest offline failure (never fabricates example.com emails)
    called = []
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **kw: called.append(a))
    for bad_url in (
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8080/",
        "file:///etc/passwd",
        "http://hidden.onion/",
        "https://example.com/a%0d%0a",
    ):
        blk = execute_email_osint_harvester(url=bad_url)
        assert blk["status"] == "blocked"
        assert blk["emails_found_count"] == 0
    assert called == []

    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda *_a, **_kw: (_ for _ in ()).throw(OSError("dial 198.51.100.77 refused")),
    )
    off = execute_email_osint_harvester(url="https://198.51.100.77/contact")
    assert off["status"] == "error"
    assert off["emails_found_count"] == 0
    assert off["emails"] == []
    assert "198.51.100.77" not in (off["error"] or "")
    assert "[REDACTED-IP]" in (off["error"] or "")
    monkeypatch.undo()

    # 3. WHOIS RDAP blocks extended reserved suffixes
    for reserved in ("hidden.onion", "box.home.arpa", "node.localdomain", "host.lan", "1.2.3.4.in-addr.arpa"):
        wres = execute_whois_asn_lookup(query=reserved)
        assert wres["status"] == "blocked"

    # 4. DNS AXFR validation, IDNA encoding, metadata blocking, IP redaction, and fragmented TCP read
    assert build_dns_axfr_query("example.com")[:2]
    for bad_dom in ("..", "bad\r\nexample.com", ""):
        bad_axfr = execute_dns_zone_transfer_checker(domain=bad_dom, nameservers=["127.0.0.1"])
        assert bad_axfr["status"] == "error"

    blk_ns = test_axfr_transfer("169.254.169.254", "example.com")
    assert blk_ns["vulnerable"] is False
    assert "Blocked" in (blk_ns["error"] or "")

    pub_ns = execute_dns_zone_transfer_checker(domain="example.com", nameservers=["203.0.113.55"], timeout=0.05)
    assert pub_ns["results"][0]["nameserver"] == "[REDACTED-IP]"
    assert "203.0.113.55" not in str(pub_ns)

    # Fake AXFR TCP responder on loopback testing 2-byte length + RCODE=0, ANCOUNT=3
    dns_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    dns_srv.bind(("127.0.0.1", 0))
    dns_srv.listen(1)
    dns_port = dns_srv.getsockname()[1]

    def _serve_axfr():
        conn, _ = dns_srv.accept()
        with conn:
            _ = conn.recv(512)
            # TXID=0x1337, FLAGS=0x8400 (response, AA, RCODE=0), QD=1, AN=3, NS=0, AR=0
            body = struct.pack("!HHHHHH", 0x1337, 0x8400, 1, 3, 0, 0) + b"\x00\x00"
            conn.sendall(struct.pack("!H", len(body)) + body[:4])
            conn.sendall(body[4:])

    t = threading.Thread(target=_serve_axfr, daemon=True)
    t.start()
    try:
        real_create_conn = socket.create_connection
        monkeypatch.setattr(
            socket,
            "create_connection",
            lambda addr, timeout=None: real_create_conn(("127.0.0.1", dns_port), timeout=timeout),
        )
        axfr_hit = test_axfr_transfer("127.0.0.1", "example.com", timeout=2.0)
        assert axfr_hit["vulnerable"] is True
        assert axfr_hit["records_received"] == 3
    finally:
        monkeypatch.undo()
        dns_srv.close()
        t.join(timeout=1.0)

    # 5. CVE service correlator extracts version from banner even when service_name is provided, plus Exim/x.y.z
    nginx_res = execute_cve_service_correlator(banner="Server: nginx/1.18.0", service_name="Nginx")
    assert nginx_res["extracted_version"] == "1.18.0"
    assert any(v["cve"] == "CVE-2021-23017" for v in nginx_res["vulnerabilities"])

    exim_res = execute_cve_service_correlator(banner="220 ESMTP Exim/4.93 Ready")
    assert exim_res["matched_service"] == "Exim"
    assert exim_res["extracted_version"] == "4.93"
    assert any(v["cve"] == "CVE-2020-28018" for v in exim_res["vulnerabilities"])


