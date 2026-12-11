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


def test_cycle258_alt_ipv4_ssrf_malformed_port_brace_privacy_and_timeout_guards(capsys):
    from recon_osint.tools._privacy import redact_ips_in_text
    from recon_osint.tools.dns_zone_transfer_checker import test_axfr_transfer
    from recon_osint.tools.ip_reputation_aggregator import main as rep_main

    # 1. Privacy boundaries: JSON braces, brackets, short dotted SG. suffix
    raw = r"{Authorization: Bearer tok99} sg=SG.Abcdef123456.part [C:\Users\abdelrahman] [/home/abdelrahman]"
    once = redact_ips_in_text(raw)
    assert redact_ips_in_text(once) == once
    assert "{Authorization: Bearer [REDACTED]}" in once
    assert "SG.Abcdef123456.part" not in once
    assert r"[C:\Users\[REDACTED-USER]]" in once
    assert "[/home/[REDACTED-USER]]" in once

    # 2. Hex/dword/octal IMDS & loopback SSRF notations blocked offline + malformed URL port handled cleanly
    for bad_url in (
        "http://0xa9fea9fe/latest/meta-data/",
        "http://2852039166/latest/meta-data/",
        "http://0251.0376.0251.0376/latest/meta-data/",
        "https://203.0.113.5:99999/test",
    ):
        assert execute_http_security_header_auditor(url=bad_url, allow_internal=True)["status"] == "blocked"
        assert execute_email_osint_harvester(url=bad_url, allow_internal=True)["status"] == "blocked"
    assert execute_http_security_header_auditor(url="http://2130706433/", allow_internal=False)["status"] == "blocked"

    for alt_scan in ("0xa9fea9fe", "2852039166", "0251.0376.0251.0376", "224.0.0.1"):
        assert execute_port_vulnerability_scanner(target_host=alt_scan, ports=[80])["status"] == "blocked"
    assert test_axfr_transfer("0xa9fea9fe", "example.com")["error"]

    # 3. Non-finite timeout validation across AXFR and IP reputation CLI
    assert execute_dns_zone_transfer_checker("example.com", timeout=float("nan"))["status"] == "error"
    assert rep_main(["--ip", "999.999.999.999"]) == 2
    assert "Invalid" in capsys.readouterr().err
    assert execute_ip_reputation_aggregator("8.8.8.8", timeout=float("inf"))["status"] == "error"


def test_cycle285_tls_alt_ipv4_timeout_port_scanner_http_whitespace_and_json_privacy():
    import json
    from recon_osint.tools._privacy import redact_ips_in_text

    # 1. Privacy JSON, paren, whitespace user-path & 10-char/short SG. token precision
    raw_json = (
        r'{"win":"C:\\Users\\abdelrahman","nix":"/home/abdelrahman",'
        r'"pub":"C:/Users/Public","brew":"/home/linuxbrew","note":"SG.Abcdef123456."}'
    )
    parsed = json.loads(redact_ips_in_text(raw_json))
    assert parsed["win"] == r"C:\Users\[REDACTED-USER]"
    assert parsed["nix"] == "/home/[REDACTED-USER]"
    assert parsed["pub"] == "C:/Users/Public"
    assert parsed["brew"] == "/home/linuxbrew"
    assert parsed["note"] == "[REDACTED]."

    delimited = r"(token=parenSec) (C:\Users\abdelrahman) (/home/abdelrahman) sg=SG.abc1234567.xyz1234567890"
    once = redact_ips_in_text(delimited)
    assert "(token=[REDACTED])" in once
    assert r"(C:\Users\[REDACTED-USER])" in once
    assert "(/home/[REDACTED-USER])" in once
    assert redact_ips_in_text(once) == once

    # 2. TLS auditor blocks alt-IPv4 IMDS/unspecified/multicast, whitespace host, invalid port, and non-finite/bool timeouts
    for bad_tls_host in ("0xa9fea9fe", "2852039166", "0251.0376.0251.0376", "224.0.0.1", "0.0.0.0", "bad host.example", "box.onion"):
        with pytest.raises(ValueError):
            execute_tls_cert_transparency_auditor(hostname=bad_tls_host)
    for bad_port in (0, 70000, True):
        with pytest.raises(ValueError):
            execute_tls_cert_transparency_auditor(hostname="example.com", port=bad_port)  # type: ignore[arg-type]
    for bad_timeout in (float("nan"), float("inf"), True):
        with pytest.raises(ValueError):
            execute_tls_cert_transparency_auditor(hostname="example.com", timeout=bad_timeout)  # type: ignore[arg-type]

    # 3. Port scanner, HTTP header auditor & IP reputation reject bool/NaN timeout, internal whitespace, and .lan
    assert execute_port_vulnerability_scanner("127.0.0.1", timeout=float("nan"))["status"] == "error"
    assert execute_port_vulnerability_scanner("127.0.0.1 bad")["status"] == "blocked"
    assert execute_port_vulnerability_scanner("host.lan")["status"] == "blocked"
    assert execute_http_security_header_auditor("https://bad host.example/")["status"] == "blocked"
    assert execute_http_security_header_auditor("https://host.lan/")["status"] == "blocked"
    assert execute_http_security_header_auditor("https://example.com", timeout=True)["status"] == "error"  # type: ignore[arg-type]
    assert execute_ip_reputation_aggregator("8.8.8.8", timeout=True)["status"] == "error"  # type: ignore[arg-type]


def test_cycle313_privacy_0_8_query_at_ctl_tab_timeouts_subdomain_ip_and_dns_ssrf(monkeypatch, capsys):
    """Verify Cycle #313 0.0.0.0/8, ?email=@ boundary, pre-strip %09/tab/control checks, subdomain IP redaction, and timeouts."""
    import socket
    from recon_osint.tools import (
        dns_zone_transfer_checker as axfr_mod,
        email_osint_harvester as email_mod,
        http_security_header_auditor as hdr_mod,
        port_vulnerability_scanner as port_mod,
        subdomain_dns_enum as sub_mod,
        tls_cert_transparency_auditor as tls_mod,
        web_tech_stack_fingerprinter as fp_mod,
        whois_asn_lookup as whois_mod,
    )
    from recon_osint.tools._privacy import is_local_ip, redact_ip_address, redact_ips_in_text

    # 1. 0.0.0.0/8 allowlist + _USERINFO_RE does not over-redact query params (?email=alice@corp.test)
    assert is_local_ip("0.1.2.3") is True
    assert redact_ip_address("0.1.2.3") == "0.1.2.3"
    query_url = "https://portal.example.org/reset?email=alice@corp.test#frag=bob@sec.test"
    assert redact_ips_in_text(query_url) == query_url
    cred_url = redact_ips_in_text("https://alice:pw99@203.0.113.4/path")
    assert cred_url == "https://[REDACTED]@[REDACTED-IP]/path"
    assert redact_ips_in_text(cred_url) == cred_url

    # 2. Pre-strip tab/%09/control-char rejection + bool/NaN timeouts on email, web fingerprint, whois, axfr, header, port, tls
    for bad_url in ("https://example.com\t", "https://example.com/%09", "\nhttps://example.com"):
        assert hdr_mod.execute_http_security_header_auditor(url=bad_url)["status"] == "blocked"
        assert email_mod.execute_email_osint_harvester(url=bad_url)["status"] == "blocked"
        assert fp_mod.execute_web_tech_stack_fingerprinter(url=bad_url)["status"] == "blocked"

    for bad_timeout in (True, float("nan"), -1.0):
        assert email_mod.execute_email_osint_harvester(url="https://example.com", timeout=bad_timeout)["status"] == "error"  # type: ignore[arg-type]
        assert fp_mod.execute_web_tech_stack_fingerprinter(url="https://example.com", timeout=bad_timeout)["status"] == "error"  # type: ignore[arg-type]
        assert whois_mod.execute_whois_asn_lookup(query="8.8.8.8", timeout=bad_timeout)["status"] == "error"  # type: ignore[arg-type]
        assert axfr_mod.execute_dns_zone_transfer_checker(domain="example.com", timeout=bad_timeout)["status"] == "error"  # type: ignore[arg-type]

    assert whois_mod.execute_whois_asn_lookup(query="example.com%09")["status"] == "blocked"
    assert port_mod.execute_port_vulnerability_scanner(target_host="example.com", max_threads=True)["status"] == "error"  # type: ignore[arg-type]
    assert port_mod.execute_port_vulnerability_scanner(target_host="example.com%09")["status"] == "blocked"
    assert execute_ip_reputation_aggregator(ip_address="8.8.8.8%09", check_dnsbl=False)["status"] == "error"
    assert axfr_mod.execute_dns_zone_transfer_checker(domain="example.com\t")["status"] == "error"
    bad_ns = axfr_mod.execute_dns_zone_transfer_checker(domain="example.com", nameservers=["8.8.8.8\t"])
    assert bad_ns["results"][0]["error"]
    with pytest.raises(ValueError):
        tls_mod.execute_tls_cert_transparency_auditor(hostname="example.com%09")

    # 3. Subdomain enumerator redacts public IPs while computing raw wildcard_match accurately + CLI stderr sanitization
    def _fake_gethostbyname(fqdn: str) -> str:
        if "nonce" in fqdn:
            return "203.0.113.10"
        if fqdn.startswith("www."):
            return "203.0.113.20"
        if fqdn.startswith("wc."):
            return "203.0.113.10"
        raise socket.gaierror("NXDOMAIN")

    monkeypatch.setattr(socket, "gethostbyname", _fake_gethostbyname)
    sub_res = sub_mod.execute_subdomain_dns_enum(domain="example.org", wordlist=["www", "wc"], check_wildcard=True)
    assert sub_res["status"] == "success"
    assert sub_res["wildcard_ip"] == "[REDACTED-IP]"
    by_sub = {r["subdomain"]: r for r in sub_res["discovered_subdomains"]}
    assert by_sub["www"]["ip"] == "[REDACTED-IP]" and by_sub["www"]["wildcard_match"] is False
    assert by_sub["wc"]["ip"] == "[REDACTED-IP]" and by_sub["wc"]["wildcard_match"] is True
    assert "203.0.113." not in str(sub_res)
    assert sub_mod.execute_subdomain_dns_enum(domain="bad\x00.example.org")["status"] == "error"

    # 4. Multi-record DNS resolution IMDS SSRF guard on port scanner & TLS auditor
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_a, **_kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))],
    )
    monkeypatch.setattr(socket, "gethostbyname", lambda _h: "93.184.216.34")
    assert port_mod.execute_port_vulnerability_scanner(target_host="dualstack.example.org", ports=[80])["status"] == "blocked"
    with pytest.raises(ValueError, match="blocked"):
        tls_mod.execute_tls_cert_transparency_auditor(hostname="dualstack.example.org")
    monkeypatch.undo()

    # 5. CLI stderr redacts leaked public IPs on header/fingerprinter errors
    monkeypatch.setattr(
        hdr_mod,
        "execute_http_security_header_auditor",
        lambda **_kw: (_ for _ in ()).throw(RuntimeError("upstream 203.0.113.99 boom")),
    )
    assert hdr_mod.main(["--url", "https://example.com"]) == 1
    assert "203.0.113.99" not in capsys.readouterr().err

    monkeypatch.setattr(
        fp_mod,
        "execute_web_tech_stack_fingerprinter",
        lambda **_kw: (_ for _ in ()).throw(RuntimeError("upstream 203.0.113.98 boom")),
    )
    assert fp_mod.main(["--url", "https://example.com"]) == 1
    assert "203.0.113.98" not in capsys.readouterr().err


def test_cycle333_privacy_non_str_precheck_header_dnsbl_redaction_cve_precision_and_ssrf_delims(monkeypatch):
    """Verify Cycle #333 extended KV privacy, non-str crash immunity across all OSINT tools, HTTP/DNSBL IP scrubbing, CVE short-name guard, and delimiter blocks."""
    import socket
    from recon_osint.tools import (
        cve_service_correlator as cve_mod,
        dns_zone_transfer_checker as axfr_mod,
        email_osint_harvester as email_mod,
        http_security_header_auditor as hdr_mod,
        ip_reputation_aggregator as rep_mod,
        port_vulnerability_scanner as port_mod,
        subdomain_dns_enum as sub_mod,
        tls_cert_transparency_auditor as tls_mod,
        web_tech_stack_fingerprinter as fp_mod,
        whois_asn_lookup as whois_mod,
    )
    from recon_osint.tools._privacy import redact_ip_address, redact_ips_in_text

    # 1. Extended secrets & non-str IP helper
    raw_kv = "x_auth_token=tok_ro99 db_password=db_ro88 proxy_pass=px_ro77 smtp_password=sm_ro66"
    scrubbed = redact_ips_in_text(raw_kv)
    assert redact_ips_in_text(scrubbed) == scrubbed
    for secret in ("tok_ro99", "db_ro88", "px_ro77", "sm_ro66"):
        assert secret not in scrubbed
    assert redact_ip_address(123) == "[REDACTED-IP]"  # type: ignore[arg-type]

    # 2. Non-str crash guards before .strip()/regex across OSINT entrypoints
    assert email_mod.execute_email_osint_harvester(url=123)["status"] == "blocked"  # type: ignore[arg-type]
    assert fp_mod.execute_web_tech_stack_fingerprinter(url=123)["status"] == "blocked"  # type: ignore[arg-type]
    assert whois_mod.execute_whois_asn_lookup(query=123, timeout=True)["status"] == "error"  # type: ignore[arg-type]
    assert port_mod.execute_port_vulnerability_scanner(target_host=123)["status"] == "blocked"  # type: ignore[arg-type]
    assert sub_mod.execute_subdomain_dns_enum(domain=123)["status"] == "error"  # type: ignore[arg-type]
    assert axfr_mod.execute_dns_zone_transfer_checker(domain=123)["status"] == "error"  # type: ignore[arg-type]
    assert rep_mod.execute_ip_reputation_aggregator(ip_address=123, check_dnsbl=False)["status"] == "error"  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        tls_mod.execute_tls_cert_transparency_auditor(hostname=123)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        cve_mod.execute_cve_service_correlator(banner=123)  # type: ignore[arg-type]

    # 3. HTTP security header auditor redacts public IPs in present_headers values
    hdr_res = hdr_mod.execute_http_security_header_auditor(
        custom_headers={"Content-Security-Policy": "default-src https://203.0.113.15"}
    )
    assert "203.0.113.15" not in str(hdr_res["present_headers"])
    assert "[REDACTED-IP]" in hdr_res["present_headers"][0]["value"]

    # 4. Rogue DNSBL A-record returning non-local public IP masks return_code
    monkeypatch.setattr(socket, "gethostbyname", lambda _q: "203.0.113.44")
    dnsbl_hit = rep_mod.query_single_dnsbl("1.2.0.192", "zen.spamhaus.org", timeout=0.5)
    assert dnsbl_hit["return_code"] == "[REDACTED-IP]"
    monkeypatch.undo()

    # 5. CVE correlator refuses single-char false match ("s" != "OpenSSH") while accepting "ssh"
    no_fp = cve_mod.execute_cve_service_correlator(service_name="s", version="1.0")
    assert no_fp["matched_service"] == "Unknown"
    ssh_ok = cve_mod.execute_cve_service_correlator(service_name="ssh", version="8.0")
    assert ssh_ok["matched_service"] == "OpenSSH"

    # 6. Delimiter smuggling rejected across port scanner, subdomain enum, AXFR NS, and TLS auditor
    assert port_mod.execute_port_vulnerability_scanner(target_host="127.0.0.1/latest")["status"] == "blocked"
    assert sub_mod.execute_subdomain_dns_enum(domain="example.com;whoami")["status"] == "error"
    ns_bad = axfr_mod.execute_dns_zone_transfer_checker(domain="example.com", nameservers=["metadata.google.internal", "1.1.1.1/bad"])
    assert all(r["error"] for r in ns_bad["results"])
    with pytest.raises(ValueError):
        tls_mod.execute_tls_cert_transparency_auditor(hostname="example.com/evil")


def test_cycle_328_privacy_ssrf_and_cli_hardening() -> None:
    """Verify nonnumeric-port credential scrubbing, alt-IP/localhost SSRF guards, and CLI errors."""
    import contextlib
    import io
    from recon_osint.tools import (
        _privacy,
        email_osint_harvester,
        http_security_header_auditor,
        whois_asn_lookup,
    )

    # 1. Privacy scrubbing for http.client nonnumeric-port leaks, X-Auth/CSRF tokens, and non-str inputs
    leaked = (
        "InvalidURL: nonnumeric port: 'alice:s3cr3t@93.184.216.34' | "
        "X-Auth-Token: tok_abc123XYZ | X-CSRF-Token: csrf987ZYX | session_token=sess_val1"
    )
    scrubbed = _privacy.redact_ips_in_text(leaked)
    assert "alice:s3cr3t" not in scrubbed
    assert "tok_abc123XYZ" not in scrubbed
    assert "csrf987ZYX" not in scrubbed
    assert "sess_val1" not in scrubbed
    assert "93.184.216.34" not in scrubbed
    assert "[REDACTED]@" in scrubbed
    assert _privacy.redact_ips_in_text(None) == ""  # type: ignore[arg-type]
    assert _privacy.is_local_ip(None) is False  # type: ignore[arg-type]

    # 2. HTTP header auditor SSRF guard blocks .localhost, non-str URLs, and normalizes header keys
    assert "localhost" in (
        http_security_header_auditor._validate_external_target_url("http://app.localhost/admin") or ""
    ).lower()
    assert http_security_header_auditor._validate_external_target_url("   ") is not None
    assert http_security_header_auditor._validate_external_target_url(123) is not None  # type: ignore[arg-type]
    audited = http_security_header_auditor.audit_headers_dictionary({"  X-Frame-Options ": "DENY"})
    assert any(h["header"] == "X-Frame-Options" for h in audited["present_headers"])

    # 3. WHOIS/ASN lookup blocks alt-encoded local/unspecified/IMDS IPs and returns CLI exit 1 on errors
    for alt_ip in ("127.1", "2130706433", "0x7f000001", "2852039166", "0.0.0.0"):
        blocked = whois_asn_lookup.execute_whois_asn_lookup(query=alt_ip, timeout=1.0)
        assert blocked["status"] == "blocked", f"Expected blocked for {alt_ip}, got {blocked}"
    err_whois = whois_asn_lookup.execute_whois_asn_lookup(query="8.8.8.8", timeout=-1.0)
    assert err_whois["status"] == "error"
    assert whois_asn_lookup.main(["--query", "8.8.8.8", "--timeout", "-1"]) == 1

    # 4. Email harvester CLI prints errors to stderr when returning exit code 1
    stderr_buf = io.StringIO()
    with contextlib.redirect_stderr(stderr_buf):
        rc = email_osint_harvester.main(["--url", "http://127.0.0.1:8080/contact"])
    assert rc == 1
    assert "[!] Error:" in stderr_buf.getvalue()


def test_cycle_388_imds_local_xsrf_and_zone_ipv6_across_recon_tools() -> None:
    """Verify Azure/Oracle/Tencent IMDS + .local blocks across all 5 recon SSRF gates and %zone/XSRF redaction."""
    import pytest
    from recon_osint.tools import (
        _privacy,
        dns_zone_transfer_checker,
        http_security_header_auditor,
        port_vulnerability_scanner,
        tls_cert_transparency_auditor,
        whois_asn_lookup,
    )

    sample = "v6=[2001:db8::1%eth0] bare=2001:db8::2%wlan0 lan=[fe80::1%eth0] X-XSRF-Token: xsrfVal1 csrftoken=csrfTok2 x_xsrf_token=xKv3"
    once = _privacy.redact_ips_in_text(sample)
    assert once == _privacy.redact_ips_in_text(once)
    assert "[[REDACTED-IP]" not in once
    assert "v6=[REDACTED-IP]" in once
    assert "bare=[REDACTED-IP]" in once
    assert "lan=[fe80::1%eth0]" in once
    for leak in ("2001:db8::1", "2001:db8::2", "xsrfVal1", "csrfTok2", "xKv3"):
        assert leak not in once

    for imds in ("168.63.129.16", "192.0.0.192", "metadata.azure.internal", "metadata.tencentyun.com", "nas.local"):
        assert http_security_header_auditor._validate_external_target_url(f"http://{imds}/") is not None
        assert port_vulnerability_scanner.execute_port_vulnerability_scanner(target_host=imds, ports=[80])["status"] == "blocked"
        with pytest.raises(ValueError, match="Refusing"):
            tls_cert_transparency_auditor.execute_tls_cert_transparency_auditor(hostname=imds, port=443)
        assert whois_asn_lookup.execute_whois_asn_lookup(query=imds)["status"] == "blocked"
        axfr_res = dns_zone_transfer_checker.execute_dns_zone_transfer_checker(domain="example.com", nameservers=[imds])
        assert axfr_res["results"][0]["error"] is not None


def test_cycle_412_apikey_axfr_all_ips_email_domain_norm_cve_banners_and_port_dedup(monkeypatch) -> None:
    """Verify ApiKey/Api-Key redaction, AXFR sequence+dual-stack SSRF guards, email domain trailing-dot/whitespace norm, OpenSSH/Apache space banners, and port type+dedup."""
    import socket as _sock
    from recon_osint.tools import (
        _privacy,
        cve_service_correlator,
        dns_zone_transfer_checker,
        email_osint_harvester,
        port_vulnerability_scanner,
    )

    # 1. ApiKey / Api-Key scrubbing + idempotence + --api-key separation
    sample = (
        "Authorization: ApiKey Secret~Key_987654 "
        "Proxy-Authorization: Api-Key Proxy~Secret_1234 "
        "standalone ApiKey standAlone~Key12345 "
        "--api-key cliSecret99"
    )
    once = _privacy.redact_ips_in_text(sample)
    assert once == _privacy.redact_ips_in_text(once)
    for leak in ("Secret~Key_987654", "Proxy~Secret_1234", "standAlone~Key12345", "cliSecret99"):
        assert leak not in once

    # 2. DNS AXFR rejects scalar str nameservers, .localdomain, and dual-stack IMDS secondary IP
    bad_ns = dns_zone_transfer_checker.execute_dns_zone_transfer_checker(domain="example.com", nameservers="8.8.8.8")  # type: ignore[arg-type]
    assert bad_ns["status"] == "error"
    loc_ns = dns_zone_transfer_checker.execute_dns_zone_transfer_checker(domain="example.com", nameservers=["ns.localdomain"])
    assert loc_ns["results"][0]["nameserver"] == "[BLOCKED]"
    with monkeypatch.context() as mp:
        mp.setattr(
            dns_zone_transfer_checker.socket,
            "getaddrinfo",
            lambda *_a, **_k: [
                (_sock.AF_INET, _sock.SOCK_STREAM, 6, "", ("93.184.216.34", 53)),
                (_sock.AF_INET, _sock.SOCK_STREAM, 6, "", ("169.254.169.254", 53)),
            ],
        )
        dual_res = dns_zone_transfer_checker.execute_dns_zone_transfer_checker(domain="example.com", nameservers=["dual.example.net"])
        assert "Blocked cloud metadata" in (dual_res["results"][0]["error"] or "")

    # 3. Email harvester filter_domain normalizes whitespace/trailing dots/case
    extracted = email_osint_harvester.extract_emails_from_text("Contact: Alice@Example.COM and bob@other.org", filter_domain=" Example.COM. ")
    assert extracted == ["alice@example.com"]

    # 4. CVE correlator recognizes space/slash banners cleanly
    ssh_res = cve_service_correlator.execute_cve_service_correlator(banner="OpenSSH 9.2p1 Debian-2")
    assert ssh_res["matched_service"] == "OpenSSH"
    assert ssh_res["extracted_version"] == "9.2p1"
    assert ssh_res["vulnerabilities_matched_count"] >= 1
    apa_res = cve_service_correlator.execute_cve_service_correlator(banner="Apache 2.4.49 (Unix)")
    assert apa_res["matched_service"] == "Apache"
    assert any(v["cve"] == "CVE-2021-41773" for v in apa_res["vulnerabilities"])

    # 5. Port scanner rejects scalar int/str ports and deduplicates duplicate port entries
    assert port_vulnerability_scanner.execute_port_vulnerability_scanner(target_host="127.0.0.1", ports="80")["status"] == "error"  # type: ignore[arg-type]
    with monkeypatch.context() as mp:
        mp.setattr(port_vulnerability_scanner, "scan_single_port", lambda h, p, timeout=1.0: {"port": p, "service": "HTTP", "open": True, "latency_ms": 1.0, "banner": None})
        dedup_res = port_vulnerability_scanner.execute_port_vulnerability_scanner(target_host="127.0.0.1", ports=[80, 80, 443])
        assert dedup_res["total_ports_scanned"] == 2
        assert dedup_res["open_ports_count"] == 2


def test_cycle_436_cli_flags_cross_origin_redirect_port_ssrf_subdomain_seq_and_nginx(monkeypatch) -> None:
    """Verify hyphenated prose preservation, single/double CLI flag redaction, cross-origin auth header stripping, direct scan_single_port SSRF guard, scalar/dedup subdomain wordlist checks, and space-delimited Nginx banner correlation."""
    import urllib.request
    from recon_osint.tools import (
        _privacy,
        cve_service_correlator,
        http_security_header_auditor,
        port_vulnerability_scanner,
        subdomain_dns_enum,
    )

    sample = (
        "prose: non-bearer header, non-basic item, non-token value, non-api-key header, non-secret value | "
        "-api-key cliTok1 -token=cliTok2 --secret cliTok3 token=ApiKey Secret~Auth99"
    )
    once = _privacy.redact_ips_in_text(sample)
    assert once == _privacy.redact_ips_in_text(once)
    for kept in ("non-bearer header", "non-basic item", "non-token value", "non-api-key header", "non-secret value", "token=ApiKey [REDACTED]"):
        assert kept in once
    for leak in ("cliTok1", "cliTok2", "cliTok3", "Secret~Auth99"):
        assert leak not in once

    handler = http_security_header_auditor._SafeRedirectHandler(allow_internal=False)
    orig_req = urllib.request.Request(
        "https://example.com/start",
        headers={"Authorization": "Bearer secretTok", "Cookie": "sid=abc", "Accept": "text/html"},
    )
    redir_req = handler.redirect_request(orig_req, None, 302, "Found", {}, "https://cdn.example.org/next")
    assert redir_req is not None
    assert "Authorization" not in redir_req.headers
    assert "Cookie" not in redir_req.headers
    assert redir_req.headers.get("Accept") == "text/html"

    with monkeypatch.context() as mp:
        called = {"socket": False}
        mp.setattr(port_vulnerability_scanner.socket, "socket", lambda *a, **k: called.__setitem__("socket", True))
        imds_direct = port_vulnerability_scanner.scan_single_port("169.254.169.254", 80)
        assert imds_direct["open"] is False
        assert "Blocked" in (imds_direct.get("error") or "")
        assert called["socket"] is False

    scalar_sub = subdomain_dns_enum.execute_subdomain_dns_enum(domain="example.com", wordlist="www", check_wildcard=False)  # type: ignore[arg-type]
    assert scalar_sub["status"] == "error"
    with monkeypatch.context() as mp:
        seen_hosts = []
        def _fake_resolve(fqdn):
            seen_hosts.append(fqdn)
            return "93.184.216.34"
        mp.setattr(subdomain_dns_enum.socket, "gethostbyname", _fake_resolve)
        sub_res = subdomain_dns_enum.execute_subdomain_dns_enum(domain="example.com", wordlist=["www", "WWW", "api"], check_wildcard=False)
        assert sub_res["discovered_count"] == 2
        assert seen_hosts == ["www.example.com", "api.example.com"]
        assert sub_res["discovered_subdomains"][0]["ip"] == "[REDACTED-IP]"

    ngx_res = cve_service_correlator.execute_cve_service_correlator(banner="nginx 1.18.0 (Ubuntu)")
    assert ngx_res["matched_service"] == "Nginx"
    assert ngx_res["extracted_version"] == "1.18.0"
    assert any(v["cve"] == "CVE-2021-23017" for v in ngx_res["vulnerabilities"])


def test_cycle_461_hyphen_bearer_rfc5782_dnsbl_policy_and_tls_zone_sni(monkeypatch) -> None:
    """Verify hyphenated prose & non-secret KV guards, RFC 5782 multi-record DNSBL policy filtering, and IPv6 %zone stripping in TLS SNI."""
    import socket
    import ssl
    from recon_osint.tools import (
        _privacy,
        ip_reputation_aggregator as rep_mod,
        tls_cert_transparency_auditor as tls_mod,
    )

    sample = (
        "notes: non-bearer check-up, basic check-up complete, token pre-flight passed, "
        "apikey rotation schedule, api-key read-only mode, non-secret=keepme, non-token=safe | "
        "real node[foo-Bearer tokNode88] Basic Secret-Auth99 Api-Key ab_cd12 secret=topSecret12"
    )
    once = _privacy.redact_ips_in_text(sample)
    assert once == _privacy.redact_ips_in_text(once)
    for kept in (
        "non-bearer check-up",
        "basic check-up complete",
        "token pre-flight passed",
        "apikey rotation schedule",
        "api-key read-only mode",
        "non-secret=keepme",
        "non-token=safe",
    ):
        assert kept in once
    for secret in ("tokNode88", "Secret-Auth99", "ab_cd12", "topSecret12"):
        assert secret not in once

    assert rep_mod._is_valid_dnsbl_listing("127.0.1.5") is True
    assert rep_mod._is_valid_dnsbl_listing("127.0.0.1") is False
    assert rep_mod._is_valid_dnsbl_listing("127.255.255.254") is False

    with monkeypatch.context() as mp:
        mp.setattr(
            socket,
            "getaddrinfo",
            lambda _h, _p, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.255.255.254", 0))],
        )
        policy_hit = rep_mod.query_single_dnsbl("34.216.184.93", "zen.spamhaus.org", timeout=0.5)
        assert policy_hit["listed"] is False
        assert policy_hit.get("policy_blocked") is True

        mp.setattr(
            socket,
            "getaddrinfo",
            lambda _h, _p, **kw: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.255.255.252", 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.1.5", 0)),
            ],
        )
        multi_hit = rep_mod.query_single_dnsbl("34.216.184.93", "zen.spamhaus.org", timeout=0.5)
        assert multi_hit["listed"] is True
        assert multi_hit["return_code"] == "127.0.1.5"

    with monkeypatch.context() as mp:
        mp.setattr(socket, "gethostbyname", lambda _q: "127.0.0.1")
        lo_hit = rep_mod.query_single_dnsbl("34.216.184.93", "bl.spamcop.net", timeout=0.5)
        assert lo_hit["listed"] is False

    captured_conn: list[tuple[str, int]] = []
    captured_sni: list[str] = []

    class _DummySock:
        def __enter__(self): return self
        def __exit__(self, *a): return False

    class _DummySSLSock:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def getpeercert(self): return {"subjectAltName": [("DNS", "dns.google")], "issuer": ((("commonName", "Test CA"),),), "notBefore": "", "notAfter": ""}
        def cipher(self): return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        def version(self): return "TLSv1.3"

    with monkeypatch.context() as mp:
        mp.setattr(
            tls_mod.socket,
            "create_connection",
            lambda addr, timeout=3.0: captured_conn.append(addr) or _DummySock(),
        )
        mp.setattr(
            ssl.SSLContext,
            "wrap_socket",
            lambda self, sock, server_hostname=None: captured_sni.append(server_hostname) or _DummySSLSock(),
        )
        tls_res = tls_mod.execute_tls_cert_transparency_auditor(hostname="[2001:4860:4860::8888%eth0]", port=443)
        assert tls_res["status"] == "success"
        assert tls_res["live_tls_captured"] is True
        assert captured_conn == [("2001:4860:4860::8888%eth0", 443)]
        assert captured_sni == ["2001:4860:4860::8888"]


def test_cycle_481_hyphen_kv_compound_cors_null_and_tls_proxy_signatures() -> None:
    """Verify non-secret=keepme preservation, hyphen-compound secret redaction, CORS null penalties, and expanded TLS proxy signatures."""
    from recon_osint.tools._privacy import redact_ips_in_text
    from recon_osint.tools import http_security_header_auditor as hdr_aud
    from recon_osint.tools import tls_cert_transparency_auditor as tls_aud

    sample = (
        "non-secret=keepme non-token=safe non-password=keep non-auth=keep "
        "basic check-up complete token pre-flight passed api-key read-only mode "
        "node[foo-Bearer tokNode88] Basic Secret-Auth99 Api-Key ab_cd12 "
        "app-token=\"HyphenTok88\" helper-203.0.113.77-token=secretVal99.cmd secret=RealPass12"
    )
    cleaned = redact_ips_in_text(sample)
    assert redact_ips_in_text(cleaned) == cleaned
    for kept in (
        "non-secret=keepme",
        "non-token=safe",
        "non-password=keep",
        "non-auth=keep",
        "basic check-up complete",
        "token pre-flight passed",
        "api-key read-only mode",
    ):
        assert kept in cleaned
    for leak in ("tokNode88", "Secret-Auth99", "ab_cd12", "HyphenTok88", "secretVal99", "RealPass12", "203.0.113.77"):
        assert leak not in cleaned
    assert "node[foo-Bearer [REDACTED]]" in cleaned
    assert 'app-token="[REDACTED]"' in cleaned
    assert "helper-[REDACTED-IP]-token=[REDACTED]" in cleaned
    assert "secret=[REDACTED]" in cleaned

    cors_cred = hdr_aud.audit_headers_dictionary({
        "Strict-Transport-Security": "max-age=31536000",
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=()",
        "Access-Control-Allow-Origin": "null",
        "Access-Control-Allow-Credentials": "true",
    })
    assert cors_cred["score"] == 85
    assert any("Untrusted 'null' Access-Control-Allow-Origin" in w["issue"] for w in cors_cred["weaknesses"])

    cors_low = hdr_aud.audit_headers_dictionary({
        "Strict-Transport-Security": "max-age=31536000",
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=()",
        "Access-Control-Allow-Origin": "NULL",
    })
    assert cors_low["score"] == 92
    assert any("Permissive 'null' Access-Control-Allow-Origin" in w["issue"] for w in cors_low["weaknesses"])

    assert tls_aud.detect_tls_interception({"organizationName": "Sophos UTM Web Proxy"}) == "Sophos SSL Inspection"
    assert tls_aud.detect_tls_interception({"commonName": "mitmproxy"}) == "mitmproxy SSL Inspection"
    assert tls_aud.detect_tls_interception({"organizationName": "PortSwigger Burp Suite"}) == "PortSwigger Burp CA"


def test_cycle_503_query_amp_weak_cipher_csp_xfo_and_email_version_filter() -> None:
    """Verify & delimiter in _privacy, boundary-safe weak TLS ciphers, CSP/XFO directive checks, and package-version email filtering."""
    from recon_osint.tools._privacy import redact_ips_in_text
    from recon_osint.tools.email_osint_harvester import extract_emails_from_text
    from recon_osint.tools.http_security_header_auditor import audit_headers_dictionary
    from recon_osint.tools.tls_cert_transparency_auditor import _WEAK_TLS_CIPHER_RE

    # 1. URL query parameter preservation on token/auth redaction
    raw = "https://recon.example.org/cb?auth=SecToken99&keep=1"
    cleaned = redact_ips_in_text(raw)
    assert redact_ips_in_text(cleaned) == cleaned
    assert "SecToken99" not in cleaned
    assert "auth=[REDACTED]&keep=1" in cleaned

    # 2. Boundary-aware weak TLS ciphers
    for weak in ("EXP-RC4-MD5", "ADH-AES256-SHA", "AECDH-AES128-SHA", "DES-CBC3-SHA", "RC2-CBC-MD5"):
        assert _WEAK_TLS_CIPHER_RE.search(weak) is not None
    for strong in ("TLS_AES_256_GCM_SHA384", "ECDHE-RSA-AES256-GCM-SHA384"):
        assert _WEAK_TLS_CIPHER_RE.search(strong) is None

    # 3. CSP data:/http: script-src & weak X-Frame-Options directives
    res = audit_headers_dictionary({
        "Strict-Transport-Security": "max-age=31536000",
        "Content-Security-Policy": "default-src 'self'; script-src 'self' data: http:",
        "X-Frame-Options": "ALLOW-FROM https://evil.example",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=()",
    })
    issues = " | ".join(w["issue"] for w in res["weaknesses"])
    assert "http:" in issues and "data:" in issues
    assert "DENY or SAMEORIGIN" in issues
    assert res["score"] == 87

    # 4. Email harvester rejects package versions & font/css/js assets while extracting real mailboxes
    emails = extract_emails_from_text(
        "Bundles: react@18.2.0 lodash@4.17.21 font@main.woff2 bundle@app.css sec@example.org admin@mail.example.org"
    )
    assert emails == ["admin@mail.example.org", "sec@example.org"]


def test_http_header_auditor_offline_reports_unknown_not_grade_f(monkeypatch):
    """A failed fetch must not be scored as a real 0/100 grade F audit of the target."""
    import urllib.request

    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda *_a, **_kw: (_ for _ in ()).throw(OSError("network unreachable")),
    )
    res = execute_http_security_header_auditor(url="https://unreachable.invalid")
    assert res["status"] == "error"
    assert res["live_headers_captured"] is False
    assert res["headers_assessed"] is False
    assert res["score"] is None
    assert res["grade"] == "UNKNOWN"
    assert res["missing_headers"] == []
    assert res["present_headers"] == []
    assert res["weaknesses"] == []
    assert len(res["unassessed_headers"]) == 6


def test_http_header_auditor_blocked_target_is_unassessed():
    """SSRF-blocked targets are not scored either: nothing was measured."""
    res = execute_http_security_header_auditor(url="http://127.0.0.1:8080/health")
    assert res["status"] == "blocked"
    assert res["headers_assessed"] is False
    assert res["score"] is None
    assert res["grade"] == "UNKNOWN"


def test_header_auditor_cli_exits_nonzero_when_unassessed(monkeypatch, capsys):
    import urllib.request

    from recon_osint.tools.http_security_header_auditor import main as header_main

    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda *_a, **_kw: (_ for _ in ()).throw(OSError("network unreachable")),
    )
    assert header_main(["--url", "https://unreachable.invalid"]) == 2
    err = capsys.readouterr().err
    assert "FAILED" in err
    assert "No score or grade issued" in err


def test_fingerprinter_requires_input_and_reports_fetch_failure(monkeypatch, capsys):
    import urllib.request

    from recon_osint.tools.web_tech_stack_fingerprinter import main as fp_main

    empty = execute_web_tech_stack_fingerprinter()
    assert empty["status"] == "error"
    assert empty["technologies"] == []
    assert empty["technologies_found_count"] == 0
    assert "No input supplied" in empty["error"]

    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda *_a, **_kw: (_ for _ in ()).throw(OSError("network unreachable")),
    )
    failed = execute_web_tech_stack_fingerprinter(url="https://unreachable.invalid")
    assert failed["status"] == "error"
    assert failed["live_fetch"] is False
    assert failed["headers_captured"] is False
    assert failed["technologies"] == []

    assert fp_main(["--url", "https://unreachable.invalid"]) == 2
    err = capsys.readouterr().err
    assert "FAILED" in err
    assert "nothing was measured" in err








