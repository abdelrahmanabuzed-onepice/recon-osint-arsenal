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
