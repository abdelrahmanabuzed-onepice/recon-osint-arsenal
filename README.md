# Recon OSINT Arsenal

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776ab)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Portfolio Hub](https://img.shields.io/badge/Portfolio-recon--osint--arsenal-0ea5e9)](https://abdelrahmanabuzed-onepice.github.io/#recon-osint-arsenal)

> **Authorization Notice:** Only run active port scans, subdomain enumeration, or zone transfer checks against domains and infrastructure you own or have explicit **written authorization** to test.

A modular Python reconnaissance and open-source intelligence gathering suite engineered for network mapping, security header analysis, DNS enumeration, and threat surface auditing.

## Architecture

```text
[ Target Ingestion ]
  │   ├── Domain Names & Hostnames
  │   ├── Autonomous System Numbers (ASN) & IP Subnets
  │   └── Live Web Endpoints & Service Banners
  ▼
[ Recon & OSINT Processing Engines ]
  │   ├── Multi-Threaded TCP Connect Port Scanner
  │   ├── Subdomain DNS Enumerator & Wildcard Detector
  │   ├── HTTP Security Header Posture Scorer
  │   ├── TLS Certificate Transparency & SAN Extractor
  │   ├── Web Technology Stack Fingerprinter
  │   ├── Corporate Email & Domain Mention Harvester
  │   ├── DNS AXFR Zone Transfer Auditor
  │   ├── CVE Service Banner Correlator
  │   ├── WHOIS & RDAP Routing Query Client
  │   └── DNSBL IP Threat Reputation Aggregator
  ▼
[ Intelligence Deliverables ]
  ├── Real-time Terminal Operator Telemetry
  ├── Attack Surface Posture Scores & Risk Grades
  └── Structured JSON Reconnaissance Snapshots
```

## Tool Inventory

| Tool | Module | Description |
|---|---|---|
| Port Scanner | `port_vulnerability_scanner.py` | Multi-threaded TCP connect scanner with banner grabbing and latency measurement |
| Subdomain Enumerator | `subdomain_dns_enum.py` | Discovers subdomains via wordlist DNS resolution with wildcard detection |
| Header Auditor | `http_security_header_auditor.py` | Evaluates HTTP headers (HSTS, CSP, X-Frame-Options) and computes security grades |
| WHOIS / ASN Lookup | `whois_asn_lookup.py` | Queries RDAP endpoints for IP CIDR ranges, network names, and organization info |
| TLS Cert Auditor | `tls_cert_transparency_auditor.py` | Extracts SSL/TLS certificates, SAN extensions, and expiration dates |
| Tech Fingerprinter | `web_tech_stack_fingerprinter.py` | Inspects headers and HTML signatures to identify frameworks and servers |
| Email Harvester | `email_osint_harvester.py` | Scrapes public endpoints for corporate emails and domain contact mentions |
| Zone Transfer Checker | `dns_zone_transfer_checker.py` | Tests authoritative nameservers for misconfigured DNS AXFR zone transfers |
| CVE Correlator | `cve_service_correlator.py` | Matches service banner versions against known CVE vulnerability patterns |
| IP Reputation Aggregator | `ip_reputation_aggregator.py` | Queries multiple DNSBL blocklists to assess IP threat levels |

## Quickstart

### Installation

```bash
git clone https://github.com/abdelrahmanabuzed-onepice/recon-osint-arsenal.git
cd recon-osint-arsenal
pip install -e .
```

### Usage Examples

Run via unified CLI dispatcher:

```bash
# Display CLI help
recon-cli --help

# Scan target ports
recon-cli port-scan --host example.com --ports 80 443 8080

# Audit HTTP security headers
recon-cli headers --url https://example.com

# Enumerate subdomains
recon-cli subdomain --domain example.com
```

Or execute individual tool scripts directly:

```bash
python src/recon_osint/tools/http_security_header_auditor.py --url https://example.com
```

## Testing

Execute the unit test suite using pytest:

```bash
pytest tests/
```

## Author & Bilingual Summary (نبذة عربية)

Abdelrahman Abouzed — [GitHub `@abdelrahmanabuzed-onepice`](https://github.com/abdelrahmanabuzed-onepice) • [Portfolio Hub (`#recon-osint-arsenal`)](https://abdelrahmanabuzed-onepice.github.io/#recon-osint-arsenal) • [BugHunter AI](https://github.com/abdelrahmanabuzed-onepice/bughunter-ai) • [NetSentinel Command](https://github.com/abdelrahmanabuzed-onepice/netsentinel-command).

**بالعربية:** مجموعة أدوات استطلاع المصادر المفتوحة وفحص شهادات TLS وترويسات الأمان وسجلات DNS مع حارس منع SSRF وحجب العناوين العامة (`[REDACTED-IP]`).
