# **NetBaseline**

**Non-Destructive SMB Network Security & Baseline Auditor (`v2.0.0`)**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](https://www.python.org/downloads/)
[![Platform: Windows](https://img.shields.io/badge/Platform-Windows-0078D6.svg)](#quick-start-from-source)
[![Release](https://img.shields.io/github/v/release/danielharderpi-png/NetBaseline)](https://github.com/danielharderpi-png/NetBaseline/releases)

**NetBaseline** is a standalone, local-first desktop security auditing engine engineered for small-to-medium businesses, clinics, offices, and IT consultants. It performs fast, strictly read-only discovery sweeps across local networks to uncover exposed services, weak gateway defaults, TLS hygiene issues, and configuration drift over time—translating every technical finding into **plain-English client explanations** and **executive-ready deliverables**.

![NetBaseline v2.0 Live Demo](docs/demo.gif)

---

## What's New in v2.0.0

* **True Baseline Snapshots & Drift Comparison (`Baseline Diff`)**: Save `.netbaseline.json` snapshots automatically or on demand and compare scans by normalized MAC address to spot **new/rogue devices**, **offline assets**, **IP changes**, **newly opened ports**, **remediated services**, and **score deltas**.
* **Weighted Risk Scoring & Posture Grading (`A+` to `F`)**: 5-tier severity model (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `SECURE`), 0–100 host/network scores, and an automatically grouped **Prioritized Remediation Roadmap**.
* **3 Scan Profiles & 32-Port Protocol Catalog**:
  * **Quick (14 ports)**: Core admin, web, SMB, printer, camera, and remote access ports.
  * **Standard (24 ports)**: Recommended SMB profile adding databases (`MSSQL`, `MySQL`, `PostgreSQL`, `Redis`), `MQTT`, `VNC`, `LDAP`, `SNMP`, `DNS`, and `UPnP/SSDP`.
  * **Deep (32 ports)**: Full sweep adding `POP3`, `IMAP`, `LDAPS`, `WinRM (5985/5986)`, unauthenticated `Docker API (2375)`, `Elasticsearch (9200)`, and `MongoDB (27017)`.
* **True UDP & Hostname Discovery**: Active read-only **UDP/161 SNMP** community checks (`public`/`private`), **UDP/53 DNS** open-recursion checks, **UDP/1900 UPnP/SSDP** discovery, and **UDP/137 NetBIOS (`NBSTAT`)** hostname fallback.
* **TLS Certificate & HTTP Intelligence**: Inspects HTTPS/LDAPS/WinRM-HTTPS certificates for **expired**, **expiring (<30 days)**, **self-signed**, or **deprecated TLS (1.0/1.1)** protocols, and detects safe `HTTP -> HTTPS` redirects without false positives.
* **Adapter & Custom CIDR Selector**: Auto-detects active IPv4 interfaces with real subnet masks (no longer locked to `/24`) and supports CIDR, IP ranges (`192.168.1.1-50`), or comma-separated lists, with automatic TCP-sweep fallback if Npcap is unavailable.
* **Executive Multi-Format Deliverables**:
  * **Branded PDF Report** with NetBaseline logo, client/site/auditor metadata, KPI posture summary, remediation roadmap, wrapped inventory tables, optional baseline drift summary, and optional plain-English appendix.
  * **Interactive HTML Report** (offline single-file deliverable with live search, severity filters, Dark/Light mode, and Client Plain-English toggle).
  * **Excel-Ready CSV** and **Portable JSON Baseline**.
* **Quality-of-Life Upgrades**: Search, severity pills, sorting, Client Mode switch, Expand/Collapse All, Known/Trusted Device labels & notes, per-host Quick Actions (`Copy IP`, `Copy MAC`, `Web UI`, `Label/Trust`, `Re-scan`), Dark/Light theme, scan cancellation, elapsed timer, preflight diagnostics, GitHub release update checker, and keyboard shortcuts (`Ctrl+R`, `Ctrl+F`, `Ctrl+E`, `Esc`).

See [CHANGELOG.md](CHANGELOG.md) for full release notes.

---

## Quick Start (From Source)

1. **Prerequisites**
   * Python **3.11+** (tested on Python 3.14)
   * Windows: [Npcap](https://npcap.com/) installed (recommended for Layer 2 ARP sweeps & MAC resolution; falls back cleanly to Layer 3 TCP discovery if absent)

2. **Install & Run**
   ```powershell
   git clone https://github.com/danielharderpi-png/NetBaseline.git
   cd NetBaseline
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   python main.py
   ```

3. **Run Automated Tests**
   ```powershell
   .\venv\Scripts\python.exe -m unittest discover -s tests -v
   ```

4. **Build Standalone Windows Executable (`dist\NetBaseline.exe`)**
   ```powershell
   .\build.ps1
   ```

---

## Project Architecture

```text
NetBaseline/
├── main.py              # Main CustomTkinter GUI & scan orchestration
├── scanner.py           # ARP/TCP discovery, UDP probes, HTTP/TLS/SMB & banners
├── translator.py        # 32-port catalog, scan profiles & context-aware findings
├── scoring.py           # Risk scoring, A+..F grading & remediation roadmap
├── baseline.py          # Baseline JSON persistence, known devices & diff engine
├── report.py            # Branded executive PDF generator (ReportLab)
├── exporters.py         # Interactive HTML, CSV, and JSON baseline exporters
├── version.py           # Version metadata, PyInstaller asset & data dir helpers
├── ui/                  # Modular UI views, cards, dialogs & themes
├── tests/               # Unit & integration test suite
├── docs/                # Demo media & documentation assets
├── scripts/             # Utility scripts (e.g. logo asset generator)
├── NetBaseline/logo/    # Application icons and branding assets
├── build.ps1            # Reproducible PyInstaller build + SHA-256 script
├── NetBaseline.spec     # PyInstaller packaging specification
├── CHANGELOG.md         # Release history
├── CONTRIBUTING.md      # Contribution guidelines
├── SECURITY.md          # Security policy & responsible disclosure
└── LICENSE              # MIT License
```

---

## Rules of Engagement & Legal Framework

NetBaseline is explicitly engineered to operate under strict **Rules of Engagement (ROE)**:

* **Read-Only / Non-Destructive**: Zero exploitation payloads, zero DoS/stress testing, and zero password brute-forcing beyond basic factory default credential checks on the local gateway / SNMP read-only community probes.
* **Zero Configuration Changes**: Never alters routing tables, firewall ACLs, shares, or device credentials.
* **Zero Data Extraction**: Never reads, downloads, or caches customer files, database records, or payment data.
* **Authorized Use Only**: Intended solely for networks where you hold explicit written authorization (*Authorization to Test / Scope of Work*).

---

## Contributing & Security

* **Contributing**: Pull requests and bug reports are welcome—see [CONTRIBUTING.md](CONTRIBUTING.md).
* **Security**: To report a vulnerability in NetBaseline, please follow [SECURITY.md](SECURITY.md).

---

## License

NetBaseline is released under the [MIT License](LICENSE).

---

[helloterminalio.com](https://helloterminalio.com) · [GitHub (@danielharderpi-png)](https://github.com/danielharderpi-png)
