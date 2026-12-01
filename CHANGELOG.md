# Changelog

All notable changes to **NetBaseline** are documented in this file.

## [2.0.0] - 2026-12-01

### Added
- **True Baseline Snapshots & Drift Comparison Engine (`baseline.py`, `ui/diff_view.py`)**: Save `.netbaseline.json` snapshots locally or export them, and compare scans by normalized MAC address (with IP fallback) to detect rogue/new devices, missing devices, IP changes, newly opened ports, remediated ports, and posture score deltas.
- **Weighted Risk Scoring & Executive Grading (`scoring.py`)**: 5-tier severity system (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `SECURE`), 0–100 device and network posture scores (`A+` through `F`), and an automatically grouped **Prioritized Remediation Roadmap**.
- **Scan Profiles & 32-Port Catalog (`translator.py`)**: Choose between **Quick** (14 core ports), **Standard** (24 SMB ports), and **Deep** (32 full ports including databases, MQTT, WinRM, Docker API, Elasticsearch, and MongoDB).
- **True UDP & Name Discovery (`scanner.py`)**: Real UDP/161 SNMPv1/v2c read-only community check (`public`/`private`), UDP/53 DNS open-recursion check, UDP/1900 UPnP/SSDP discovery, and UDP/137 NetBIOS (`NBSTAT`) hostname resolution fallback.
- **TLS Certificate & HTTP Header Inspection (`scanner.py`)**: Inspect HTTPS/LDAPS/WinRM-HTTPS certificates for expired, expiring (<30 days), self-signed, or legacy TLS protocols; detect safe `HTTP -> HTTPS` redirects to eliminate false positives.
- **Interface & Target CIDR Picker**: Auto-detect active IPv4 network adapters with true CIDR subnet masks (fixing the `/24` assumption) plus custom CIDR, IP range (`192.168.1.1-50`), or comma-separated target support, with graceful TCP-sweep fallback when Npcap is unavailable.
- **Known Devices Registry & Notes**: Assign friendly labels, auditor notes, and `TRUSTED` status to MAC addresses persisted across scans.
- **Multi-Format Executive Reporting (`report.py`, `exporters.py`)**:
  - Redesigned branded ReportLab PDF with NetBaseline logo, client metadata dialog, KPI posture strip, remediation roadmap, wrapped table cells (no text overflow), optional baseline diff summary, optional Plain-English Client Appendix, and `Page X of Y` footers.
  - Self-contained interactive HTML report (with search, severity pills, Dark/Light toggle, and Client Plain-English Mode).
  - Excel-ready UTF-8 BOM CSV inventory and portable JSON baseline export.
- **UI & Quality-of-Life Overhaul (`ui/`, `main.py`)**: Multi-view navigation (Dashboard, Baseline Diff, History & Known Devices, Settings & Diagnostics), Dark/Light theme option, search & severity filter pills, sorting, Client Mode switch, Expand/Collapse All, quick actions (`Copy IP`, `Copy MAC`, `Web UI`, `Label/Trust`, `Re-scan`), scan cancellation, elapsed timer, keyboard shortcuts (`Ctrl+R`, `Ctrl+F`, `Ctrl+E`, `Esc`), and GitHub release update checker.
- **Automated Test Suite (`tests/`)**: Unit and integration tests covering scoring, context-aware findings, baseline diffing, target parsing, classification, banner grabbing, and PDF/HTML/CSV/JSON exports.

### Fixed
- Fixed SNMP (161) previously being probed as TCP instead of UDP.
- Fixed offline OUI vendor lookup cache path resolution inside PyInstaller bundles.
- Fixed hardcoded `/24` subnet calculation and added thread-safe telemetry locking.
- Fixed PDF table cell overflow on long hostnames, banners, or share lists.

## [1.0.0] - 2026-09-22
- Initial desktop release with Scapy Layer-2 ARP discovery, 14-port TCP sweep, gateway default credential check, SMB null-session testing, CustomTkinter dark UI, Layman translator, and basic ReportLab PDF export.
