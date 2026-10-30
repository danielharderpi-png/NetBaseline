 <div align="center">
  <img src="https://capsule-render.vercel.app/api?type=waving&color=timeGradient&height=200&section=header&text=NetBaseline&fontSize=50&animation=fadeIn&fontAlignY=38&desc=Lightweight%20SMB%20Network%20Auditor%20%7C%20Local-First%20Security&descAlignY=51&descAlign=62" />
</div>

### 🛡️ Non-Destructive SMB Network Security Baseline Auditor

NetBaseline is a standalone desktop auditing engine designed for small businesses, local clinics, and commercial environments. It conducts fast, read-only discovery scans across local network segments to identify exposed administrative interfaces, unsegmented infrastructure, and potential access control weaknesses.

Built around an **Evidence & Findings** framework, NetBaseline turns network observations into clean, executive-ready, single-page PDF reports that connect identified risks with practical remediation priorities.

---

### 🚀 Capabilities & Core Engine

* **Layer 2 Host Discovery & Hardware Resolution**
  * Automated broadcast domain calculation with `/24` subnet resolution.
  * High-speed Layer 2 ARP sweeps using **Scapy** to identify active hosts across the local network.
  * Automated OUI/MAC vendor resolution using `mac-vendor-lookup` to identify likely endpoint manufacturers, including Dell, ASRock, and other hardware vendors.

* **Perimeter & Router Gateway Hardening Checks**
  * Dynamic gateway detection using local routing tables.
  * Targeted HTTP authentication checks against administrative router portals.
  * Intelligent `401 Unauthorized` response filtering to distinguish authentication-protected interfaces from public landing and setup pages.

* **Targeted Critical Port Mapping**
  * Rapid TCP connection sweeps restricted to commonly exposed administrative services:
    * FTP (21)
    * Telnet (23)
    * SMB (445)
    * RDP (3389)
  * No fuzzing, exploitation payloads, or brute-force attempts. All checks are observational.

* **Anonymous SMB Null-Session Testing**
  * Direct probing of exposed SMB services using `pysmb`.
  * Tests for unauthenticated guest access to network storage and shared resources.

* **Automated PDF Executive Reporting**
  * Dynamically generated, single-page client-facing audit summaries using **ReportLab**.
  * Color-coded risk classifications with supporting evidence for identified credential and share exposure issues.
  * Native desktop save dialog supporting local drives, external storage, and synced Google Drive locations.

---

### 💻 Stack & Dependencies

<p align="left">
  <a href="#"><img src="https://skillicons.dev/icons?i=python,git,windows,linux,vscode&perline=15" alt="Tech Stack Icons" /></a>
</p>

* **Core Logic:** Python 3, Scapy, pysmb, Requests, mac-vendor-lookup
* **Interface:** CustomTkinter with threaded asynchronous scanning and live console output
* **Reporting:** ReportLab PDF generation engine
* **Driver Layer:** Npcap (required on Windows for raw packet capture)

---

### ⚖️ Rules of Engagement & Legal Framework

NetBaseline is designed around strict **Rules of Engagement (ROE)** to keep network assessments controlled, transparent, and non-destructive.

* **Read-Only / Non-Destructive:** No penetration testing payloads, stress testing, exploitation, or brute-force activity.
* **Zero Configuration Changes:** The auditing engine does not modify routing tables, firewall ACLs, device configurations, or credentials.
* **No Client Record Collection:** The tool does not download or retain customer records, payment information, or other business data as part of its baseline assessment.
* **Authorized Assessments Only:** Engagements are paired with an on-site *Authorization to Test & Scope of Work (SOW)* and a *Hold Harmless Agreement* establishing the authorized testing scope and engagement terms.

NetBaseline is intended for authorized assessments of networks where the operator has received explicit permission to conduct testing.

---

<div align="center">

[![Portfolio](https://img.shields.io/badge/Web-helloterminalio.com-000000?style=for-the-badge&logo=googlechrome&logoColor=white)](https://helloterminalio.com)
[![GitHub](https://img.shields.io/badge/GitHub-danielharderpi--png-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/danielharderpi-png)

</div>
