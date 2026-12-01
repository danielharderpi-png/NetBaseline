"""Integration tests for PDF, HTML, CSV, and JSON report exporters."""

import csv
import json
from pathlib import Path
import tempfile
import unittest

from baseline import diff_audits
from exporters import export_csv_inventory, export_html_report, export_json_baseline
from report import build_pdf_report
from scoring import score_device, score_network
from translator import evaluate_port_finding


class TestReportExporters(unittest.TestCase):
    def _sample_audit(self) -> dict:
        f_smb = evaluate_port_finding(445, {
            "service": "SMB",
            "protocol": "tcp",
            "anonymous_shares": ["PublicShare", "FinanceArchive_With_Very_Long_Name_For_Wrap_Testing"],
            "details": "Anonymous Access: PublicShare, FinanceArchive_With_Very_Long_Name_For_Wrap_Testing",
        })
        f_rdp = evaluate_port_finding(3389, {"service": "RDP", "protocol": "tcp", "banner": "RDP-NLA-Active"})
        f_http = evaluate_port_finding(80, {"service": "HTTP", "protocol": "tcp", "redirects_to_https": True, "details": "Redirects -> HTTPS"})

        dev1 = {
            "ip": "192.168.1.10",
            "mac": "AA:BB:CC:11:22:33",
            "vendor": "Synology Incorporated",
            "hostname": "OFFICE-NAS-01.local",
            "device_type": "Network Attached Storage (NAS)",
            "confidence": "High",
            "latency_ms": 1.8,
            "custom_label": "Primary File Server",
            "notes": "Verify guest access policy on Finance share.",
            "trusted": True,
            "open_ports": {
                445: {"service": "SMB", "protocol": "tcp", "details": f_smb["evidence"]},
                3389: {"service": "RDP", "protocol": "tcp", "banner": "RDP-NLA-Active"},
            },
            "findings": [f_smb, f_rdp],
            "risk": score_device([f_smb, f_rdp]),
        }
        dev2 = {
            "ip": "192.168.1.25",
            "mac": "11:22:33:44:55:66",
            "vendor": "HP Inc.",
            "hostname": "HP-LASERJET",
            "device_type": "Network Printer / Scanner",
            "confidence": "High",
            "latency_ms": 3.4,
            "custom_label": "",
            "notes": "",
            "trusted": False,
            "open_ports": {80: {"service": "HTTP", "protocol": "tcp", "redirects_to_https": True}},
            "findings": [f_http],
            "risk": score_device([f_http]),
        }
        gw = {"ip": "192.168.1.1", "compromised": False, "upnp_exposed": True, "status_text": "[NO FINDINGS] Gateway protected."}
        devices = [dev1, dev2]
        return {
            "timestamp": "2026-12-01T11:30:00",
            "target": "192.168.1.0/24",
            "profile": "standard",
            "duration_seconds": 4.2,
            "total_devices": 2,
            "gateway": gw,
            "network_summary": score_network(devices, gw),
            "devices": devices,
        }

    def test_all_exports(self) -> None:
        audit = self._sample_audit()
        diff = diff_audits(audit, audit)
        meta = {
            "client_name": "Acme Clinic",
            "site_name": "Downtown Office",
            "auditor": "Daniel Harder",
            "notes": "Quarterly baseline check.",
        }

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            pdf_path = tmp_dir / "report.pdf"
            build_pdf_report(audit, filename=str(pdf_path), metadata=meta, diff_data=diff, include_layman=True)
            pdf_bytes = pdf_path.read_bytes()
            self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
            self.assertGreater(len(pdf_bytes), 3000)

            html_path = tmp_dir / "report.html"
            export_html_report(audit, filename=str(html_path), metadata=meta, diff_data=diff)
            html_text = html_path.read_text(encoding="utf-8")
            self.assertIn("Acme Clinic", html_text)
            self.assertIn("OFFICE-NAS-01.local", html_text)

            csv_path = tmp_dir / "inventory.csv"
            export_csv_inventory(audit, filename=str(csv_path))
            with open(csv_path, encoding="utf-8-sig", newline="") as fh:
                rows = list(csv.reader(fh))
            self.assertEqual(len(rows), 3)  # header + 2 devices
            self.assertEqual(rows[1][0], "192.168.1.10")

            json_path = tmp_dir / "baseline.netbaseline.json"
            export_json_baseline(audit, filename=str(json_path), label="Acme Q4")
            parsed = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["schema_version"], "2.0")
            self.assertEqual(parsed["baseline_label"], "Acme Q4")
            self.assertEqual(len(parsed["devices"]), 2)


if __name__ == "__main__":
    unittest.main()
