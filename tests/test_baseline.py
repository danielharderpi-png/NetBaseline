"""Unit tests for baseline persistence, known devices, and diff engine."""

import tempfile
import unittest

from baseline import BaselineStore, diff_audits, normalize_mac


class TestBaselineAndDiff(unittest.TestCase):
    def test_normalize_mac(self) -> None:
        self.assertEqual(normalize_mac("aa-bb-cc-11-22-33"), "AA:BB:CC:11:22:33")
        self.assertEqual(normalize_mac("00:00:00:00:00:00"), "")
        self.assertEqual(normalize_mac("invalid"), "")

    def test_store_and_diff_engine(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = BaselineStore(tmp)

            # Settings round-trip
            store.save_settings({"theme": "light", "auditor_name": "Daniel"})
            loaded_settings = store.load_settings()
            self.assertEqual(loaded_settings["theme"], "light")
            self.assertEqual(loaded_settings["auditor_name"], "Daniel")

            # Known device round-trip
            store.set_device_meta("aa:bb:cc:dd:ee:01", "192.168.1.10", label="Reception PC", notes="Front desk", trusted=True)
            meta = store.get_device_meta("AA-BB-CC-DD-EE-01")
            self.assertEqual(meta["label"], "Reception PC")
            self.assertTrue(meta["trusted"])

            base_audit = {
                "timestamp": "2026-12-01T10:00:00",
                "target": "192.168.1.0/24",
                "profile": "standard",
                "gateway": {"ip": "192.168.1.1", "compromised": False},
                "network_summary": {"score": 92, "grade": "A", "total_risks": 1},
                "devices": [
                    {
                        "ip": "192.168.1.10",
                        "mac": "AA:BB:CC:DD:EE:01",
                        "vendor": "Dell Inc.",
                        "hostname": "RECEPTION",
                        "open_ports": {443: {"service": "HTTPS"}},
                        "risk": {"score": 100},
                    },
                    {
                        "ip": "192.168.1.20",
                        "mac": "AA:BB:CC:DD:EE:02",
                        "vendor": "HP Inc.",
                        "hostname": "PRINTER",
                        "open_ports": {631: {"service": "IPP"}},
                        "risk": {"score": 98},
                    },
                ],
            }
            saved_path = store.save_baseline(base_audit, name="office_base")
            self.assertEqual(len(store.list_baselines()), 1)
            loaded_base = store.load_baseline(saved_path)

            curr_audit = {
                "timestamp": "2026-12-01T11:00:00",
                "target": "192.168.1.0/24",
                "profile": "standard",
                "gateway": {"ip": "192.168.1.1", "compromised": True},
                "network_summary": {"score": 68, "grade": "C", "total_risks": 3},
                "devices": [
                    {
                        "ip": "192.168.1.15",  # IP moved
                        "mac": "AA:BB:CC:DD:EE:01",
                        "vendor": "Dell Inc.",
                        "hostname": "RECEPTION",
                        "open_ports": {443: {"service": "HTTPS"}, 3389: {"service": "RDP"}},
                        "risk": {"score": 86},
                    },
                    {
                        "ip": "192.168.1.99",
                        "mac": "AA:BB:CC:DD:EE:99",
                        "vendor": "Espressif",
                        "hostname": "ROGUE-ESP",
                        "open_ports": {1883: {"service": "MQTT"}},
                        "risk": {"score": 86},
                    },
                ],
            }

            diff = diff_audits(loaded_base, curr_audit)
            self.assertEqual(diff["score_delta"], -24)
            self.assertTrue(diff["gateway_regressed"])
            self.assertEqual(len(diff["new_devices"]), 1)
            self.assertEqual(diff["new_devices"][0]["ip"], "192.168.1.99")
            self.assertEqual(len(diff["missing_devices"]), 1)
            self.assertEqual(diff["missing_devices"][0]["ip"], "192.168.1.20")
            self.assertEqual(len(diff["changed_devices"]), 1)
            self.assertTrue(diff["changed_devices"][0]["ip_changed"])
            self.assertEqual(diff["changed_devices"][0]["ports_opened"][0]["port"], 3389)


if __name__ == "__main__":
    unittest.main()
