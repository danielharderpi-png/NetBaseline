"""Unit tests for scanner target parsing, classification, OUI lookup, and local probes."""

import socket
import threading
import unittest

from scanner import (
    _build_snmp_get_packet,
    classify_device,
    grab_banner,
    lookup_mac_vendor,
    parse_target_spec,
)


class TestScannerUtils(unittest.TestCase):
    def test_parse_target_spec(self) -> None:
        self.assertEqual(parse_target_spec("192.168.1.10"), ["192.168.1.10"])
        self.assertEqual(parse_target_spec("192.168.1.1-3"), ["192.168.1.1", "192.168.1.2", "192.168.1.3"])
        self.assertEqual(len(parse_target_spec("10.0.0.0/29")), 6)
        self.assertEqual(parse_target_spec("10.0.0.1, 10.0.0.5"), ["10.0.0.1", "10.0.0.5"])
        with self.assertRaises(ValueError):
            parse_target_spec("")
        with self.assertRaises(ValueError):
            parse_target_spec("192.168.1.10-5")

    def test_classify_device(self) -> None:
        self.assertEqual(classify_device("Hikvision", "NVR-01", {554: {}})[0], "IP Camera / Surveillance")
        self.assertEqual(classify_device("Synology", "NAS", {445: {}})[0], "Network Attached Storage (NAS)")
        self.assertEqual(classify_device("Dell Inc.", "DESKTOP-123", {3389: {}})[0], "Windows Workstation / Server")
        self.assertEqual(classify_device("Hewlett Packard", "OfficeJet", {9100: {}})[0], "Network Printer / Scanner")
        self.assertEqual(classify_device("Ubiquiti Inc.", "UniFi-GW", {443: {}}, gateway_ip="192.168.1.1", ip="192.168.1.1")[0], "Perimeter Router / Gateway")

    def test_snmp_packet_and_oui_lookup(self) -> None:
        pkt = _build_snmp_get_packet("public", request_id=7)
        self.assertTrue(pkt.startswith(b"\x30"))
        self.assertIn(b"public", pkt)

        vendor = lookup_mac_vendor("00:50:56:AA:BB:CC")
        self.assertIn("VMware", vendor)

    def test_grab_banner_loopback(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def accept_once() -> None:
            try:
                conn, _ = srv.accept()
                try:
                    conn.sendall(b"220 Test-FTP-Server Ready\r\n")
                finally:
                    conn.close()
            finally:
                srv.close()

        t = threading.Thread(target=accept_once, daemon=True)
        t.start()
        banner = grab_banner("127.0.0.1", port, timeout=1.5)
        t.join(timeout=2)
        self.assertEqual(banner, "220 Test-FTP-Server Ready")


if __name__ == "__main__":
    unittest.main()
