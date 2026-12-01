"""Unit tests for translator and scoring modules."""

import unittest

from scoring import build_remediation_plan, score_device, score_network
from translator import (
    CRITICAL,
    HIGH,
    MEDIUM,
    SECURE,
    evaluate_port_finding,
    get_ports_for_profile,
)


class TestTranslatorAndScoring(unittest.TestCase):
    def test_profile_port_counts(self) -> None:
        self.assertEqual(len(get_ports_for_profile("quick")), 14)
        self.assertEqual(len(get_ports_for_profile("standard")), 24)
        self.assertEqual(len(get_ports_for_profile("deep")), 32)

    def test_smb_context_awareness(self) -> None:
        exposed = evaluate_port_finding(445, {"service": "SMB", "protocol": "tcp", "anonymous_shares": ["Finance"]})
        self.assertEqual(exposed["severity"], CRITICAL)
        self.assertTrue(exposed["is_flagged"])

        secured = evaluate_port_finding(445, {"service": "SMB", "protocol": "tcp", "anonymous_shares": [], "details": "No null-session exposure"})
        self.assertEqual(secured["severity"], SECURE)
        self.assertFalse(secured["is_flagged"])

    def test_http_redirect_and_tls_context(self) -> None:
        redir = evaluate_port_finding(80, {"service": "HTTP", "protocol": "tcp", "redirects_to_https": True})
        self.assertEqual(redir["severity"], SECURE)
        self.assertFalse(redir["is_flagged"])

        expired_tls = evaluate_port_finding(443, {
            "service": "HTTPS",
            "protocol": "tcp",
            "tls": {"version": "TLSv1.2", "expired": True, "self_signed": False, "legacy_tls": False},
        })
        self.assertEqual(expired_tls["severity"], HIGH)
        self.assertTrue(expired_tls["is_flagged"])

        self_signed = evaluate_port_finding(443, {
            "service": "HTTPS",
            "protocol": "tcp",
            "tls": {"version": "TLSv1.3", "expired": False, "self_signed": True, "legacy_tls": False},
        })
        self.assertEqual(self_signed["severity"], MEDIUM)

    def test_snmp_and_dns_context(self) -> None:
        snmp = evaluate_port_finding(161, {"service": "SNMP", "protocol": "udp", "default_community": "public"})
        self.assertEqual(snmp["severity"], CRITICAL)

        dns = evaluate_port_finding(53, {"service": "DNS", "protocol": "udp", "open_recursion": True})
        self.assertEqual(dns["severity"], HIGH)

    def test_device_and_network_scoring(self) -> None:
        clean_risk = score_device([])
        self.assertEqual(clean_risk["score"], 100)
        self.assertEqual(clean_risk["grade"], "A+")

        f_crit = evaluate_port_finding(23, {"service": "Telnet", "protocol": "tcp"})
        f_high = evaluate_port_finding(3389, {"service": "RDP", "protocol": "tcp"})
        risky = score_device([f_crit, f_high])
        self.assertLess(risky["score"], 70)
        self.assertEqual(risky["max_severity"], CRITICAL)

        devices = [
            {"ip": "192.168.1.10", "hostname": "nas", "open_ports": {23: {}, 3389: {}}, "findings": [f_crit, f_high], "risk": risky},
            {"ip": "192.168.1.11", "hostname": "pc", "open_ports": {}, "findings": [], "risk": clean_risk},
        ]
        net = score_network(devices, {"ip": "192.168.1.1", "compromised": True})
        self.assertLess(net["score"], 60)

        plan = build_remediation_plan(devices, {"ip": "192.168.1.1", "compromised": True})
        self.assertGreaterEqual(len(plan), 3)
        self.assertEqual(plan[0]["severity"], CRITICAL)


if __name__ == "__main__":
    unittest.main()
