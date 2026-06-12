#!/usr/bin/env python3
"""Unit tests for NetScan scanner.py"""

import sys
import unittest
sys.path.insert(0, ".")
from scanner import build_port_list, SERVICE_MAP, INTERESTING_PORTS

class TestBuildPortList(unittest.TestCase):
    def test_single_port(self):
        self.assertEqual(build_port_list("80"), [80])
    def test_range(self):
        self.assertEqual(build_port_list("20-25"), [20,21,22,23,24,25])
    def test_comma_separated(self):
        self.assertEqual(build_port_list("22,80,443"), [22,80,443])
    def test_mixed(self):
        self.assertEqual(build_port_list("22,80-82,443"), [22,80,81,82,443])
    def test_deduplication(self):
        self.assertEqual(build_port_list("80,80,80"), [80])

class TestServiceMap(unittest.TestCase):
    def test_common_ports_mapped(self):
        self.assertEqual(SERVICE_MAP[80],   "HTTP")
        self.assertEqual(SERVICE_MAP[443],  "HTTPS")
        self.assertEqual(SERVICE_MAP[22],   "SSH")
        self.assertEqual(SERVICE_MAP[3306], "MySQL")
        self.assertEqual(SERVICE_MAP[3389], "RDP")
    def test_unknown_port(self):
        self.assertEqual(SERVICE_MAP.get(99999, "Unknown"), "Unknown")

class TestInterestingPorts(unittest.TestCase):
    def test_high_risk_ports(self):
        self.assertIn(23,   INTERESTING_PORTS)
        self.assertIn(445,  INTERESTING_PORTS)
        self.assertIn(3389, INTERESTING_PORTS)
        self.assertIn(6379, INTERESTING_PORTS)
    def test_notes_are_strings(self):
        for port, note in INTERESTING_PORTS.items():
            self.assertIsInstance(note, str)

if __name__ == "__main__":
    print("Running NetScan unit tests...\n")
    unittest.main(verbosity=2)
