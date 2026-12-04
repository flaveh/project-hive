import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "hive-ml"))
os.environ["ALLOW_TEST_NETS"] = "true"

import hive_common as hc


class PipelineTests(unittest.TestCase):
    def test_public_172_address_is_not_dropped_by_prefix(self):
        # Classification only; the test does not contact this address.
        self.assertTrue(hc.is_external("172.104.1.1"))

    def test_private_and_loopback_addresses_are_excluded(self):
        for value in ("10.0.0.1", "172.16.0.1", "192.168.1.10", "127.0.0.1"):
            with self.subTest(value=value):
                self.assertFalse(hc.is_external(value))

    def test_documentation_ranges_only_allowed_in_demo_mode(self):
        self.assertTrue(hc.is_external("198.51.100.22"))
        old = hc.ALLOW_TEST_NETS
        try:
            hc.ALLOW_TEST_NETS = False
            self.assertFalse(hc.is_external("198.51.100.22"))
        finally:
            hc.ALLOW_TEST_NETS = old

    def test_cowrie_success_is_not_a_failed_login(self):
        event = hc.normalise_event({
            "type": "Cowrie",
            "eventid": "cowrie.login.success",
            "src_ip": "198.51.100.8",
            "message": "login attempt succeeded",
        })
        self.assertEqual(event["event_kind"], "login_success")
        self.assertEqual(event["failed_login"], 0)

    def test_cowrie_failed_login_is_counted(self):
        event = hc.normalise_event({
            "type": "Cowrie",
            "eventid": "cowrie.login.failed",
            "src_ip": "198.51.100.8",
        })
        self.assertEqual(event["event_kind"], "login_failed")
        self.assertEqual(event["failed_login"], 1)

    def test_nested_source_ip_and_geo_fields_normalise(self):
        event = hc.normalise_event({
            "type": "Suricata",
            "source": {"ip": "203.0.113.10"},
            "geoip": {"location": {"lat": 10.0, "lon": 20.0}},
        })
        self.assertEqual(event["source_ip"], "203.0.113.10")
        self.assertEqual(event["location"], {"lat": 10.0, "lon": 20.0})

    def test_features_group_by_five_minute_window_and_source_ip(self):
        docs = [
            {"@timestamp": "2026-12-04T12:00:00Z", "type": "Cowrie", "src_ip": "198.51.100.8", "dest_port": 22, "eventid": "cowrie.login.failed", "username": "root"},
            {"@timestamp": "2026-12-04T12:01:00Z", "type": "Cowrie", "src_ip": "198.51.100.8", "dest_port": 23, "eventid": "cowrie.login.failed", "username": "admin"},
        ]
        events = hc.build_events(docs)
        features = hc.build_features(events)
        self.assertEqual(len(features), 1)
        row = features.iloc[0]
        self.assertEqual(row["event_count"], 2)
        self.assertEqual(row["unique_ports"], 2)
        self.assertEqual(row["failed_logins"], 2)
        self.assertEqual(row["unique_usernames"], 2)


if __name__ == "__main__":
    unittest.main()
