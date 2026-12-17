import unittest
from datetime import datetime, timedelta, timezone
from brute_force_detector import BruteForceDetector


class TestBruteForceDetector(unittest.TestCase):

    def setUp(self):
        self.detector = BruteForceDetector()
        self.ip = "192.168.56.1"
        self.start = datetime(
            2026, 12, 17, 10, 0, 0,
            tzinfo=timezone.utc
        )

    def simulate_attempts(self, count):
        for i in range(count):
            result = self.detector.process_failed_login(
                self.ip,
                self.start + timedelta(milliseconds=i * 100)
            )

        return result

    def test_single_attempt(self):
        result = self.simulate_attempts(1)
        self.assertEqual(result["current_severity"], "NONE")
        self.assertIsNone(result["incident"])

    def test_low_severity(self):
        result = self.simulate_attempts(5)
        self.assertEqual(result["current_severity"], "LOW")

    def test_medium_severity(self):
        result = self.simulate_attempts(20)
        self.assertEqual(result["current_severity"], "MEDIUM")

    def test_high_severity(self):
        result = self.simulate_attempts(50)
        self.assertEqual(result["current_severity"], "HIGH")

    def test_sliding_window(self):
        self.simulate_attempts(5)

        result = self.detector.process_failed_login(
            self.ip,
            self.start + timedelta(seconds=35)
        )

        self.assertEqual(result["window_attempts"], 1)
        self.assertEqual(result["current_severity"], "NONE")

    def test_single_incident(self):
        result = self.simulate_attempts(50)

        self.assertEqual(
            len(self.detector.active_incidents), 1
        )
        self.assertEqual(
            result["incident"]["total_attempts"], 50
        )

    def test_watchlist(self):
        result = self.simulate_attempts(20)
        self.assertTrue(result["watchlisted"])

    def test_watchlist_expiration(self):
        self.simulate_attempts(20)

        self.assertFalse(
            self.detector.is_watchlisted(
                self.ip,
                self.start + timedelta(hours=25)
            )
        )

    def test_incident_closure(self):
        self.simulate_attempts(50)

        self.detector.close_inactive_incidents(
            self.start + timedelta(minutes=31)
        )

        self.assertEqual(
            len(self.detector.active_incidents), 0
        )
        self.assertEqual(
            len(self.detector.closed_incidents), 1
        )
        self.assertEqual(
            self.detector.closed_incidents[0]["severity"],
            "HIGH"
        )

    def test_watchlist_after_incident_closure(self):
        self.simulate_attempts(50)

        later = self.start + timedelta(minutes=31)

        self.detector.close_inactive_incidents(later)

        self.assertTrue(
            self.detector.is_watchlisted(self.ip, later)
        )

    def test_no_event(self):
        result = self.simulate_attempts(4)
        self.assertEqual(result["event_type"], "NONE")

    def test_new_incident(self):
        result = self.simulate_attempts(5)
        self.assertEqual(result["event_type"], "NEW")

    def test_incident_update(self):
        result = self.simulate_attempts(6)
        self.assertEqual(result["event_type"], "UPDATED")

    def test_incident_escalation(self):
        result = self.simulate_attempts(20)
        self.assertEqual(result["event_type"], "ESCALATED")
        self.assertEqual(result["incident"]["severity"], "MEDIUM")

    def test_restore_watchlist(self):
        entries = [
            {
                "source_ip": "192.168.56.1",
                "first_seen": "2026-12-17T10:00:00+00:00",
                "last_seen": "2026-12-17T12:00:00+00:00",
                "expires_at": "2026-12-18T12:00:00+00:00",
                "severity": "HIGH"
            }
        ]

        new_detector = BruteForceDetector()

        restored_count = new_detector.restore_watchlist(
            entries
        )

        self.assertEqual(restored_count, 1)

        self.assertTrue(
            new_detector.is_watchlisted(
                "192.168.56.1",
                datetime.fromisoformat(
                    "2026-12-18T11:00:00+00:00"
                )
            )
        )

        self.assertEqual(
            new_detector.watchlist["192.168.56.1"]["severity"],
            "HIGH"
        )

        self.assertFalse(
            new_detector.is_watchlisted(
                "192.168.56.1",
                datetime.fromisoformat(
                    "2026-12-18T12:00:00+00:00"
                )
            )
        )

    def test_restore_active_incidents(self):
        detector = BruteForceDetector()

        entries = [
            {
                "id": 8,
                "source_ip": "192.168.56.1",
                "severity": "HIGH",
                "first_seen": "2026-12-17T10:00:09+00:00",
                "last_seen": "2026-12-17T10:00:25+00:00",
                "total_attempts": 50
            }
        ]

        incident_ids = detector.restore_active_incidents(entries)

        ip = "192.168.56.1"

        self.assertEqual(incident_ids[ip], 8)
        self.assertEqual(detector.active_incidents[ip]["severity"], "HIGH")
        self.assertEqual(detector.active_incidents[ip]["total_attempts"], 50)
        self.assertEqual(detector.active_incidents[ip]["status"], "ACTIVE")
        self.assertEqual(detector.active_incidents[ip]["window_attempts"], 0)

        timestamp = datetime.fromisoformat(
            "2026-12-17T10:00:30+00:00"
        )

        result = detector.process_failed_login(ip, timestamp)

        self.assertEqual(result["event_type"], "UPDATED")
        self.assertEqual(result["incident"]["total_attempts"], 51)
        self.assertEqual(result["incident"]["severity"], "HIGH")
        self.assertEqual(len(detector.active_incidents), 1)