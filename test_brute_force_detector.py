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