import unittest
import sqlite3
import tempfile
from pathlib import Path
import storage
from unittest.mock import patch



class TestStorage(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_db_path = storage.DB_PATH

        storage.DB_PATH = str(
            Path(self.temp_dir.name) / "test.db"
        )

        self.addCleanup(self.temp_dir.cleanup)
        self.addCleanup(
            setattr, storage, "DB_PATH", self.original_db_path
        )

        storage.initialize_database()

    def test_create_incident(self):
        timestamp = "2026-12-17T10:00:09+00:00"

        incident_id = storage.create_incident(
            attack_type="Brute Force",
            source_ip="192.168.56.1",
            severity="LOW",
            timestamp=timestamp,
            request_path="/DVWA/login.php",
            total_attempts=5
        )

        connection = sqlite3.connect(storage.DB_PATH)

        try:
            cursor = connection.cursor()

            cursor.execute(
                "SELECT * FROM incidents WHERE id = ?",
                (incident_id,)
            )

            incident = cursor.fetchone()

        finally:
            connection.close()

        self.assertEqual(incident, (
            incident_id,
            "Brute Force",
            "192.168.56.1",
            "LOW",
            timestamp,
            timestamp,
            5,
            "ACTIVE",
            "/DVWA/login.php",
            None
        ))

    def test_update_incident(self):
        first_timestamp = "2026-12-17T10:00:09+00:00"
        last_timestamp = "2026-12-17T10:00:25+00:00"

        incident_id = storage.create_incident(
            attack_type="Brute Force",
            source_ip="192.168.56.1",
            severity="LOW",
            timestamp=first_timestamp,
            total_attempts=5
        )

        updated = storage.update_incident(
            incident_id=incident_id,
            severity="MEDIUM",
            timestamp=last_timestamp,
            total_attempts=20
        )

        connection = sqlite3.connect(storage.DB_PATH)

        try:
            cursor = connection.cursor()

            cursor.execute("SELECT * FROM incidents")
            incidents = cursor.fetchall()

        finally:
            connection.close()

        self.assertTrue(updated)
        self.assertEqual(len(incidents), 1)

        self.assertEqual(incidents[0], (
            incident_id,
            "Brute Force",
            "192.168.56.1",
            "MEDIUM",
            first_timestamp,
            last_timestamp,
            20,
            "ACTIVE",
            None,
            None
        ))

    def test_close_incident(self):
        first_timestamp = "2026-12-17T10:00:00+00:00"
        closed_timestamp = "2026-12-17T10:30:00+00:00"

        incident_id = storage.create_incident(
            attack_type="Brute Force",
            source_ip="192.168.56.1",
            severity="HIGH",
            timestamp=first_timestamp,
            total_attempts=50
        )

        closed = storage.close_incident(
            incident_id,
            closed_timestamp
        )

        connection = sqlite3.connect(storage.DB_PATH)

        try:
            cursor = connection.cursor()

            cursor.execute(
                "SELECT * FROM incidents WHERE id = ?",
                (incident_id,)
            )

            incident = cursor.fetchone()

        finally:
            connection.close()

        self.assertTrue(closed)

        self.assertEqual(incident, (
            incident_id,
            "Brute Force",
            "192.168.56.1",
            "HIGH",
            first_timestamp,
            first_timestamp,
            50,
            "CLOSED",
            None,
            closed_timestamp
        ))


    def test_closed_incident_protection(self):
        incident_id = storage.create_incident(
            attack_type="Brute Force",
            source_ip="192.168.56.1",
            severity="LOW",
            timestamp="2026-12-17T10:00:00+00:00",
            total_attempts=5
        )

        storage.close_incident(
            incident_id,
            "2026-12-17T10:30:00+00:00"
        )

        updated = storage.update_incident(
            incident_id,
            "HIGH",
            "2026-12-17T10:35:00+00:00",
            50
        )

        closed_again = storage.close_incident(
            incident_id,
            "2026-12-17T10:40:00+00:00"
        )

        self.assertFalse(updated)
        self.assertFalse(closed_again)


    def test_incident_creation_history(self):
        timestamp = "2026-12-17T10:00:09+00:00"

        incident_id = storage.create_incident(
            attack_type="Brute Force",
            source_ip="192.168.56.1",
            severity="LOW",
            timestamp=timestamp,
            total_attempts=5
        )

        connection = sqlite3.connect(storage.DB_PATH)

        try:
            cursor = connection.cursor()

            cursor.execute("""
                SELECT incident_id, event_type,
                       timestamp, severity, total_attempts
                FROM incident_history
                WHERE incident_id = ?
            """, (incident_id,))

            history = cursor.fetchall()

        finally:
            connection.close()

        self.assertEqual(history, [(
            incident_id,
            "NEW",
            timestamp,
            "LOW",
            5
        )])


    def test_incident_creation_rollback(self):
        with patch(
            "storage.record_incident_history",
            side_effect=sqlite3.OperationalError(
                "Simulated history failure"
            )
        ):
            with self.assertRaises(sqlite3.OperationalError):
                storage.create_incident(
                    attack_type="Brute Force",
                    source_ip="192.168.56.1",
                    severity="LOW",
                    timestamp="2026-12-17T10:00:09+00:00",
                    total_attempts=5
                )

        connection = sqlite3.connect(storage.DB_PATH)

        try:
            cursor = connection.cursor()

            cursor.execute("SELECT COUNT(*) FROM incidents")
            incident_count = cursor.fetchone()[0]

            cursor.execute(
                "SELECT COUNT(*) FROM incident_history"
            )
            history_count = cursor.fetchone()[0]

        finally:
            connection.close()

        self.assertEqual(incident_count, 0)
        self.assertEqual(history_count, 0)

    def test_escalation_history(self):
        incident_id = storage.create_incident(
            attack_type="Brute Force",
            source_ip="192.168.56.1",
            severity="LOW",
            timestamp="2026-12-17T10:00:09+00:00",
            total_attempts=5
        )

        storage.update_incident(
            incident_id, "LOW",
            "2026-12-17T10:00:11+00:00", 6
        )

        storage.update_incident(
            incident_id, "MEDIUM",
            "2026-12-17T10:00:15+00:00", 20
        )

        storage.update_incident(
            incident_id, "HIGH",
            "2026-12-17T10:00:25+00:00", 50
        )

        connection = sqlite3.connect(storage.DB_PATH)

        try:
            history = connection.execute("""
                SELECT event_type, severity, total_attempts
                FROM incident_history
                WHERE incident_id = ?
                ORDER BY id
            """, (incident_id,)).fetchall()

        finally:
            connection.close()

        self.assertEqual(history, [
            ("NEW", "LOW", 5),
            ("ESCALATED", "MEDIUM", 20),
            ("ESCALATED", "HIGH", 50)
        ])

    def test_prevent_severity_downgrade(self):
        incident_id = storage.create_incident(
            attack_type="Brute Force",
            source_ip="192.168.56.1",
            severity="HIGH",
            timestamp="2026-12-17T10:00:25+00:00",
            total_attempts=50
        )

        updated = storage.update_incident(
            incident_id, "LOW",
            "2026-12-17T10:01:00+00:00", 51
        )

        connection = sqlite3.connect(storage.DB_PATH)

        try:
            incident = connection.execute("""
                SELECT severity, total_attempts
                FROM incidents
                WHERE id = ?
            """, (incident_id,)).fetchone()

            history_count = connection.execute("""
                SELECT COUNT(*)
                FROM incident_history
                WHERE incident_id = ?
            """, (incident_id,)).fetchone()[0]

        finally:
            connection.close()

        self.assertTrue(updated)
        self.assertEqual(incident, ("HIGH", 51))
        self.assertEqual(history_count, 1)

    def test_escalation_rollback(self):
        incident_id = storage.create_incident(
            attack_type="Brute Force",
            source_ip="192.168.56.1",
            severity="LOW",
            timestamp="2026-12-17T10:00:09+00:00",
            total_attempts=5
        )

        with patch(
            "storage.record_incident_history",
            side_effect=sqlite3.OperationalError(
                "Simulated history failure"
            )
        ):
            with self.assertRaises(sqlite3.OperationalError):
                storage.update_incident(
                    incident_id, "MEDIUM",
                    "2026-12-17T10:00:15+00:00", 20
                )

        connection = sqlite3.connect(storage.DB_PATH)

        try:
            incident = connection.execute("""
                SELECT severity, total_attempts, last_seen
                FROM incidents
                WHERE id = ?
            """, (incident_id,)).fetchone()

            history_count = connection.execute("""
                SELECT COUNT(*)
                FROM incident_history
                WHERE incident_id = ?
            """, (incident_id,)).fetchone()[0]

        finally:
            connection.close()

        self.assertEqual(incident, (
            "LOW",
            5,
            "2026-12-17T10:00:09+00:00"
        ))

        self.assertEqual(history_count, 1)

    def test_closure_history(self):
        incident_id = storage.create_incident(
            attack_type="Brute Force",
            source_ip="192.168.56.1",
            severity="LOW",
            timestamp="2026-12-17T10:00:09+00:00",
            total_attempts=5
        )

        storage.update_incident(
            incident_id, "MEDIUM",
            "2026-12-17T10:00:15+00:00", 20
        )

        storage.update_incident(
            incident_id, "HIGH",
            "2026-12-17T10:00:25+00:00", 50
        )

        storage.update_incident(
            incident_id, "HIGH",
            "2026-12-17T10:00:29+00:00", 56
        )

        closed = storage.close_incident(
            incident_id,
            "2026-12-17T10:30:29+00:00"
        )

        connection = sqlite3.connect(storage.DB_PATH)

        try:
            history = connection.execute("""
                SELECT event_type, severity, total_attempts
                FROM incident_history
                WHERE incident_id = ?
                ORDER BY id
            """, (incident_id,)).fetchall()

        finally:
            connection.close()

        self.assertTrue(closed)

        self.assertEqual(history, [
            ("NEW", "LOW", 5),
            ("ESCALATED", "MEDIUM", 20),
            ("ESCALATED", "HIGH", 50),
            ("CLOSED", "HIGH", 56)
        ])

    def test_closure_rollback(self):
        incident_id = storage.create_incident(
            attack_type="Brute Force",
            source_ip="192.168.56.1",
            severity="HIGH",
            timestamp="2026-12-17T10:00:25+00:00",
            total_attempts=50
        )

        with patch(
            "storage.record_incident_history",
            side_effect=sqlite3.OperationalError(
                "Simulated history failure"
            )
        ):
            with self.assertRaises(sqlite3.OperationalError):
                storage.close_incident(
                    incident_id,
                    "2026-12-17T10:30:25+00:00"
                )

        connection = sqlite3.connect(storage.DB_PATH)

        try:
            incident = connection.execute("""
                SELECT status, closed_at,
                       severity, total_attempts
                FROM incidents
                WHERE id = ?
            """, (incident_id,)).fetchone()

            history_count = connection.execute("""
                SELECT COUNT(*)
                FROM incident_history
                WHERE incident_id = ?
            """, (incident_id,)).fetchone()[0]

        finally:
            connection.close()

        self.assertEqual(incident, (
            "ACTIVE",
            None,
            "HIGH",
            50
        ))

        self.assertEqual(history_count, 1)

    def test_foreign_key_enforcement(self):
        connection = storage.get_connection()

        try:
            cursor = connection.cursor()

            with self.assertRaises(sqlite3.IntegrityError):
                storage.record_incident_history(
                    cursor=cursor,
                    incident_id=999,
                    event_type="NEW",
                    timestamp="2026-12-17T10:00:00+00:00",
                    severity="LOW",
                    total_attempts=5
                )

            connection.rollback()

            history_count = connection.execute("""
                SELECT COUNT(*)
                FROM incident_history
            """).fetchone()[0]

            self.assertEqual(history_count, 0)

        finally:
            connection.close()

    def test_get_incident_history(self):
        first_id = storage.create_incident(
            attack_type="Brute Force",
            source_ip="192.168.56.1",
            severity="LOW",
            timestamp="2026-12-17T10:00:09+00:00",
            total_attempts=5
        )

        second_id = storage.create_incident(
            attack_type="SQL Injection",
            source_ip="192.168.56.2",
            severity="MEDIUM",
            timestamp="2026-12-17T10:00:10+00:00"
        )

        storage.update_incident(
            first_id, "MEDIUM",
            "2026-12-17T10:00:15+00:00", 20
        )

        storage.update_incident(
            first_id, "HIGH",
            "2026-12-17T10:00:25+00:00", 50
        )

        storage.close_incident(
            first_id,
            "2026-12-17T10:30:25+00:00"
        )

        first_history = storage.get_incident_history(first_id)
        second_history = storage.get_incident_history(second_id)

        self.assertEqual(len(first_history), 4)
        self.assertEqual(len(second_history), 1)

        self.assertTrue(all(
            row["incident_id"] == first_id
            for row in first_history
        ))

        self.assertEqual(
            second_history[0]["incident_id"],
            second_id
        )

        self.assertEqual(
            [row["event_type"] for row in first_history],
            ["NEW", "ESCALATED", "ESCALATED", "CLOSED"]
        )

        timestamps = [
            row["timestamp"] for row in first_history
        ]

        self.assertEqual(timestamps, sorted(timestamps))


    def test_get_nonexistent_incident_history(self):
        history = storage.get_incident_history(999)

        self.assertEqual(history, [])

    def test_create_watchlist_entry(self):
        saved = storage.save_watchlist_entry(
            source_ip="192.168.56.1",
            first_seen="2026-12-17T10:00:00+00:00",
            last_seen="2026-12-17T10:00:00+00:00",
            expires_at="2026-12-18T10:00:00+00:00",
            severity="MEDIUM"
        )

        connection = storage.get_connection()

        try:
            entry = connection.execute(
                "SELECT * FROM watchlist"
            ).fetchone()

        finally:
            connection.close()

        self.assertTrue(saved)

        self.assertEqual(entry, (
            "192.168.56.1",
            "2026-12-17T10:00:00+00:00",
            "2026-12-17T10:00:00+00:00",
            "2026-12-18T10:00:00+00:00",
            "MEDIUM"
        ))


    def test_reject_low_severity_watchlist(self):
        saved = storage.save_watchlist_entry(
            source_ip="192.168.56.1",
            first_seen="2026-12-17T10:00:00+00:00",
            last_seen="2026-12-17T10:00:00+00:00",
            expires_at="2026-12-18T10:00:00+00:00",
            severity="LOW"
        )

        connection = storage.get_connection()

        try:
            count = connection.execute(
                "SELECT COUNT(*) FROM watchlist"
            ).fetchone()[0]

        finally:
            connection.close()

        self.assertFalse(saved)
        self.assertEqual(count, 0)


    def test_watchlist_update(self):
        storage.save_watchlist_entry(
            "192.168.56.1",
            "2026-12-17T10:00:00+00:00",
            "2026-12-17T10:00:00+00:00",
            "2026-12-18T10:00:00+00:00",
            "MEDIUM"
        )

        storage.save_watchlist_entry(
            "192.168.56.1",
            "2026-12-17T12:00:00+00:00",
            "2026-12-17T12:00:00+00:00",
            "2026-12-18T12:00:00+00:00",
            "HIGH"
        )

        storage.save_watchlist_entry(
            "192.168.56.1",
            "2026-12-17T15:00:00+00:00",
            "2026-12-17T15:00:00+00:00",
            "2026-12-18T15:00:00+00:00",
            "MEDIUM"
        )

        connection = storage.get_connection()

        try:
            entries = connection.execute(
                "SELECT * FROM watchlist"
            ).fetchall()

        finally:
            connection.close()

        self.assertEqual(len(entries), 1)

        self.assertEqual(entries[0], (
            "192.168.56.1",
            "2026-12-17T10:00:00+00:00",
            "2026-12-17T15:00:00+00:00",
            "2026-12-18T15:00:00+00:00",
            "HIGH"
        ))

    def test_watchlist_reentry_after_expiration(self):
        storage.save_watchlist_entry(
            "192.168.56.1",
            "2026-12-17T10:00:00+00:00",
            "2026-12-17T10:00:00+00:00",
            "2026-12-18T10:00:00+00:00",
            "HIGH"
        )

        storage.save_watchlist_entry(
            "192.168.56.1",
            "2026-12-18T12:00:00+00:00",
            "2026-12-18T12:00:00+00:00",
            "2026-12-19T12:00:00+00:00",
            "MEDIUM"
        )

        connection = storage.get_connection()

        try:
            entries = connection.execute(
                "SELECT * FROM watchlist"
            ).fetchall()

        finally:
            connection.close()

        self.assertEqual(len(entries), 1)

        self.assertEqual(entries[0], (
            "192.168.56.1",
            "2026-12-18T12:00:00+00:00",
            "2026-12-18T12:00:00+00:00",
            "2026-12-19T12:00:00+00:00",
            "MEDIUM"
        ))

    def test_get_active_watchlist(self):
        storage.save_watchlist_entry(
            "192.168.56.1",
            "2026-12-17T10:00:00+00:00",
            "2026-12-17T10:00:00+00:00",
            "2026-12-18T10:00:00+00:00",
            "HIGH"
        )
        storage.save_watchlist_entry(
            "192.168.56.2",
            "2026-12-17T15:00:00+00:00",
            "2026-12-17T15:00:00+00:00",
            "2026-12-18T15:00:00+00:00",
            "MEDIUM"
        )
        entries = storage.get_active_watchlist(
            "2026-12-18T12:00:00+00:00"
        )
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["source_ip"], "192.168.56.2")

    def test_watchlist_expiration_boundary(self):
        storage.save_watchlist_entry(
            "192.168.56.1",
            "2026-12-17T10:00:00+00:00",
            "2026-12-17T10:00:00+00:00",
            "2026-12-18T10:00:00+00:00",
            "HIGH"
        )
        before_expiration = storage.get_active_watchlist(
            "2026-12-18T09:59:59+00:00"
        )
        at_expiration = storage.get_active_watchlist(
            "2026-12-18T10:00:00+00:00"
        )
        self.assertEqual(len(before_expiration), 1)
        self.assertEqual(at_expiration, [])

    def test_reject_stale_watchlist_update(self):
        storage.save_watchlist_entry(
            "192.168.56.1",
            "2026-12-17T12:00:00+00:00",
            "2026-12-17T12:00:00+00:00",
            "2026-12-18T12:00:00+00:00",
            "HIGH"
        )
        saved = storage.save_watchlist_entry(
            "192.168.56.1",
            "2026-12-17T10:00:00+00:00",
            "2026-12-17T10:00:00+00:00",
            "2026-12-18T10:00:00+00:00",
            "MEDIUM"
        )
        entries = storage.get_active_watchlist(
            "2026-12-17T13:00:00+00:00"
        )
        self.assertFalse(saved)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["severity"], "HIGH")
        self.assertEqual(
            entries[0]["expires_at"],
            "2026-12-18T12:00:00+00:00"
        )
        self.assertEqual(
            entries[0]["last_seen"],
            "2026-12-17T12:00:00+00:00"
        )


if __name__ == "__main__":
    unittest.main()
