import sqlite3
from contextlib import closing

DB_PATH = "traceguard.db"

def get_connection():
    connection = sqlite3.connect(DB_PATH)

    try:
        connection.execute("PRAGMA foreign_keys = ON")
    except Exception:
        connection.close()
        raise

    return connection

def initialize_database():
    with closing(get_connection()) as connection:
        cursor = connection.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                attack_type TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                severity TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                total_attempts INTEGER NOT NULL DEFAULT 1,
                status TEXT NOT NULL DEFAULT 'ACTIVE',
                request_path TEXT,
                closed_at TEXT
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS incident_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                severity TEXT NOT NULL,
                total_attempts INTEGER NOT NULL,

                FOREIGN KEY (incident_id)
                    REFERENCES incidents(id)
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS watchlist (
                source_ip TEXT PRIMARY KEY NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                severity TEXT NOT NULL
            )
        """)

        connection.commit()

    print("Database initialized successfully")

def record_incident_history(
    cursor,
    incident_id,
    event_type,
    timestamp,
    severity,
    total_attempts
):
    cursor.execute("""
        INSERT INTO incident_history (
            incident_id,
            event_type,
            timestamp,
            severity,
            total_attempts
        )
        VALUES (?, ?, ?, ?, ?)
    """, (
        incident_id,
        event_type,
        timestamp,
        severity,
        total_attempts
    ))

def create_incident(
    attack_type,
    source_ip,
    severity,
    timestamp,
    request_path=None,
    total_attempts=1
):
    with closing(get_connection()) as connection:
        cursor = connection.cursor()

        cursor.execute("""
            INSERT INTO incidents (
                attack_type,
                source_ip,
                severity,
                first_seen,
                last_seen,
                total_attempts,
                status,
                request_path
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            attack_type,
            source_ip,
            severity,
            timestamp,
            timestamp,
            total_attempts,
            "ACTIVE",
            request_path
        ))

        incident_id = cursor.lastrowid

        record_incident_history(
            cursor=cursor,
            incident_id=incident_id,
            event_type="NEW",
            timestamp=timestamp,
            severity=severity,
            total_attempts=total_attempts
        )

        connection.commit()

    return incident_id

def update_incident(
    incident_id,
    severity,
    timestamp,
    total_attempts
):
    severity_levels = {
        "NONE": 0,
        "LOW": 1,
        "MEDIUM": 2,
        "HIGH": 3
    }

    with closing(get_connection()) as connection:
        cursor = connection.cursor()

        cursor.execute("BEGIN IMMEDIATE")

        cursor.execute("""
            SELECT severity
            FROM incidents
            WHERE id = ?
                AND status = 'ACTIVE'
        """, (incident_id,))

        previous = cursor.fetchone()

        if previous is None:
            return False

        previous_severity = previous[0]

        if severity_levels[severity] < severity_levels[previous_severity]:
            severity = previous_severity

        cursor.execute("""
            UPDATE incidents
            SET severity = ?,
                last_seen = ?,
                total_attempts = ?
            WHERE id = ?
                AND status = 'ACTIVE'
        """, (
            severity,
            timestamp,
            total_attempts,
            incident_id
        ))

        updated = cursor.rowcount == 1

        if updated and (
            severity_levels[severity]
            > severity_levels[previous_severity]
        ):
            record_incident_history(
                cursor=cursor,
                incident_id=incident_id,
                event_type="ESCALATED",
                timestamp=timestamp,
                severity=severity,
                total_attempts=total_attempts
            )

        connection.commit()

    return updated

def close_incident(incident_id, timestamp):
    with closing(get_connection()) as connection:
        cursor = connection.cursor()

        cursor.execute("BEGIN IMMEDIATE")

        cursor.execute("""
            SELECT severity, total_attempts
            FROM incidents
            WHERE id = ?
                AND status = 'ACTIVE'
        """, (incident_id,))

        incident = cursor.fetchone()

        if incident is None:
            return False

        severity, total_attempts = incident

        cursor.execute("""
            UPDATE incidents
            SET status = 'CLOSED',
                closed_at = ?
            WHERE id = ?
                AND status = 'ACTIVE'
        """, (
            timestamp,
            incident_id
        ))

        closed = cursor.rowcount == 1

        if closed:
            record_incident_history(
                cursor=cursor,
                incident_id=incident_id,
                event_type="CLOSED",
                timestamp=timestamp,
                severity=severity,
                total_attempts=total_attempts
            )

        connection.commit()

    return closed

def get_incident_history(incident_id):
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row

        cursor = connection.cursor()

        cursor.execute("""
            SELECT
                id,
                incident_id,
                event_type,
                timestamp,
                severity,
                total_attempts
            FROM incident_history
            WHERE incident_id = ?
            ORDER BY timestamp ASC, id ASC
        """, (incident_id,))

        history = cursor.fetchall()

        return [dict(row) for row in history]


def save_watchlist_entry(
    source_ip,
    first_seen,
    last_seen,
    expires_at,
    severity
):
    if severity not in ("MEDIUM", "HIGH"):
        return False

    with closing(get_connection()) as connection:
        cursor = connection.cursor()

        cursor.execute("""
            INSERT INTO watchlist (
                source_ip,
                first_seen,
                last_seen,
                expires_at,
                severity
            )
            VALUES (?, ?, ?, ?, ?)

            ON CONFLICT(source_ip) DO UPDATE SET

                first_seen = CASE
                    WHEN excluded.last_seen >= watchlist.expires_at
                    THEN excluded.first_seen
                    ELSE watchlist.first_seen
                END,

                last_seen = excluded.last_seen,
                expires_at = excluded.expires_at,

                severity = CASE
                    WHEN excluded.last_seen >= watchlist.expires_at
                    THEN excluded.severity
                    WHEN watchlist.severity = 'HIGH'
                    THEN 'HIGH'
                    ELSE excluded.severity
                END

            WHERE excluded.last_seen >= watchlist.last_seen
        """, (
            source_ip,
            first_seen,
            last_seen,
            expires_at,
            severity
        ))

        saved = cursor.rowcount == 1

        connection.commit()

    return saved

def get_active_watchlist(timestamp):
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row

        cursor = connection.cursor()

        cursor.execute("""
            SELECT
                source_ip,
                first_seen,
                last_seen,
                expires_at,
                severity
            FROM watchlist
            WHERE expires_at > ?
            ORDER BY expires_at ASC, source_ip ASC
        """, (timestamp,))

        entries = cursor.fetchall()

        return [dict(row) for row in entries]


def get_active_brute_force_incidents():
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        cursor = connection.cursor()

        cursor.execute("""
            SELECT id, source_ip, severity,
                   first_seen, last_seen, total_attempts
            FROM incidents
            WHERE attack_type = 'Brute Force'
              AND status = 'ACTIVE'
            ORDER BY id ASC
        """)

        return [dict(row) for row in cursor.fetchall()]

if __name__ == "__main__":
    initialize_database()