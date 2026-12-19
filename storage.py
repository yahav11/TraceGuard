import sqlite3
from contextlib import closing, contextmanager
from contextvars import ContextVar

DB_PATH = "traceguard.db"

def get_connection():
    connection = sqlite3.connect(DB_PATH)

    try:
        connection.execute("PRAGMA foreign_keys = ON")
    except Exception:
        connection.close()
        raise

    return connection


_active_storage_transaction = ContextVar("traceguard_storage_transaction", default=False)


@contextmanager
def detection_transaction(connection=None):
    """Own one atomic transaction, optionally on a caller-supplied connection.

    No nesting or already-active connection is allowed. Exceptions (including
    commit failures) roll back and propagate. Publish staged memory only after
    this context exits successfully. Supplied connections remain open.
    """
    if _active_storage_transaction.get():
        raise ValueError("Nested independent storage transactions are not allowed")
    owned = connection is None
    db = get_connection() if owned else connection
    token = None
    try:
        if db.in_transaction:
            raise ValueError("Connection already has an active transaction")
        if db.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
            raise ValueError("Foreign keys must be enabled before starting a transaction")
        db.execute("BEGIN IMMEDIATE")
        token = _active_storage_transaction.set(True)
        try:
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
    finally:
        if token is not None:
            _active_storage_transaction.reset(token)
        if owned:
            db.close()


def initialize_database():
    with closing(get_connection()) as connection:
        connection.execute("BEGIN")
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

        cursor.execute("""CREATE TABLE IF NOT EXISTS incident_evidence (
            incident_id INTEGER PRIMARY KEY REFERENCES incidents(id),
            evidence TEXT NOT NULL)""")
        initialize_recovery_schema(connection)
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

def record_incident_history_in_transaction(connection, incident_id, event_type,
                                           timestamp, severity, total_attempts):
    _transaction(connection)
    record_incident_history(connection.cursor(), incident_id, event_type,
                            timestamp, severity, total_attempts)


def create_incident(
    attack_type,
    source_ip,
    severity,
    timestamp,
    request_path=None,
    total_attempts=1
):
    with detection_transaction() as connection:
        return create_incident_in_transaction(connection, attack_type=attack_type, source_ip=source_ip, severity=severity, timestamp=timestamp, request_path=request_path, total_attempts=total_attempts)


def create_incident_in_transaction(
    connection,
    attack_type,
    source_ip,
    severity,
    timestamp,
    request_path=None,
    total_attempts=1
):
    _transaction(connection)
    cursor = connection.cursor()
    request_path = safe_request_path(request_path)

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

    record_incident_history_in_transaction(
        connection=connection,
        incident_id=incident_id,
        event_type="NEW",
        timestamp=timestamp,
        severity=severity,
        total_attempts=total_attempts
    )


    return incident_id

def update_incident(
    incident_id,
    severity,
    timestamp,
    total_attempts
):
    with detection_transaction() as connection:
        return update_incident_in_transaction(connection, incident_id=incident_id, severity=severity, timestamp=timestamp, total_attempts=total_attempts)


def update_incident_in_transaction(
    connection,
    incident_id,
    severity,
    timestamp,
    total_attempts
):
    _transaction(connection)
    severity_levels = {
        "NONE": 0,
        "LOW": 1,
        "MEDIUM": 2,
        "HIGH": 3
    }

    cursor = connection.cursor()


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
        record_incident_history_in_transaction(
            connection=connection,
            incident_id=incident_id,
            event_type="ESCALATED",
            timestamp=timestamp,
            severity=severity,
            total_attempts=total_attempts
        )


    return updated

def close_incident(incident_id, timestamp):
    with detection_transaction() as connection:
        return close_incident_in_transaction(connection, incident_id=incident_id, timestamp=timestamp)


def close_incident_in_transaction(connection, incident_id, timestamp):
    _transaction(connection)
    cursor = connection.cursor()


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
        record_incident_history_in_transaction(
            connection=connection,
            incident_id=incident_id,
            event_type="CLOSED",
            timestamp=timestamp,
            severity=severity,
            total_attempts=total_attempts
        )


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
    with detection_transaction() as connection:
        return save_watchlist_entry_in_transaction(connection, source_ip=source_ip, first_seen=first_seen, last_seen=last_seen, expires_at=expires_at, severity=severity)


def save_watchlist_entry_in_transaction(
    connection,
    source_ip,
    first_seen,
    last_seen,
    expires_at,
    severity
):
    _transaction(connection)
    if severity not in ("MEDIUM", "HIGH"):
        return False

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


# Evidence uses the same signature functions as detection; it never URL-decodes
# structured application values or changes whether an incident is detected.
EVIDENCE_MAX_BYTES = 16384
EVIDENCE_MAX_FIELDS = 8
EVIDENCE_VALUE_LIMIT = 2048


def _sensitive_field(name):
    import re
    compact = re.sub(r"[^a-z0-9]", "", str(name).lower())
    return any(part in compact for part in (
        "password", "passwd", "passphrase", "secret", "token", "session",
        "cookie", "authorization", "credential", "apikey", "privatekey",
    )) or compact in ("pwd", "pass", "auth", "csrf", "xsrf")


def _known_secret_values(event):
    values = set()
    def visit(value, sensitive=False):
        if isinstance(value, dict):
            for key, child in value.items():
                visit(child, sensitive or _sensitive_field(key))
        elif isinstance(value, list):
            for child in value:
                visit(child, sensitive)
        elif sensitive and isinstance(value, str) and value:
            values.add(value)
    visit(event)
    return sorted(values, key=len, reverse=True)


def _redact_evidence_text(value, secrets=()):
    import re
    for secret in secrets:
        value = value.replace(secret, "[REDACTED]")
    # Also protect common named credential assignments embedded in free text.
    value = re.sub(
        r"(?i)\b(password|passwd|pwd|token|access_token|session_id|secret|api_key)"
        r"(\s*[:=]\s*)([^\s&;]+)",
        r"\1\2[REDACTED]", value)
    value = re.sub(r"(?i)\bBearer\s+[^\s,;]+", "Bearer [REDACTED]", value)
    return value


def safe_request_path(path, event=None, max_length=2048):
    """Redact query credentials without changing the detection input."""
    from urllib.parse import unquote_plus
    if not isinstance(path, str):
        return path
    base, separator, query = path.partition('?')
    if separator:
        parts = []
        for part in query.split('&'):
            key, equal, value = part.partition('=')
            parts.append(key + equal + ('[REDACTED]' if _sensitive_field(unquote_plus(key)) else value))
        path = base + '?' + '&'.join(parts)
    result = _redact_evidence_text(path, _known_secret_values(event or {}))
    return result if max_length is None else result[:max_length]


def build_detection_evidence(event, attack_type):
    import json
    from detection_rules import (detect_path_traversal, detect_sql_injection,
                                 detect_xss, detect_command_injection)
    if attack_type == 'Brute Force':
        return {'login_result': 'FAILED'}
    rule = {'Path Traversal': detect_path_traversal, 'SQL Injection': detect_sql_injection,
            'XSS': detect_xss, 'Command Injection': detect_command_injection}.get(attack_type)
    if rule is None:
        return {}
    secrets = _known_secret_values(event)
    fields = [('path', event.get('path'), False)]
    for section in ('get', 'post'):
        params = event.get(section)
        if isinstance(params, dict):
            fields.extend((section + '.' + str(key), value, _sensitive_field(key))
                          for key, value in params.items())
    evidence = {}
    for field, value, sensitive in fields:
        if not isinstance(value, str) or not rule(value):
            continue
        if sensitive:
            captured = '[REDACTED: sensitive field]'
        else:
            captured = safe_request_path(value, event, max_length=None) if field == 'path' else _redact_evidence_text(value, secrets)
            if len(captured) > EVIDENCE_VALUE_LIMIT:
                # Find the first matching prefix so a late signature isn't lost
                # merely because the beginning of a large input is benign.
                low, high = 1, len(captured)
                while low < high:
                    middle = (low + high) // 2
                    if rule(captured[:middle]):
                        high = middle
                    else:
                        low = middle + 1
                end = min(len(captured), low + 128)
                captured = '[truncated] ' + captured[max(0, end-EVIDENCE_VALUE_LIMIT):end]
        field = _redact_evidence_text(field, secrets)[:128]
        candidate = dict(evidence)
        candidate[field] = captured
        if len(json.dumps(candidate).encode('utf-8')) > EVIDENCE_MAX_BYTES:
            evidence['omitted_matches'] = 'Additional evidence omitted to enforce size limit'
            if len(json.dumps(evidence).encode('utf-8')) > EVIDENCE_MAX_BYTES:
                evidence.pop('omitted_matches')
            break
        evidence = candidate
        if len(evidence) >= EVIDENCE_MAX_FIELDS:
            break
    return evidence


def save_incident_evidence(incident_id, event, attack_type):
    with detection_transaction() as connection:
        return save_incident_evidence_in_transaction(connection, incident_id, event, attack_type)


def save_incident_evidence_in_transaction(connection, incident_id, event, attack_type):
    """Persist bounded matched-field evidence with sensitive inputs redacted."""
    _transaction(connection)
    import json
    evidence = build_detection_evidence(event, attack_type)
    if evidence:
        connection.execute("INSERT OR REPLACE INTO incident_evidence VALUES (?, ?)",
                           (incident_id, json.dumps(evidence)))


"""Recovery storage foundation. No file reading, replay, or implicit commits.

Every mutator requires a caller-owned transaction with foreign keys enabled.
Binding metadata and setting an initial checkpoint are explicit decisions; schema
creation alone does neither. Use detection *_in_transaction helpers inside a
shared transaction; public wrappers own standalone transactions.
"""
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from uuid import UUID

SCHEMA_VERSION = 1
WINDOW_US = 30_000_000
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)

DDL = (
    """CREATE TABLE IF NOT EXISTS recovery_metadata (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        schema_version INTEGER NOT NULL CHECK (schema_version >= 1),
        mode TEXT NOT NULL CHECK (mode IN ('test', 'live')),
        source_id TEXT NOT NULL UNIQUE CHECK (length(source_id) > 0),
        initialized_at_us INTEGER NOT NULL CHECK (typeof(initialized_at_us) = 'integer'),
        bootstrap_policy TEXT NOT NULL CHECK (
            bootstrap_policy IN ('empty_from_start', 'explicit_baseline'))
    )""",
    """CREATE TABLE IF NOT EXISTS log_generation (
        source_id TEXT NOT NULL,
        generation_id TEXT NOT NULL CHECK (length(generation_id) = 36),
        generation_seq INTEGER NOT NULL CHECK (
            typeof(generation_seq) = 'integer' AND generation_seq >= 0),
        file_identity TEXT NOT NULL CHECK (length(file_identity) > 0),
        registered_at_us INTEGER NOT NULL CHECK (typeof(registered_at_us) = 'integer'),
        PRIMARY KEY (source_id, generation_id),
        UNIQUE (source_id, generation_seq),
        FOREIGN KEY (source_id) REFERENCES recovery_metadata(source_id)
    )""",
    """CREATE TABLE IF NOT EXISTS log_checkpoint (
        source_id TEXT PRIMARY KEY,
        generation_id TEXT NOT NULL,
        byte_offset INTEGER NOT NULL CHECK (typeof(byte_offset) = 'integer' AND byte_offset >= 0),
        record_sequence INTEGER NOT NULL CHECK (
            typeof(record_sequence) = 'integer' AND record_sequence >= 0),
        updated_at_us INTEGER NOT NULL CHECK (typeof(updated_at_us) = 'integer'),
        FOREIGN KEY (source_id, generation_id)
            REFERENCES log_generation(source_id, generation_id)
    )""",
    """CREATE TABLE IF NOT EXISTS brute_force_state (
        source_id TEXT NOT NULL,
        source_ip TEXT NOT NULL CHECK (length(source_ip) > 0),
        latest_event_time_us INTEGER NOT NULL CHECK (typeof(latest_event_time_us) = 'integer'),
        closed_through_us INTEGER CHECK (
            closed_through_us IS NULL OR typeof(closed_through_us) = 'integer'),
        PRIMARY KEY (source_id, source_ip),
        FOREIGN KEY (source_id) REFERENCES recovery_metadata(source_id)
    )""",
    """CREATE TABLE IF NOT EXISTS brute_force_attempts (
        attempt_id INTEGER PRIMARY KEY,
        source_id TEXT NOT NULL,
        source_ip TEXT NOT NULL,
        generation_id TEXT NOT NULL,
        record_start_offset INTEGER NOT NULL CHECK (
            typeof(record_start_offset) = 'integer' AND record_start_offset >= 0),
        record_sequence INTEGER NOT NULL CHECK (
            typeof(record_sequence) = 'integer' AND record_sequence > 0),
        event_timestamp_us INTEGER NOT NULL CHECK (typeof(event_timestamp_us) = 'integer'),
        UNIQUE (source_id, generation_id, record_start_offset),
        UNIQUE (source_id, record_sequence),
        FOREIGN KEY (source_id, source_ip)
            REFERENCES brute_force_state(source_id, source_ip),
        FOREIGN KEY (source_id, generation_id)
            REFERENCES log_generation(source_id, generation_id)
    )""",
    """CREATE INDEX IF NOT EXISTS bf_attempts_window ON brute_force_attempts (
        source_id, source_ip, event_timestamp_us, record_sequence)""",
)


def _transaction(db):
    if not db.in_transaction:
        raise ValueError('Caller must begin a transaction')
    if db.execute('PRAGMA foreign_keys').fetchone()[0] != 1:
        raise ValueError('Foreign keys must be enabled before beginning transaction')


def _integer(value, name, minimum=None):
    if type(value) is not int or not -(2**63) <= value < 2**63:
        raise ValueError(name + ' must be a signed 64-bit integer')
    if minimum is not None and value < minimum:
        raise ValueError(name + ' is below its minimum')
    return value


def _text(value, name):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(name + ' must be nonempty text')
    return value


def _uuid(value):
    if not isinstance(value, str) or str(UUID(value)) != value:
        raise ValueError('generation_id must be a canonical UUID')
    return value


def _rows(db, sql, params=()):
    cursor = db.execute(sql, params)
    names = [column[0] for column in cursor.description]
    return [dict(zip(names, row)) for row in cursor.fetchall()]


def datetime_to_us(value):
    """Exact UTC epoch microseconds; never use floating-point timestamp()."""
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError('A timezone-aware datetime is required')
    delta = value.astimezone(timezone.utc) - EPOCH
    return _integer((delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds,
                    'timestamp')


def us_to_datetime(value):
    return EPOCH + timedelta(microseconds=_integer(value, 'timestamp'))


def initialize_recovery_schema(db):
    """Add empty tables only. Never bind a source or invent a checkpoint."""
    _transaction(db)
    for statement in DDL:
        db.execute(statement)
    row = get_metadata(db)
    if row is not None and row['schema_version'] != SCHEMA_VERSION:
        raise ValueError('Unsupported recovery schema version')


def get_metadata(db):
    rows = _rows(db, 'SELECT * FROM recovery_metadata WHERE singleton = 1')
    return rows[0] if rows else None


def validate_identity(db, mode, source_id):
    row = get_metadata(db)
    if row is None:
        raise ValueError('Recovery metadata has not been explicitly initialized')
    if (row['schema_version'], row['mode'], row['source_id']) != (SCHEMA_VERSION, mode, source_id):
        raise ValueError('Recovery schema version, mode, or source identity mismatch')
    return row


def initialize_metadata(db, mode, source_id, initialized_at_us,
                        bootstrap_policy='empty_from_start'):
    _transaction(db)
    if mode not in ('test', 'live') or bootstrap_policy not in ('empty_from_start', 'explicit_baseline'):
        raise ValueError('Invalid mode or bootstrap policy')
    _text(source_id, 'source_id'); _integer(initialized_at_us, 'initialized_at_us')
    if get_metadata(db) is not None:
        row = validate_identity(db, mode, source_id)
        if row['bootstrap_policy'] != bootstrap_policy:
            raise ValueError('Bootstrap policy mismatch')
        return row
    if bootstrap_policy == 'empty_from_start':
        for table in ('incidents', 'incident_history', 'incident_evidence', 'watchlist'):
            exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
            if exists and db.execute('SELECT 1 FROM ' + table + ' LIMIT 1').fetchone():
                raise ValueError('Populated legacy database requires an explicit migration decision')
    db.execute('INSERT INTO recovery_metadata VALUES (1, ?, ?, ?, ?, ?)',
               (SCHEMA_VERSION, mode, source_id, initialized_at_us, bootstrap_policy))
    return get_metadata(db)


def get_generations(db, source_id):
    return _rows(db, 'SELECT * FROM log_generation WHERE source_id=? ORDER BY generation_seq', (source_id,))


def register_generation(db, source_id, generation_id, generation_seq, file_identity, registered_at_us):
    _transaction(db)
    _uuid(generation_id); _integer(generation_seq, 'generation_seq', 0)
    _text(file_identity, 'file_identity'); _integer(registered_at_us, 'registered_at_us')
    rows = get_generations(db, source_id)
    for row in rows:
        if row['generation_id'] == generation_id:
            if (row['generation_seq'], row['file_identity']) != (generation_seq, file_identity):
                raise ValueError('Generation identity mismatch')
            return
    if generation_seq != (rows[-1]['generation_seq'] + 1 if rows else 0):
        raise ValueError('Generations must be registered in contiguous source order')
    db.execute('INSERT INTO log_generation VALUES (?, ?, ?, ?, ?)',
               (source_id, generation_id, generation_seq, file_identity, registered_at_us))


def get_checkpoint(db, source_id):
    rows = _rows(db, 'SELECT * FROM log_checkpoint WHERE source_id=?', (source_id,))
    return rows[0] if rows else None


def set_checkpoint(db, source_id, generation_id, byte_offset, record_sequence, updated_at_us):
    """Explicit boundary supplied by caller. Does not inspect files or infer EOF.

    Caller must verify complete-record boundaries and finalized prior generations.
    Initial nonzero boundaries require the explicit_baseline policy.
    """
    _transaction(db)
    _uuid(generation_id); _integer(byte_offset, 'byte_offset', 0)
    _integer(record_sequence, 'record_sequence', 0); _integer(updated_at_us, 'updated_at_us')
    generations = {row['generation_id']: row['generation_seq'] for row in get_generations(db, source_id)}
    if generation_id not in generations:
        raise ValueError('Unknown generation')
    old = get_checkpoint(db, source_id)
    if old is None:
        metadata = get_metadata(db)
        if metadata['bootstrap_policy'] == 'empty_from_start' and (
                byte_offset != 0 or record_sequence != 0 or generations[generation_id] != 0):
            raise ValueError('Fresh source checkpoint must start at generation zero, byte zero')
    else:
        old_gen, new_gen = generations[old['generation_id']], generations[generation_id]
        if new_gen < old_gen or new_gen > old_gen + 1 or record_sequence < old['record_sequence']:
            raise ValueError('Checkpoint would violate source order')
        if new_gen == old_gen:
            if byte_offset < old['byte_offset']:
                raise ValueError('Checkpoint offset cannot move backward')
            if (byte_offset > old['byte_offset']) != (record_sequence > old['record_sequence']):
                raise ValueError('Record sequence and offset must advance together')
        if updated_at_us < old['updated_at_us']:
            raise ValueError('Checkpoint update time cannot move backward')
    db.execute('''INSERT INTO log_checkpoint VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(source_id) DO UPDATE SET generation_id=excluded.generation_id,
        byte_offset=excluded.byte_offset, record_sequence=excluded.record_sequence,
        updated_at_us=excluded.updated_at_us''',
        (source_id, generation_id, byte_offset, record_sequence, updated_at_us))


def get_states(db, source_id):
    return _rows(db, 'SELECT * FROM brute_force_state WHERE source_id=? ORDER BY source_ip', (source_id,))


def save_state(db, source_id, source_ip, latest_event_time_us, closed_through_us=None):
    """Persist monotonic references; omitted closure preserves the existing marker."""
    _transaction(db)
    ip_address(source_ip); _integer(latest_event_time_us, 'latest_event_time_us')
    if closed_through_us is not None:
        _integer(closed_through_us, 'closed_through_us')
    old = _rows(db, 'SELECT * FROM brute_force_state WHERE source_id=? AND source_ip=?',
                (source_id, source_ip))
    if old:
        old = old[0]
        if latest_event_time_us < old['latest_event_time_us']:
            raise ValueError('Event reference cannot move backward')
        if closed_through_us is None:
            closed_through_us = old['closed_through_us']
        if old['closed_through_us'] is not None and closed_through_us < old['closed_through_us']:
            raise ValueError('Closure marker cannot move backward')
    db.execute('''INSERT INTO brute_force_state VALUES (?, ?, ?, ?)
        ON CONFLICT(source_id, source_ip) DO UPDATE SET
        latest_event_time_us=excluded.latest_event_time_us,
        closed_through_us=excluded.closed_through_us''',
        (source_id, source_ip, latest_event_time_us, closed_through_us))


def add_attempt(db, source_id, source_ip, generation_id, record_start_offset,
                record_sequence, event_timestamp_us):
    _transaction(db)
    _uuid(generation_id); _integer(record_start_offset, 'record_start_offset', 0)
    _integer(record_sequence, 'record_sequence', 1); _integer(event_timestamp_us, 'event_timestamp_us')
    state = _rows(db, 'SELECT * FROM brute_force_state WHERE source_id=? AND source_ip=?',
                  (source_id, source_ip))
    if not state:
        raise ValueError('Attempt requires per-IP state')
    checkpoint = get_checkpoint(db, source_id)
    if checkpoint is not None:
        generations = {row['generation_id']: row['generation_seq']
                       for row in get_generations(db, source_id)}
        if generation_id in generations:
            current = generations[checkpoint['generation_id']]
            incoming = generations[generation_id]
            if (record_sequence <= checkpoint['record_sequence']
                    or incoming < current or incoming > current + 1
                    or (incoming == current
                        and record_start_offset < checkpoint['byte_offset'])):
                raise ValueError('Attempt precedes the committed checkpoint')
    reference = state[0]['latest_event_time_us']
    if not reference - WINDOW_US <= event_timestamp_us <= reference:
        raise ValueError('Attempt is outside the inclusive reference window')
    # Closure markers are checked during event admission, not restoration: older
    # accepted attempts may remain in the deque after an incident closes.
    db.execute('''INSERT INTO brute_force_attempts
        (source_id, source_ip, generation_id, record_start_offset, record_sequence, event_timestamp_us)
        VALUES (?, ?, ?, ?, ?, ?)''',
        (source_id, source_ip, generation_id, record_start_offset, record_sequence, event_timestamp_us))
    return db.execute('SELECT last_insert_rowid()').fetchone()[0]


def get_attempts(db, source_id, source_ip):
    return _rows(db, '''SELECT * FROM brute_force_attempts WHERE source_id=? AND source_ip=?
        ORDER BY event_timestamp_us, record_sequence''', (source_id, source_ip))


def prune_attempts(db, source_id, source_ip):
    """Prune strictly below reference-30s, never relative to wall clock."""
    _transaction(db)
    cursor = db.execute('''DELETE FROM brute_force_attempts
        WHERE source_id=? AND source_ip=? AND event_timestamp_us < (
            SELECT latest_event_time_us - ? FROM brute_force_state
            WHERE source_id=? AND source_ip=?)''',
        (source_id, source_ip, WINDOW_US, source_id, source_ip))
    return cursor.rowcount


if __name__ == "__main__":
    initialize_database()
