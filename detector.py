import argparse
from copy import deepcopy
import time
from pathlib import Path
from datetime import datetime, timezone
import storage
from parser import (
    parse_log,
    parse_json_log,
    extract_request_values
)
from detection_rules import (
    detect_path_traversal,
    detect_sql_injection,
    detect_xss,
    detect_command_injection
)
from brute_force_detector import BruteForceDetector

ROOT = Path(__file__).resolve().parent
MODE_CONFIG = {
    "test": ("test_requests.jsonl", "traceguard_test.db"),
    "live": ("/var/log/traceguard/requests.jsonl", "traceguard.db"),
}


def main(argv=None):
    parser = argparse.ArgumentParser(description="TraceGuard request detector")
    parser.add_argument("--mode", choices=MODE_CONFIG, default="test",
                        help="Select paired log/database configuration (default: test)")
    args = parser.parse_args(argv)
    log_name, database_name = MODE_CONFIG[args.mode]

    def resolve_path(value):
        path = Path(value)
        return (path if path.is_absolute() else ROOT / path).resolve()

    log_path = resolve_path(log_name)
    database_path = resolve_path(database_name)
    # Opening validates readability without writing or initializing the database.
    try:
        with log_path.open("r", encoding="utf-8"):
            pass
    except OSError as error:
        parser.error(f"Cannot read selected {args.mode} log '{log_path}': {error}")

    storage.DB_PATH = str(database_path)
    print("Selected mode:", args.mode)
    print("Log path:", log_path)
    print("Database path:", database_path)
    monitor_logs(str(log_path), args.mode == "test")


def save_alert(attack_type, incident_id=None, severity="N/A"):
    """Log fixed detection metadata only; never accept raw source records."""
    import json
    allowed = {"Brute Force", "Path Traversal", "SQL Injection", "XSS", "Command Injection"}
    if attack_type not in allowed or severity not in {"N/A", "LOW", "MEDIUM", "HIGH"}:
        raise ValueError("Invalid alert metadata")
    if incident_id is not None and type(incident_id) is not int:
        raise ValueError("Invalid incident ID")
    summary = dict(attack_type=attack_type, incident_id=incident_id, severity=severity)
    with open("alerts.log", "a", encoding="utf-8") as alert_file:
        alert_file.write(json.dumps(summary) + "\n")

def persist_closed_incidents(detector, incident_ids):
    for incident in detector.closed_incidents:
        ip = incident["ip"]
        incident_id = incident_ids.get(ip)

        if incident_id is not None:
            closed = storage.close_incident(
                incident_id=incident_id,
                timestamp=incident["closed_at"].isoformat()
            )

            if closed:
                del incident_ids[ip]
                print("Incident closed. ID:", incident_id)
            else:
                raise RuntimeError(
                    f"Could not close incident {incident_id}"
                )

    detector.closed_incidents.clear()

def persist_signature_incident_in_transaction(connection, event, attack):
    incident_id = storage.create_incident_in_transaction(
        connection, attack_type=attack, source_ip=event["ip"], severity="N/A",
        timestamp=datetime.fromisoformat(event["timestamp"]).astimezone(timezone.utc).isoformat(),
        request_path=storage.safe_request_path(event["path"], event))
    storage.save_incident_evidence_in_transaction(connection, incident_id, event, attack)
    return incident_id


def persist_signature_incident(event, attack):
    with storage.detection_transaction() as connection:
        return persist_signature_incident_in_transaction(connection, event, attack)


def _persist_closures(connection, candidate, candidate_ids):
    for incident in candidate.closed_incidents:
        incident_id = candidate_ids.get(incident["ip"])
        if incident_id is not None:
            if not storage.close_incident_in_transaction(
                    connection, incident_id, incident["closed_at"].isoformat()):
                raise RuntimeError(f"Could not close incident {incident_id}")
            del candidate_ids[incident["ip"]]
    candidate.closed_incidents.clear()


def persist_failed_login_in_transaction(connection, candidate, candidate_ids, event):
    result = candidate.process_failed_login(event["ip"], datetime.fromisoformat(event["timestamp"]).astimezone(timezone.utc))
    _persist_closures(connection, candidate, candidate_ids)
    ip = event["ip"]
    if result["current_severity"] in ("MEDIUM", "HIGH"):
        entry = candidate.watchlist[ip]
        storage.save_watchlist_entry_in_transaction(
            connection, source_ip=ip, first_seen=entry["first_seen"].isoformat(),
            last_seen=entry["last_seen"].isoformat(),
            expires_at=entry["expires_at"].isoformat(), severity=entry["severity"])
    incident = result["incident"]
    if incident is not None:
        if result["event_type"] == "NEW":
            incident_id = storage.create_incident_in_transaction(
                connection, attack_type="Brute Force", source_ip=ip,
                severity=incident["severity"], timestamp=incident["first_seen"].isoformat(),
                request_path=storage.safe_request_path(event["path"], event),
                total_attempts=incident["total_attempts"])
            candidate_ids[ip] = incident_id
        else:
            incident_id = candidate_ids[ip]
            if not storage.update_incident_in_transaction(
                    connection, incident_id, incident["severity"],
                    incident["last_seen"].isoformat(), incident["total_attempts"]):
                raise RuntimeError(f"Could not update incident {incident_id}")
        storage.save_incident_evidence_in_transaction(connection, incident_id, event, "Brute Force")
        result["incident_id"] = incident_id
    return result


def persist_failed_login(detector, incident_ids, event):
    """Compatibility wrapper; publish staged memory only after commit."""
    candidate, candidate_ids = deepcopy(detector), dict(incident_ids)
    with storage.detection_transaction() as connection:
        result = persist_failed_login_in_transaction(connection, candidate, candidate_ids, event)
    detector.__dict__ = candidate.__dict__
    incident_ids.clear()
    incident_ids.update(candidate_ids)
    return result


# Monitoring
def _monitor_apache_logs(log_path, test_mode):
    storage.initialize_database()

    brute_force_detector = BruteForceDetector()
    brute_force_incident_ids = {}

    if not test_mode:
        current_time = datetime.now(timezone.utc).isoformat()

        entries = storage.get_active_watchlist(current_time)

        restored_count = brute_force_detector.restore_watchlist(
            entries
        )

        print("Restored watchlist entries:", restored_count)

        active_entries = storage.get_active_brute_force_incidents()

        brute_force_incident_ids = (
            brute_force_detector.restore_active_incidents(
                active_entries
            )
        )

        print(
            "Restored active incidents:",
            len(brute_force_incident_ids)
        )

        brute_force_detector.close_inactive_incidents(
            datetime.now(timezone.utc)
        )

        persist_closed_incidents(
            brute_force_detector,
            brute_force_incident_ids
        )


    with open(log_path, "r", encoding="utf-8") as log:

        if test_mode:
            log.seek(0, 0)
        else:
            log.seek(0, 2)

        print("Monitoring started...")

        while True:
            line = log.readline()

            if not line:
                if test_mode:
                    break

                brute_force_detector.close_inactive_incidents(
                    datetime.now(timezone.utc)
                )

                persist_closed_incidents(
                    brute_force_detector,
                    brute_force_incident_ids
                )

                time.sleep(0.5)
                continue

            if log_path.endswith(".jsonl"):
                event = parse_json_log(line)
                if event is None:
                    continue

            if not test_mode:
                brute_force_detector.close_inactive_incidents(
                    datetime.now(timezone.utc)
                )

                persist_closed_incidents(
                    brute_force_detector,
                    brute_force_incident_ids
                )


            brute_force_result = None
            # JSON log parsing
            if log_path.endswith(".jsonl"):
                values = extract_request_values(event)
                # Brute Force detection
                if event.get("login_result") == "FAILED":
                    brute_force_result = persist_failed_login(
                        brute_force_detector, brute_force_incident_ids, event)

            # Apache log parsing
            else:
                decoded = parse_log(line)

                if decoded is None:
                    continue

                values = [decoded]

            # Attack detection
            attacks = []

            if any(detect_path_traversal(v) for v in values):
                attacks.append("Path Traversal")

            if any(detect_sql_injection(v) for v in values):
                attacks.append("SQL Injection")

            if any(detect_xss(v) for v in values):
                attacks.append("XSS")

            if any(detect_command_injection(v) for v in values):
                attacks.append("Command Injection")

            # Alert handling
            # Brute Force alert handling
            brute_force_detected = False

            if brute_force_result is not None:
                event_type = brute_force_result["event_type"]
                incident = brute_force_result["incident"]

                if incident is not None:
                    brute_force_detected = True
                    incident_id = brute_force_result["incident_id"]
                    if event_type == "NEW":
                        print("ALERT: Possible Brute Force")
                        print("Incident saved. ID:", incident_id)
                    elif event_type == "ESCALATED":
                        print("ALERT: Brute Force severity increased")
                    else:
                        print("Brute Force incident updated")
                    print("Severity:", incident["severity"])
                    print("Incident ID:", incident_id)
                    print("Total attempts:", incident["total_attempts"])
                    if event_type in ("NEW", "ESCALATED"):
                        save_alert("Brute Force", incident_id, incident["severity"])

            # Signature-based alert handling
            if attacks:
                for attack in attacks:
                    print("ALERT: Possible", attack)

                    if log_path.endswith(".jsonl"):
                        incident_id = persist_signature_incident(event, attack)
                        print("Incident saved. ID:", incident_id)
                        save_alert(attack, incident_id)
                    else:
                        save_alert(attack)

            elif not brute_force_detected:
                if brute_force_result is not None:
                    print("Failed login: Below threshold")
                else:
                    print("Normal request")


def _source_identity(log):
    import os
    stat = os.fstat(log.fileno())
    return [stat.st_dev, stat.st_ino]


def _verify_append_only(log, path, identity, minimum_size):
    import os
    handle = os.fstat(log.fileno())
    try:
        named = Path(path).stat()
    except FileNotFoundError as error:
        raise RuntimeError("Source log disappeared; replacement/rotation is unsupported") from error
    if ([handle.st_dev, handle.st_ino] != identity
            or [named.st_dev, named.st_ino] != identity):
        raise RuntimeError("Source log was replaced; rotation is unsupported")
    if handle.st_size < minimum_size:
        raise RuntimeError("Source log was truncated; automatic reset is prohibited")
    return handle.st_size


def _prepare_recovery(log, path, test_mode, engine):
    import hashlib
    import json
    import sqlite3
    from contextlib import closing
    from uuid import uuid4
    source = str(Path(path).resolve())
    mode = 'test' if test_mode else 'live'
    database = Path(storage.DB_PATH).resolve()
    # Refuse populated legacy databases BEFORE any schema writes. Their processing
    # boundary and below-threshold windows cannot be inferred from incident rows.
    if database.exists():
        with closing(sqlite3.connect(database.as_uri()+'?mode=ro',uri=True)) as old:
            tables = {row[0] for row in old.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            metadata = storage.get_metadata(old) if 'recovery_metadata' in tables else None
            if metadata is None:
                for table in ('incidents','incident_history','incident_evidence','watchlist'):
                    if table in tables and old.execute('SELECT 1 FROM '+table+' LIMIT 1').fetchone():
                        raise RuntimeError("Legacy database has no recovery checkpoint. Preserve it and use a fresh database; no checkpoint was inferred")
            else:
                storage.validate_identity(old, mode, source)
                if storage.get_checkpoint(old,source) is None:
                    raise RuntimeError("Bound recovery database has no checkpoint; explicit initialization is required")
    storage.initialize_database()
    identity = _source_identity(log)
    hasher = hashlib.sha256()
    with storage.detection_transaction() as db:
        if storage.get_metadata(db) is None:
            storage.initialize_metadata(db,mode,source,storage.datetime_to_us(datetime.now(timezone.utc)))
            generation = str(uuid4())
            manifest = dict(identity=identity, checked_bytes=0, sha256=hasher.hexdigest())
            storage.register_generation(db,source,generation,0,json.dumps(manifest),0)
            storage.set_checkpoint(db,source,generation,0,0,0)
        storage.validate_identity(db,mode,source)
        checkpoint = storage.get_checkpoint(db,source)
        generations = storage.get_generations(db,source)
        if len(generations) != 1 or generations[0]['generation_id'] != checkpoint['generation_id']:
            raise RuntimeError("Only one append-only log generation is supported")
        manifest = json.loads(generations[0]['file_identity'])
        if manifest.get('identity') != identity or manifest.get('checked_bytes') != checkpoint['byte_offset']:
            raise RuntimeError("Log identity or integrity metadata mismatch; do not reset the checkpoint")
        _verify_append_only(log,path,identity,checkpoint['byte_offset'])
        log.seek(0)
        remaining = checkpoint['byte_offset']
        while remaining:
            chunk = log.read(min(1024*1024,remaining))
            if not chunk:
                raise RuntimeError("Committed log prefix is missing")
            hasher.update(chunk);remaining -= len(chunk)
        if hasher.hexdigest() != manifest.get('sha256'):
            raise RuntimeError("Committed source prefix changed; truncation/rewrite is unsupported")
        # Restore, never replay committed attempts through detection logic.
        rows = storage._rows(db,"SELECT * FROM incidents WHERE attack_type='Brute Force' AND status='ACTIVE' ORDER BY id")
        if len({row['source_ip'] for row in rows}) != len(rows):
            raise RuntimeError("Multiple active Brute Force incidents for one IP")
        ids = engine.restore_active_incidents(rows)
        engine.restore_watchlist(storage._rows(db,'SELECT * FROM watchlist'))
        engine.latest_attempt.clear()
        for state in storage.get_states(db,source):
            ip = state['source_ip']
            engine.latest_attempt[ip] = storage.us_to_datetime(state['latest_event_time_us'])
            if state['closed_through_us'] is not None:
                engine.closed_through[ip] = storage.us_to_datetime(state['closed_through_us'])
            for attempt in storage.get_attempts(db,source,ip):
                engine.login_attempts[ip].append(storage.us_to_datetime(attempt['event_timestamp_us']))
            if ip in engine.active_incidents:
                engine.active_incidents[ip]['window_attempts'] = len(engine.login_attempts[ip])
        if not set(ids).issubset(engine.latest_attempt):
            raise RuntimeError("Active incident is missing recovery state")
    return source, identity, checkpoint, hasher, ids


def _save_engine_references(db, source, engine):
    for ip, timestamp in engine.latest_attempt.items():
        storage.save_state(db,source,ip,storage.datetime_to_us(timestamp),
                           storage.datetime_to_us(engine.closed_through[ip]) if ip in engine.closed_through else None)
        storage.prune_attempts(db,source,ip)


def _notify_committed(alerts):
    import logging
    for attack, ident, severity in alerts:
        print("ALERT: Possible",attack,"Incident ID:",ident,"Severity:",severity)
        try:
            if severity == 'N/A':
                save_alert(attack,ident)
            else:
                save_alert(attack,ident,severity)
        except OSError:
            logging.getLogger(__name__).warning("Committed alert notification could not be written")


def monitor_recoverable_jsonl(log_path, test_mode):
    """Single-process append-only reader; binary offsets follow complete records."""
    import json
    import logging
    path = Path(log_path).resolve()
    with path.open('rb') as log:
        engine = BruteForceDetector()
        source, identity, checkpoint, hasher, ids = _prepare_recovery(log,path,test_mode,engine)
        observed_size = _verify_append_only(log,path,identity,checkpoint['byte_offset'])
        print("Monitoring started...",flush=True)
        while True:
            observed_size = max(observed_size,_verify_append_only(log,path,identity,observed_size))
            start = log.tell()
            raw = log.readline()
            if not raw or not raw.endswith(b'\n'):
                log.seek(start)
                if test_mode:
                    break
                # Never expire historical state while an incomplete backlog
                # record is waiting for its terminating newline.
                if not raw and log.tell() == _verify_append_only(log,path,identity,observed_size):
                    candidate, next_ids = deepcopy(engine), dict(ids)
                    candidate.close_inactive_incidents(datetime.now(timezone.utc))
                    if candidate.closed_incidents:
                        with storage.detection_transaction() as db:
                            if storage.get_checkpoint(db,source) != checkpoint:
                                raise RuntimeError("Checkpoint changed by another writer")
                            _persist_closures(db,candidate,next_ids)
                            _save_engine_references(db,source,candidate)
                        engine.__dict__ = candidate.__dict__
                        ids = next_ids
                time.sleep(.5)
                continue
            end = log.tell()
            try:
                event = parse_json_log(raw.decode('utf-8'))
            except UnicodeDecodeError:
                logging.getLogger(__name__).warning("Rejected structured event: invalid UTF-8")
                event = None
            candidate, next_ids = deepcopy(engine), dict(ids)
            next_hash = hasher.copy();next_hash.update(raw)
            alerts = []
            sequence = checkpoint['record_sequence']+1
            with storage.detection_transaction() as db:
                if storage.get_checkpoint(db,source) != checkpoint:
                    raise RuntimeError("Checkpoint changed by another writer")
                if event is not None:
                    timestamp = datetime.fromisoformat(event['timestamp'])
                    # Catch-up is event-time based. Wall-clock cleanup happens
                    # only at a complete EOF, never before replaying the backlog.
                    result = None
                    if event.get('login_result') == 'FAILED':
                        result = persist_failed_login_in_transaction(db,candidate,next_ids,event)
                    else:
                        candidate.close_inactive_incidents(timestamp)
                        _persist_closures(db,candidate,next_ids)
                    _save_engine_references(db,source,candidate)
                    if result is not None and result['accepted']:
                        storage.add_attempt(db,source,event['ip'],checkpoint['generation_id'],
                                            start,sequence,storage.datetime_to_us(timestamp))
                    if result is not None and result['incident'] is not None and result['event_type'] in ('NEW','ESCALATED'):
                        alerts.append(('Brute Force',result['incident_id'],result['incident']['severity']))
                    values = extract_request_values(event)
                    for attack, rule in (
                        ('Path Traversal',detect_path_traversal),('SQL Injection',detect_sql_injection),
                        ('XSS',detect_xss),('Command Injection',detect_command_injection)):
                        if any(rule(value) for value in values):
                            ident = persist_signature_incident_in_transaction(db,event,attack)
                            alerts.append((attack,ident,'N/A'))
                _verify_append_only(log,path,identity,max(observed_size,end))
                manifest = dict(identity=identity,checked_bytes=end,sha256=next_hash.hexdigest())
                db.execute('UPDATE log_generation SET file_identity=? WHERE source_id=? AND generation_id=?',
                           (json.dumps(manifest),source,checkpoint['generation_id']))
                storage.set_checkpoint(db,source,checkpoint['generation_id'],end,sequence,
                                       max(checkpoint['updated_at_us'],storage.datetime_to_us(datetime.now(timezone.utc))))
                next_checkpoint = storage.get_checkpoint(db,source)
            engine.__dict__ = candidate.__dict__
            ids, checkpoint, hasher = next_ids, next_checkpoint, next_hash
            _notify_committed(alerts)


def monitor_logs(log_path, test_mode):
    if str(log_path).endswith('.jsonl'):
        return monitor_recoverable_jsonl(log_path, test_mode)
    return _monitor_apache_logs(log_path, test_mode)


if __name__ == "__main__":
    main()