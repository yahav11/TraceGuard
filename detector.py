import time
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

test_mode = True

if test_mode:
    log_path = "test_requests.jsonl"
    storage.DB_PATH = "traceguard_test.db"
else:
    log_path = "/var/log/apache2/access.log"
    storage.DB_PATH = "traceguard.db"


def save_alert(line):
    with open("alerts.log", "a", encoding="utf-8") as alert_file:
        alert_file.write(line)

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

# Monitoring
def monitor_logs(log_path, test_mode):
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
                event = parse_json_log(line)

                if event is None:
                    continue

                values = extract_request_values(event)
                # Brute Force detection
                if event.get("login_result") == "FAILED":
                    try:
                        ip = event["ip"]
                        timestamp = datetime.fromisoformat(
                            event["timestamp"]
                        )

                        brute_force_result = brute_force_detector.process_failed_login(
                            ip, timestamp
                        )

                        persist_closed_incidents(
                            brute_force_detector,
                            brute_force_incident_ids
                        )

                        # Persist watchlist entry
                        if brute_force_result["current_severity"] in (
                            "MEDIUM", "HIGH"
                        ):
                            entry = brute_force_detector.watchlist[ip]

                            storage.save_watchlist_entry(
                                source_ip=ip,
                                first_seen=entry["first_seen"].isoformat(),
                                last_seen=entry["last_seen"].isoformat(),
                                expires_at=entry["expires_at"].isoformat(),
                                severity=entry["severity"]
                            )

                    except (KeyError, ValueError, TypeError):
                        print("Invalid login event")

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
                    ip = incident["ip"]

                    if event_type == "NEW":
                        incident_id = storage.create_incident(
                            attack_type="Brute Force",
                            source_ip=ip,
                            severity=incident["severity"],
                            timestamp=incident["first_seen"].isoformat(),
                            request_path=event["path"],
                            total_attempts=incident["total_attempts"]
                        )

                        brute_force_incident_ids[ip] = incident_id

                        print("ALERT: Possible Brute Force")
                        print("Severity:", incident["severity"])
                        print("Incident saved. ID:", incident_id)

                        save_alert(line)

                    elif event_type in ("UPDATED", "ESCALATED"):
                        incident_id = brute_force_incident_ids[ip]

                        storage.update_incident(
                            incident_id=incident_id,
                            severity=incident["severity"],
                            timestamp=incident["last_seen"].isoformat(),
                            total_attempts=incident["total_attempts"]
                        )

                        if event_type == "ESCALATED":
                            print("ALERT: Brute Force severity increased")
                            print("Severity:", incident["severity"])
                            save_alert(line)

                        else:
                            print("Brute Force incident updated")

                        print("Incident ID:", incident_id)
                        print("Total attempts:", incident["total_attempts"])

            # Signature-based alert handling
            if attacks:
                for attack in attacks:
                    print("ALERT: Possible", attack)

                    if log_path.endswith(".jsonl"):
                        incident_id = storage.create_incident(
                            attack_type=attack,
                            source_ip=event["ip"],
                            severity="N/A",
                            timestamp=event["timestamp"],
                            request_path=event["path"]
                        )

                        print("Incident saved. ID:", incident_id)

                print(line)
                save_alert(line)

            elif not brute_force_detected:
                if brute_force_result is not None:
                    print("Failed login: Below threshold")
                else:
                    print("Normal request:", line)


if __name__ == "__main__":
    monitor_logs(log_path, test_mode)