import time
from datetime import datetime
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
else:
    log_path = "/var/log/apache2/access.log"


def save_alert(line):
    with open("alerts.log", "a", encoding="utf-8") as alert_file:
        alert_file.write(line)


# Monitoring
def monitor_logs(log_path, test_mode):
    brute_force_detector = BruteForceDetector()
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

                time.sleep(0.5)
                continue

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

                    if event_type == "NEW":
                        print("ALERT: Possible Brute Force")
                        print("Severity:", incident["severity"])
                        save_alert(line)

                    elif event_type == "ESCALATED":
                        print("ALERT: Brute Force severity increased")
                        print("Severity:", incident["severity"])
                        save_alert(line)

                    elif event_type == "UPDATED":
                        print("Brute Force incident updated")
                        print("Total attempts:", incident["total_attempts"])

            # Signature-based alert handling
            if attacks:
                for attack in attacks:
                    print("ALERT: Possible", attack)

                print(line)
                save_alert(line)

            elif not brute_force_detected:
                if brute_force_result is not None:
                    print("Failed login: Below threshold")
                else:
                    print("Normal request:", line)


if __name__ == "__main__":
    monitor_logs(log_path, test_mode)