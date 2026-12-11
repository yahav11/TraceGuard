import time
from parser import (
    parse_log,
    parse_json_log,
    extract_request_values
)
from detection_rules import (
    detect_path_traversal,
    detect_sql_injection,
    detect_xss
)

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

            # JSON log parsing
            if log_path.endswith(".jsonl"):
                event = parse_json_log(line)

                if event is None:
                    continue

                values = extract_request_values(event)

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

            # Alert handling
            if attacks:
                for attack in attacks:
                    print("ALERT: Possible", attack)

                print(line)
                save_alert(line)

            else:
                print("Normal request:", line)


if __name__ == "__main__":
    monitor_logs(log_path, test_mode)