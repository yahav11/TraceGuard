import time
from urllib.parse import unquote

test_mode = True

if test_mode:
    log_path = "test_access.log"
else:
    log_path = "/var/log/apache2/access.log"

#Parsing
def parse_log(line):
    parts = line.split('"')

    if len(parts) < 2:
        return None

    request = parts[1]
    request_parts = request.split()

    if len(request_parts) < 2:
        return None

    path = request_parts[1]
    decoded = unquote(path)

    return decoded

#Path Traversal Detection
def detect_path_traversal(decoded):
    patterns = ["../", "..;", "..\\"]

    for pattern in patterns:
        if pattern in decoded:
            return True

    return False

def save_alert(line):
    with open("alerts.log", "a") as alert_file:
        alert_file.write(line)

#Monitoring
def monitor_logs(log_path, test_mode):
    with open(log_path, "r") as log:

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

            decoded = parse_log(line)

            if decoded is None:
                continue

            if detect_path_traversal(decoded):
                print("ALERT:Possible Path Traversal")
                print(line)
                save_alert(line)
            else:
                print("Normal request:", line)



monitor_logs(log_path, test_mode)