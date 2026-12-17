from collections import defaultdict, deque
from datetime import datetime, timedelta


class BruteForceDetector:

    def __init__(self):
        self.time_window = timedelta(seconds=30)
        self.watchlist_duration = timedelta(hours=24)
        self.incident_timeout = timedelta(minutes=30)

        self.low_threshold = 5
        self.medium_threshold = 20
        self.high_threshold = 50

        self.login_attempts = defaultdict(deque)
        self.active_incidents = {}
        self.closed_incidents = []
        self.watchlist = {}

        self.severity_levels = {
            "NONE": 0,
            "LOW": 1,
            "MEDIUM": 2,
            "HIGH": 3
        }

    def register_attempt(self, ip, timestamp):
        attempts = self.login_attempts[ip]

        attempts.append(timestamp)

        while attempts and timestamp - attempts[0] > self.time_window:
            attempts.popleft()

        return len(attempts)

    def calculate_severity(self, count):
        if count >= self.high_threshold:
            return "HIGH"

        if count >= self.medium_threshold:
            return "MEDIUM"

        if count >= self.low_threshold:
            return "LOW"

        return "NONE"

    def update_incident(self, ip, timestamp, count, severity):

        if ip not in self.active_incidents:

            if severity == "NONE":
                return None

            self.active_incidents[ip] = {
                "ip": ip,
                "first_seen": timestamp,
                "last_seen": timestamp,
                "total_attempts": count,
                "window_attempts": count,
                "severity": severity,
                "status": "ACTIVE"
            }

        else:
            incident = self.active_incidents[ip]

            incident["last_seen"] = timestamp
            incident["total_attempts"] += 1
            incident["window_attempts"] = count

            if (
                    self.severity_levels[severity]
                    > self.severity_levels[incident["severity"]]
            ):
                incident["severity"] = severity

        return self.active_incidents[ip]

    def update_watchlist(self, ip, timestamp, severity):
        if severity not in ("MEDIUM", "HIGH"):
            return

        if not self.is_watchlisted(ip, timestamp):
            self.watchlist[ip] = {
                "first_seen": timestamp,
                "last_seen": timestamp,
                "expires_at": timestamp + self.watchlist_duration,
                "severity": severity
            }

        else:
            entry = self.watchlist[ip]

            entry["last_seen"] = timestamp
            entry["expires_at"] = timestamp + self.watchlist_duration

            if (
                    self.severity_levels[severity]
                    > self.severity_levels[entry["severity"]]
            ):
                entry["severity"] = severity

    def is_watchlisted(self, ip, timestamp):
        entry = self.watchlist.get(ip)

        if entry is None:
            return False

        if timestamp >= entry["expires_at"]:
            return False

        return True

    def close_inactive_incidents(self, timestamp):
        for ip, incident in list(self.active_incidents.items()):

            inactivity = timestamp - incident["last_seen"]

            if inactivity >= self.incident_timeout:
                incident["status"] = "CLOSED"
                incident["closed_at"] = timestamp

                self.closed_incidents.append(incident)

                del self.active_incidents[ip]

    def process_failed_login(self, ip, timestamp):
        self.close_inactive_incidents(timestamp)

        was_watchlisted = self.is_watchlisted(ip, timestamp)

        previous_incident = self.active_incidents.get(ip)

        previous_severity = (
            previous_incident["severity"]
            if previous_incident is not None
            else "NONE"
        )

        count = self.register_attempt(ip, timestamp)

        severity = self.calculate_severity(count)

        incident = self.update_incident(
            ip, timestamp, count, severity
        )

        self.update_watchlist(ip, timestamp, severity)

        event_type = "NONE"

        if incident is not None:

            if previous_incident is None:
                event_type = "NEW"

            elif (
                    self.severity_levels[incident["severity"]]
                    > self.severity_levels[previous_severity]
            ):
                event_type = "ESCALATED"

            else:
                event_type = "UPDATED"

        return {
            "ip": ip,
            "window_attempts": count,
            "current_severity": severity,
            "incident": incident,
            "event_type": event_type,
            "was_watchlisted": was_watchlisted,
            "watchlisted": self.is_watchlisted(ip, timestamp)
        }

    def restore_watchlist(self, entries):
        restored = {}

        for entry in entries:
            ip = entry["source_ip"]

            restored[ip] = {
                "first_seen": datetime.fromisoformat(
                    entry["first_seen"]
                ),
                "last_seen": datetime.fromisoformat(
                    entry["last_seen"]
                ),
                "expires_at": datetime.fromisoformat(
                    entry["expires_at"]
                ),
                "severity": entry["severity"]
            }

        self.watchlist = restored

        return len(self.watchlist)


    def restore_active_incidents(self, entries):
        incident_ids = {}

        for entry in entries:
            ip = entry["source_ip"]

            self.active_incidents[ip] = {
                "ip": ip,
                "first_seen": datetime.fromisoformat(
                    entry["first_seen"]
                ),
                "last_seen": datetime.fromisoformat(
                    entry["last_seen"]
                ),
                "total_attempts": entry["total_attempts"],
                "window_attempts": 0,
                "severity": entry["severity"],
                "status": "ACTIVE"
            }

            incident_ids[ip] = entry["id"]

        return incident_ids