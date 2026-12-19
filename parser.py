from urllib.parse import unquote
import json
import logging
from datetime import datetime
from ipaddress import ip_address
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


def parse_json_log(line):
    """Return a validated collector event, or a value-free diagnostic."""
    def reject(reason):
        logging.getLogger(__name__).warning("Rejected structured event: %s", reason)
        return None

    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        return reject("invalid JSON")
    if not isinstance(event, dict):
        return reject("expected object")
    for field in ("ip", "timestamp", "path"):
        if not isinstance(event.get(field), str) or not event[field].strip():
            return reject("missing or invalid " + field)
    try:
        ip_address(event["ip"])
    except ValueError:
        return reject("invalid ip")
    try:
        timestamp = datetime.fromisoformat(event["timestamp"])
    except ValueError:
        return reject("invalid timestamp")
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        return reject("timestamp requires timezone")
    for field in ("get", "post"):
        if field in event:
            params = event[field]
            # PHP json_encode emits [] for an empty associative array.
            if not isinstance(params, dict) and params != []:
                return reject("invalid " + field + " container")
    if "login_result" in event and (
        not isinstance(event["login_result"], str)
        or event["login_result"] not in ("FAILED", "SUCCESS")
    ):
        return reject("invalid login_result")
    if "method" in event and (
        not isinstance(event["method"], str) or not event["method"].strip()
    ):
        return reject("invalid method")
    return event


def extract_request_values(event):
    values = []

    path = event.get("path", "")

    if isinstance(path, str):
        values.append(path)

    for field in ["get", "post"]:
        params = event.get(field, {})

        if isinstance(params, dict):
            for value in params.values():
                if isinstance(value, str):
                    values.append(value)

    return values