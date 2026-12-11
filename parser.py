from urllib.parse import unquote
import json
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
    try:
        event = json.loads(line)

        if not isinstance(event, dict):
            return None

        return event

    except json.JSONDecodeError:
        return None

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