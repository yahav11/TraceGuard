# TraceGuard detection rules

TraceGuard is an academic IDS for suspected HTTP attacks and failed logins.
It does not confirm successful exploitation or automatically block IP addresses.

Signature detection in detection_rules.py:

- SQL Injection: selected SQL statement signatures, case-insensitive.
- XSS: script tags, selected HTML event-handler and JavaScript URI indicators.
- Command Injection: selected shell operator/command combinations, substitution
  and backtick indicators.
- Path Traversal: the existing ../, ..; and backslash traversal indicators.

Brute Force in brute_force_detector.py:

- Same source IP, inclusive 30-second sliding event-time window.
- Fewer than 5 failures: no new alert; 5-19 LOW, 20-49 MEDIUM, 50+ HIGH.
- Identical timestamps count separately. Accepted late events insert chronologically
  within the current window; older events are excluded with a value-free warning.
- One active incident per IP; cumulative attempts and historical peak severity are
  distinct from current window attempts. Close after 30 minutes of inactivity.
- MEDIUM/HIGH qualify for a 24-hour informational watchlist. Closure does not remove
  watchlist entries. Window and closure references persist across JSONL restarts.

The intended collector writes /var/log/traceguard/requests.jsonl. Structured GET/POST
values are treated as PHP superglobal application values and are NOT URL-decoded
again. PHP logger source is not present in this repository: confirm the exact path
field assignment when reviewing the collector. Local fixtures contain script-like
paths and already-decoded parameter values. Raw Apache request targets use one
unquote pass in the legacy parser; Apache mode has no structured authentication
outcomes and is not the configured live source or the recovery-supported pipeline.

Structured events require nonempty string IP/timestamp/path, a valid IP address,
and a parseable timezone-aware timestamp. Optional get/post must be objects or PHP
empty arrays ([]); optional login_result must be FAILED or SUCCESS. Optional method
must be nonempty text. Invalid complete events produce diagnostics without payloads
and are checkpointed without detection effects. Values not strings remain outside
the existing signature extraction logic.

Evidence selects matching fields for each attack category, including paths.
Sensitive fields are redacted; evidence has field/value/serialized-size limits.
Alerts contain fixed metadata, not raw requests. Source records remain unchanged;
collectors must avoid recording credentials at ingestion. See DASHBOARD.md for
rendering and RECOVERY_STORAGE.md for implemented recovery and migration policy.

Limitations: narrow signatures, potential false positives/negatives, no full SQL,
HTML or shell parsing, no measured compromise probability, and no response analysis.
Changing these rules or application decoding assumptions requires separate approval.
All five categories were previously tested in the isolated DVWA lab; this round's
verification uses local synthetic tests only and does not access that VM.

Run the complete current suite: python -B -m unittest discover -v
The current finalization adds restart, transaction, and append-only integrity tests.
