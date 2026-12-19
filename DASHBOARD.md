# TraceGuard dashboard

Run from this repository with Python 3.10 or later. No packages, Flask, internet access, detector process or DVWA are required. The standard-library HTTP server is used because Flask was unavailable locally. This small server is intended for a local academic demonstration.

Windows PowerShell:

```powershell
cd C:\projects\TraceGuard
python dashboard.py --database .\traceguard_test.db --test-mode
```

Ubuntu (instructions only; no VM changes were performed):

```sh
cd /path/to/TraceGuard
python3 dashboard.py --database ./traceguard_test.db --test-mode
```

Open http://127.0.0.1:8000. For live records pass `--database ./traceguard.db` without `--test-mode`. Default database is traceguard.db beside the script. Use --test-mode for any custom synthetic database name; traceguard_test.db is automatically identified. Database files are never merged. The dashboard never creates or migrates a database and opens SQLite using mode=ro. A missing database returns a visible refresh error. An existing empty database shows empty states.

Offline deployment: copy dashboard.py, templates/ and static/ alongside the existing project, plus all Python source and tests for validation of the complete project, using removable media. Python and SQLite support are the only prerequisites. There is no pip installation, CDN or build step. Run against a separately transferred synthetic database for demonstrations. Do not distribute live logs, credentials or database files in source archives.

Evidence migration: storage.initialize_database adds incident_evidence (incident_id primary/foreign key, evidence text) idempotently. Existing tables and records are unchanged. The detector records actual signature-matching fields, including path matches, with sensitive fields and known credential values redacted. Evidence is bounded to 16 KiB with field and excerpt limits; Brute Force records only FAILED metadata. Request paths redact recognized sensitive query parameters. Alert logging contains only attack type, incident ID and severity, and raw source records are no longer printed. No historical evidence associations are inferred. Redaction cannot recognize arbitrary unknown secrets; the collector must avoid recording credentials in the original source log. Existing historical records are not retroactively sanitized.

The dashboard shows suspected activity, not proof of successful exploitation. Brute Force severity is lifecycle peak; signature severity is N/A. UTC is used for expiration comparisons; legacy timestamps without an offset are assumed UTC. Watchlist behavior and detection thresholds are unchanged. Refresh preserves filters and open incident IDs. Database errors preserve old displayed values with a stale-data message.

Security: loopback binding is fixed; debug mode and write endpoints do not exist. Payloads enter the DOM through textContent. Static paths are explicitly allowlisted. CSP and no-store headers are sent. There is no authentication: only use locally on a trusted workstation. Database snapshots are short read transactions with a two-second lock timeout. All records are loaded per refresh; pagination is outside this academic scope. The HTTP server is not intended for public production deployment.

Validation: `python -m unittest discover -v` (Windows), `python3 -m unittest discover -v` (Ubuntu). Tests use temporary databases only. No VM access is necessary. The synthetic existing traceguard_test.db can be viewed without running the detector. No live database initialization was performed during development.

Created: dashboard.py, templates/index.html, static/dashboard.css, static/dashboard.js, test_dashboard.py, DASHBOARD.md. Modified: storage.py (additive evidence table and writer), detector.py (evidence persistence calls), .gitignore (archives and SQLite sidecars). No detection rules or lifecycle logic changed.


Current frontend: Hebrew RTL light theme, technical LTR values, clickable KPI cards,
and database-driven interactive vertical bars. Filters and expanded incident IDs
survive refresh. KPI accessible names include current counts; styling is unchanged.

The JSONL detector now persists exact sliding windows and complete-record byte
checkpoints, and commits all detection effects for a source record atomically.
A populated legacy database without a checkpoint is not automatically migrated.
Use a fresh deployment/database and see RECOVERY_STORAGE.md for exact offline
Ubuntu commands and append-only source limitations. Test mode reruns resume rather
than duplicating fixture incidents. Demo: python3 -B demo_brute_force.py (port 8001).
No runtime databases or real logs should be included in a source deployment.
