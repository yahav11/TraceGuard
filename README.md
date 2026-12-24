<div align="center">

<img src="./traceguard-banner.png" alt="TraceGuard — Log-Based Web Intrusion Detection System" width="100%" />

**A Python-based academic intrusion detection system for identifying suspicious web requests, tracking failed login attempts, and exploring security incidents through a local dashboard.**

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Storage](https://img.shields.io/badge/Storage-SQLite-003B57?logo=sqlite&logoColor=white)
![Logs](https://img.shields.io/badge/Input-JSONL-555555)
![Scope](https://img.shields.io/badge/Scope-Academic%20IDS-7C3AED)

</div>

---

## Overview

**TraceGuard** is an educational, signature-based intrusion detection system (IDS) for HTTP activity. It processes structured request logs, flags selected attack indicators, maintains incidents and their history in SQLite, and displays findings in a local, read-only web dashboard.

The project was developed around a controlled web-security lab using **DVWA (Damn Vulnerable Web Application)**. It is designed to **detect suspicious patterns**, not to prove an exploit succeeded or to block an attacker.

## Lab environment & deployment context

TraceGuard was developed and demonstrated in a controlled **Ubuntu virtual machine (VM)** running **Apache, PHP and DVWA (Damn Vulnerable Web Application)**. DVWA is an intentionally vulnerable application used as the source of HTTP activity and authentication events; TraceGuard is the separate monitoring system that analyzes those events.

The VM provides a dedicated environment for experimenting with web security without targeting real external services. During live demonstrations, controlled test requests are issued to DVWA, the PHP collector appends structured events to a local JSONL file, and the Python detector processes those events into security incidents.

```mermaid
flowchart LR
    U["Lab user / browser"] --> A
    subgraph VM["Ubuntu VM — controlled security lab"]
        A["Apache + PHP / DVWA"] --> B["PHP collector"]
        B --> C["Local JSONL request log"]
        C --> D["TraceGuard detector"]
        D --> E[("SQLite database")]
        E --> F["Local TraceGuard dashboard"]
    end
```

| Component | Role in the lab |
| --- | --- |
| Ubuntu VM | Hosts the controlled web application and monitoring workflow. |
| Apache + PHP | Serves DVWA and supports request logging through the collector integration. |
| DVWA | Provides intentionally vulnerable endpoints for authorized lab demonstrations. |
| PHP collector | Captures selected request metadata and explicit login outcomes into JSONL. |
| TraceGuard detector | Reads and validates records, detects suspicious activity, and persists incidents and recovery state. |
| Dashboard | Presents the stored findings, incident history, evidence and watchlist locally. |

### What can be reproduced outside the VM?

| Workflow | Environment required |
| --- | --- |
| Automated unit tests | Python and SQLite; no VM, Apache or DVWA required. |
| Synthetic log detection and dashboard | Python and the included fixture; no live web application required. |
| Synthetic Brute Force escalation demo | Python; creates a separate temporary log and database. |
| End-to-end live DVWA demonstration | A configured lab environment with Apache/PHP, DVWA, collector and readable JSONL source. |

**This repository contains the TraceGuard source and supporting integration files, not a complete VM image or a preconfigured DVWA installation.** Cloning the repository is enough to try the synthetic workflows below, but live monitoring requires the collector and lab application to be configured separately. The documented live source is `/var/log/traceguard/requests.jsonl`.

## Features

- **Web attack indicators:** SQL Injection, Cross-Site Scripting (XSS), Command Injection and Path Traversal using predefined signatures.
- **Brute Force detection:** tracks failed logins by source IP within a 30-second sliding event-time window.
- **Incident lifecycle:** records incident creation, severity escalation, updates and closure for Brute Force activity.
- **IP watchlist:** flags IPs that reach MEDIUM or HIGH Brute Force severity for a 24-hour informational period.
- **Persistent storage:** incidents, incident history, selected redacted evidence, watchlist entries and recovery state in SQLite.
- **Append-only recovery:** resumes from the last committed complete JSONL record after a detector restart, avoiding reprocessing of already committed source records.
- **Local dashboard:** Hebrew RTL interface with incident counters, attack-category distribution, filters and incident details.
- **Automated tests and synthetic demonstration:** standard-library unit tests and a self-contained Brute Force escalation demo.

## Detection coverage

| Category | Implemented approach |
| --- | --- |
| SQL Injection | Matches selected SQL statement patterns, including `SELECT * FROM`, `INSERT INTO`, and `DELETE FROM`. |
| XSS | Matches selected script-tag, HTML event-handler and `javascript:` indicators. |
| Command Injection | Matches selected shell operator/command combinations, command substitution and backticks. |
| Path Traversal | Matches traversal markers such as `../`, `..;`, and `..\\`. |
| Brute Force | Counts structured `login_result: "FAILED"` events per IP within a 30-second window. |

The signatures are intentionally limited. Both false positives and false negatives are possible.

### Brute Force severity

| Failed login attempts in 30 seconds | Severity | Watchlist |
| ---: | :---: | :---: |
| 0–4 | No new alert | No |
| 5–19 | LOW | No |
| 20–49 | MEDIUM | Yes |
| 50+ | HIGH | Yes |

A Brute Force incident becomes eligible for closure after **30 minutes of inactivity**. Its recorded severity represents the highest level reached during its lifecycle, not necessarily the current 30-second count. A watchlist entry is informational and **does not block traffic**.

## Architecture

```mermaid
flowchart TD
    A[DVWA / PHP application] --> B[PHP request logger]
    B --> C[Append-only requests.jsonl]
    C --> D[Python detector]
    D --> E[Signature rules]
    D --> F[Brute Force state machine]
    E --> G[(SQLite)]
    F --> G
    D --> H[Recovery checkpoint]
    H --> G
    G --> I[Read-only local dashboard]
```

The PHP collector in `request_logger.php` records request metadata and allowlisted GET/POST string parameters. Its `traceguard_log_login()` function can emit authentication outcomes when integrated into the application. The accompanying `dvwa-security.conf` contains Apache/PHP integration settings; adding that configuration to a server is a separate deployment step.

**Important:** Brute Force detection requires actual `FAILED` login-result events. Ordinary HTTP requests alone do not establish a failed login.

## Technology stack

| Layer | Technology |
| --- | --- |
| Detection and processing | Python 3.10+ |
| Request logging | PHP, JSON Lines (JSONL) |
| Database | SQLite |
| Dashboard backend | Python standard-library HTTP server |
| Dashboard frontend | HTML, CSS, JavaScript |
| Test framework | `unittest` |
| Lab operating environment | Ubuntu virtual machine |
| Web server | Apache |
| Lab application | DVWA |

The Python detector and dashboard do not require third-party Python packages for the documented local workflow.

## Getting started (without the VM)

The following steps reproduce the detector and dashboard locally using synthetic data. They do not require the original lab VM.

### 1. Clone the repository

```bash
git clone https://github.com/yahav11/TraceGuard.git
cd TraceGuard
```

Use **Python 3.10 or later** (Python 3.11+ is recommended). Run commands from the repository directory.

### 2. Run the automated tests

```bash
python3 -B -m unittest discover -v
```

On Windows, replace `python3` with `python` if needed.

### 3. Run the detector against the included synthetic log

```bash
python3 -B detector.py --mode test
```

This reads `test_requests.jsonl`, stores results in `traceguard_test.db`, processes complete uncommitted records, and exits. Re-running against the same unchanged file/database pair resumes from its checkpoint instead of duplicating previously committed records.

### 4. Start the test dashboard in another terminal

```bash
python3 -B dashboard.py --database ./traceguard_test.db --test-mode
```

Open **http://127.0.0.1:8000**.

> Start the detector first to create the test database. The dashboard opens the database read-only; it does not initialize an absent database.

## Interactive Brute Force demo

For a **separate synthetic demonstration** that does not modify your regular test or live database:

```bash
python3 -B demo_brute_force.py
```

Open the printed local dashboard address (default: **http://127.0.0.1:8001**) and follow the terminal prompt. The demo creates failed-login events in a temporary directory and verifies the progression:

```text
5 failed logins  → LOW
20 failed logins → MEDIUM (watchlist)
50 failed logins → HIGH (watchlist)
```

For an unattended verification run:

```bash
python3 -B demo_brute_force.py --auto --exit-after-demo
```

The demo does not send real login requests.

## Live lab mode (configured Ubuntu VM)

Run the following commands inside the configured lab environment. They start TraceGuard, not Apache or DVWA; those services and the collector must already be configured.

The intended live source is:

```text
/var/log/traceguard/requests.jsonl
```

After the PHP collector is correctly integrated and that file is readable, run:

**Terminal 1 — Detector**

```bash
python3 -B detector.py --mode live
```

**Terminal 2 — Dashboard**

```bash
python3 -B dashboard.py --database ./traceguard.db
```

Then open **http://127.0.0.1:8000**.

Live mode follows newly appended complete JSONL records. The dashboard displays database state; it does not perform detection by itself. A dashboard refresh will not discover new attacks until the detector has processed and committed the corresponding records.

**Deployment caution:** Live mode expects the configured log at the exact path above. The file must be readable by the detector process, and the selected database must not be a populated legacy database lacking the required recovery metadata. See [`RECOVERY_STORAGE.md`](RECOVERY_STORAGE.md) before redeploying or reusing databases.

## Recovery and data integrity

For the structured JSONL pipeline, TraceGuard tracks a durable byte-offset checkpoint, source identity and a SHA-256 integrity seal for the committed log prefix. Each complete record's detection effects and checkpoint update are committed together in a SQLite transaction.

This is **restart recovery for one append-only log and one detector process**, not general-purpose file recovery. The current implementation intentionally rejects incompatible source changes, including rotation, truncation, replacement and committed-prefix modifications. It does not automatically migrate legacy populated databases or merge historical databases.

See [`RECOVERY_STORAGE.md`](RECOVERY_STORAGE.md) for the exact constraints and fresh-deployment workflow.

## Project structure

```text
TraceGuard/
├── detector.py                 # JSONL processing, incidents and recovery
├── detection_rules.py          # Signature-based attack indicators
├── brute_force_detector.py     # Sliding-window login analysis
├── parser.py                   # Request parsing and validation
├── storage.py                  # SQLite persistence and recovery schema
├── dashboard.py                # Read-only local HTTP dashboard
├── request_logger.php          # PHP request / login-result collector
├── dvwa-security.conf          # DVWA Apache/PHP integration example
├── demo_brute_force.py         # Isolated synthetic escalation demo
├── templates/                  # Dashboard HTML
├── static/                     # Dashboard CSS and JavaScript
├── test_requests.jsonl         # Structured synthetic log fixture
├── test_access.log             # Legacy Apache-log fixture
├── test_*.py                   # Automated tests
├── DETECTION_RULES.md          # Detection semantics and limitations
├── DASHBOARD.md                # Dashboard behavior and safety notes
└── RECOVERY_STORAGE.md         # Recovery guarantees and limitations
```

## Security and limitations

TraceGuard is an **academic detection prototype**, not a production IDS/IPS or a replacement for a WAF, SIEM or endpoint-security platform.

- It detects **suspicious indicators**, not confirmed compromise or execution.
- It does **not** automatically block IP addresses or stop requests.
- Signature coverage is narrow; detection accuracy has not been established by a production benchmark.
- The dashboard is **loopback-only**, read-only and **unauthenticated**. Do not expose it to the internet.
- Evidence is selectively redacted and size-limited, but arbitrary secret values cannot be guaranteed to be recognized. Avoid collecting credentials in the first place.
- Recovery assumes one stable append-only source file and one detector process. Rotation and truncation are not supported.
- Legacy Apache log parsing exists, but the configured test/live workflows and durable recovery use structured JSONL events.
- Synthetic tests do not establish readiness for production-scale traffic.

## Further documentation

- [`DETECTION_RULES.md`](DETECTION_RULES.md) — exact signatures, Brute Force thresholds and event validation.
- [`DASHBOARD.md`](DASHBOARD.md) — dashboard views, read-only behavior and security decisions.
- [`RECOVERY_STORAGE.md`](RECOVERY_STORAGE.md) — persistence model, checkpoint rules and deployment constraints.

---

<div align="center">

**TraceGuard — turning web-request logs into explainable security incidents.**

[View the source on GitHub](https://github.com/yahav11/TraceGuard)

</div>
