# TraceGuard: implemented append-only recovery

TraceGuard is an offline academic IDS, not a production security platform.
Persistent recovery is now integrated for the intended structured JSONL source.
The original stage 40.5.4A/4B schema and shared-transaction primitives are retained.

## Supported architecture

One detector process, one local append-only UTF-8 JSONL file, one SQLite database.
No automatic rotation, truncation recovery, generation switching, log deletion,
retention manager, distributed coordination, or automatic legacy migration exists.

Mode selection remains `python detector.py --mode test|live` (default test):

- test: test_requests.jsonl + traceguard_test.db beside detector.py; process all
  uncommitted complete records, then exit. Rerunning resumes, not duplicates.
- live: /var/log/traceguard/requests.jsonl + traceguard.db beside detector.py;
  process all uncommitted complete records, then follow appends.

Relative paths are based on the script directory. Opening/validating the selected
log precedes storage initialization. There is no fallback source or database.

## Recovery data and invariants

Exact DDL is the `DDL` tuple in storage.py, recovery schema version 1:

- recovery_metadata: singleton mode/source binding, version, bootstrap policy.
- log_generation: durable UUID (one generation only), sequence zero, file_identity.
- log_checkpoint: generation, next unread byte offset, source record sequence,
  update time. Offset is after a committed newline-terminated record.
- brute_force_state: per-IP latest accepted event time and closed-through marker.
- brute_force_attempts: distinct accepted records, source positions/sequences and
  timestamps. Indexed by source/IP/timestamp/sequence; identical timestamps are
  separate attempts. No request payloads or credentials are stored here.

Recovery timestamps are signed integer UTC epoch microseconds with no float
conversion. Existing dashboard-facing incident timestamps remain ISO strings.
Detector-created incident/watchlist timestamps are canonical UTC. The unchanged
legacy storage APIs still expect callers to supply consistently formatted times.

The logical source ID is its resolved absolute path. file_identity stores JSON
containing the open file's device/inode identity and an integrity seal: checked
byte length and SHA-256 of the committed prefix. The seal changes atomically with
the checkpoint; the physical identity and UUID remain fixed. Hashing is incremental
while following, and the committed prefix is checked once at restart.

A changed inode/device, missing source, observed shrink, or mismatched committed
prefix causes an explicit error. The detector never resets a checkpoint silently.
In-place truncation followed by regrowth between checks cannot always be detected
while running; restart prefix verification detects changes to committed bytes.
This is an append-only lab contract, not a general filesystem journal. Uncommitted
partial bytes removed while stopped cannot be reconstructed from the database.

## Processing and transactions

The binary reader preserves exact byte offsets and source order. Partial trailing
records wait for a newline and are not checkpointed. In test mode the reader exits
without consuming such a partial record; the next run resumes at its start.
Malformed complete records, including invalid UTF-8, receive a value-free warning
and advance the checkpoint with no event-driven detection effects.

For each complete record, detection_transaction owns one BEGIN IMMEDIATE:

1. Verify the database checkpoint matches the reader's expected checkpoint.
2. Work on detached candidate Brute Force state and incident-ID mapping.
3. Apply event-time lifecycle, incident/history/evidence/watchlist operations.
4. Persist accepted attempts, references, closure markers and reference-window
   pruning. Apply all signature categories from this record in the same transaction.
5. Update prefix integrity metadata and advance the checkpoint last.
6. Commit; only then publish candidate memory and send best-effort notifications.

Any storage/programming failure propagates and stops monitoring. The transaction
rolls back, candidate memory is discarded, and restart retries the uncommitted
record. A failure after commit but before memory publication requires restart;
the committed checkpoint prevents reapplying the record. No automatic retry loop.
Console/file notification failure does not undo committed detection effects.

The standalone persist_failed_login and persist_signature_incident wrappers remain
available for compatibility. The live JSONL reader uses their shared-connection
variants. No checkpoint or window is derived from incident timestamps.

## Exact sliding-window restoration

Restore accepted attempt rows directly into timestamp-ordered deques, never through
process_failed_login. Restore per-IP references and closure markers from their own
table, including IPs with fewer than five failures. Load incident cumulative totals
and peak severity unchanged from incidents; restore relevant watchlist rows even
if expired at restart wall-clock time, because backlog uses historical event time.

- window_attempts = accepted deque entries in the inclusive reference-minus-30s
  through reference window; pruning removes only timestamps strictly below it.
- total_attempts = cumulative incident total under existing lifecycle rules.
- severity = historical lifecycle peak, not the present window severity.

Restoration itself increments none of these quantities and emits no history,
evidence, alerts, or watchlist renewal. A distinct fifth/twentieth/fiftieth record
across restart causes the same LOW/MEDIUM/HIGH transition as uninterrupted input.

Late records remain admissible inside the inclusive current window. Older records
or records at/before a persisted closure marker cannot update Brute Force state.
Signature detection remains independent. The original source bytes are untouched.

## Backlog and idle closure

Do not expire state using restart wall-clock time before catch-up. Each validated
backlog record applies existing 30-minute inactivity rules using its event time.
After complete EOF, live mode may close idle incidents using current UTC time.
Idle closure/history and closure markers commit together without advancing the log
checkpoint. An incomplete trailing record postpones idle cleanup until complete.
Test mode exits at EOF without wall-clock cleanup, preserving fixture semantics.

When a failed-login record itself closes its own previous incident after inactivity,
that record starts the next lifecycle in source order. The closed-through exclusion
boundary is one microsecond before that triggering event time, so distinct attempts
with the exact same timestamp still count. CLOSED history retains the actual
observed closure time. Independently observed idle closures retain the inclusive
closed-through boundary. This avoids dropping the first attempt of a new burst.

Keep per-IP references and closure markers indefinitely. Keep accepted attempts
until strictly outside their per-IP reference window, not merely old by wall clock.
There is no source-log deletion API. Future deletion would require finalized
metadata, a durable completion checkpoint, and an approved minimum retention period.

## Fresh database and legacy handling

An empty database may be explicitly bound to the source and initialized at byte
zero in a single transaction. A populated legacy database with no recovery metadata
is refused before schema writes. A bound database missing its checkpoint is also
refused; there is no guessed boundary or automatic explicit_baseline deployment.

Preserve the legacy database unchanged. Deploy current source/assets into a NEW
folder with NO databases or runtime logs copied. Start with a fresh database and
process all complete records available in the retained source from byte zero.
Continuity cannot extend before the earliest records actually retained in that log.
Do not concatenate old logs or merge legacy incidents into the new database.
A legacy database may still be inspected independently with the read-only dashboard.

Source path, mode, physical file identity and database remain paired across restart.
Moving/copying a recovery database to another log/path is intentionally rejected.
Do not reuse a recovery database for a new synthetic fixture or replaced source.

## Offline Ubuntu deployment and verification (instructions only)

Use CURRENT working source, not an older deployment ZIP. Replace SRC with the
mounted offline source folder. These commands make a new deployment directory;
`mkdir` must succeed before proceeding. They deliberately omit all databases/logs
except the two intentional synthetic fixtures.

```sh
SRC=/path/to/current/TraceGuard
DEPLOY="$HOME/TraceGuard-recovery"
mkdir "$DEPLOY" && \
cp "$SRC"/*.py "$SRC"/*.md "$SRC"/test_requests.jsonl "$SRC"/test_access.log "$DEPLOY"/ && \
cp -R "$SRC"/templates "$SRC"/static "$DEPLOY"/
cd "$DEPLOY"
python3 -B -m unittest discover -v
python3 -B demo_brute_force.py --auto --exit-after-demo
python3 -B detector.py --mode test
```

Read-only synthetic dashboard (separate terminal):

```sh
cd "$HOME/TraceGuard-recovery"
python3 -B dashboard.py --database ./traceguard_test.db --test-mode
```

For the existing readable PHP collector log, start live detection in that new
folder (no VM configuration changes are required by this project):

```sh
cd "$HOME/TraceGuard-recovery"
python3 -B detector.py --mode live
```

Live dashboard, another terminal after the database is created:

```sh
cd "$HOME/TraceGuard-recovery"
python3 -B dashboard.py --database ./traceguard.db
```

Open http://127.0.0.1:8000 manually. Stop/restart only the detector to verify that
counts/history do not duplicate; appended records are processed on restart.
Dashboard and demo need only the standard library; no pip/CDN/build step.
Python 3.11+ is recommended. Actual execution was verified on local Windows only.

## Costs and limitations

A candidate engine copy and reference persistence are proportional to retained
per-IP state. Attempt insert/pruning uses the existing index; normal deque appends
are amortized O(1), late insertions O(window length). Prefix verification is O(bytes
already committed) at startup; hashing is incremental thereafter. There is no full
request archive. High volumes, file tampering, host/disk corruption, collector loss,
duplicate logical emissions at distinct byte offsets and concurrent detector
processes are outside the academic guarantee. A checkpoint mismatch detects some
concurrent-writer cases but is not a process-locking service.

The externally observed idle timer is not replayed as an independent timer journal.
Already committed closures are restored; catch-up applies event-time inactivity
and then wall-clock idle cleanup. Partial records can defer idle cleanup. These are
explicit lab lifecycle choices, not a claim of identical wall-clock scheduling.

## Storage API foundation retained

All *_in_transaction detection operations and recovery mutators use the supplied
connection, require an active transaction/foreign keys and never commit themselves.
Public legacy wrappers own standalone transactions and must not be nested inside
shared boundaries. detection_transaction rolls back escaping exceptions including
commit failures and interruptions. Arbitrary caller SQL COMMIT is not prevented.

Recovery APIs: initialize_recovery_schema, initialize_metadata, validate_identity,
get_metadata, register_generation/get_generations, set_checkpoint/get_checkpoint,
save_state/get_states, add_attempt/get_attempts/prune_attempts, datetime_to_us and
us_to_datetime. Schema initialization remains idempotent and preserves legacy rows.
Tests use temporary databases only.
