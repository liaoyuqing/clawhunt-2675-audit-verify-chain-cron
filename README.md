# audit-verify-chain

Append-only audit hash chain with an operator command (`audit-verify`) and a
daily scheduled verification job that is guaranteed to run on a single
instance through a database lease. When the chain is broken, an alert is handed
to the notification module for the system administrator and the auditor.

Implemented for work item S2-AUDIT-004 (audit log integrity verification
command and scheduled job). All fixtures and demo records are fictional.

## What it does

* **Write path** (`audit_chain.chain.AuditChain`): every audit record is
  appended with a dense per-org `seq`, the previous record digest in
  `prev_hash`, and its own SHA-256 digest in `record_hash`. The digest covers
  `id, org_id, site_id, seq, action, entity_type, entity_id, actor_id,
  payload, created_at` and is bound to `prev_hash`, so changing a field,
  moving a record to another site, or re-linking a row invalidates it.
* **Verification** (`audit_chain.verifier`): walks the chain once, recomputes
  every digest, checks that `prev_hash` points at the predecessor, detects
  gaps, duplicate sequences and a truncated tail, and classifies each anomaly as
  `content_tampered`, `chain_link_broken`, `missing_records`,
  `genesis_mismatch`, `duplicate_seq`, `tail_truncated` or
  `head_anchor_mismatch`. Besides the record walk it also self-reports the
  recomputed head (last seq/hash) and the stored head, so a deleted `LAST`
  record shows up as `tail_truncated` even though the remaining links are clean.
* **Append-only head anchor** (`audit_chain.head_guard`): a database trigger
  installed by both the test bootstrap and the Alembic migration forbids
  `DELETE` on `audit_chain_head`, a `last_seq` rewind, a skip-ahead of more
  than one, and a same-seq `last_hash` rewrite, so an attacker cannot remove the
  tail and rewind the anchor in the same breath. Normal appends (seq + 1) pass.
* **Command** (`audit_chain.cli`): `audit-verify --org 3f6f1c1e-0d2a-4a8b-9d5e-0a7b1c2d3e4f [--from 2026-01-05]`
  persists one `audit_verify_run` row and exits 0 (intact), 1 (broken),
  2 (usage) or 3 (run failed).
* **Scheduled job** (`audit_chain.scheduler`): `audit-verify-scheduler --once`
  for cron/systemd timers, or `--loop` to stay resident until the next
  `--at HH:MM`. It takes the database lease first; a losing instance writes a
  `skipped_lease_held` row, performs no scan and raises no alert.
* **Alerting** (`audit_chain.notifier`): on a broken chain one
  `notification_outbox` row per active `admin`/`auditor` recipient is queued
  for the notification worker. The message lists break positions and record ids
  but never copies payload content.

## Requirements

* Python 3.11 or newer
* SQLAlchemy 2.0 (declared in `pyproject.toml`; the only runtime dependency)
* pytest 8 for the test suite
* PostgreSQL 16 is the production target. The suite runs on SQLite by default
  so it works with no service to install, and runs end-to-end on PostgreSQL 16
  when `AUDIT_TEST_DSN` is set (see *Running on PostgreSQL 16* below). The DSN
  comes from `AUDIT_DATABASE_URL` in production; nothing is hard-coded.

## Install and run

```bash
python -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

Create a demo database with 12 fictional records:

```bash
python scripts/seed_demo.py --database-url "sqlite+pysqlite:///./demo.db"
```

Expected output:

```
seeded org 3f6f1c1e-0d2a-4a8b-9d5e-0a7b1c2d3e4f with 12 record(s)
```

Run a verification (intact chain):

```bash
audit-verify --org 3f6f1c1e-0d2a-4a8b-9d5e-0a7b1c2d3e4f \
  --database-url "sqlite+pysqlite:///./demo.db"
```

Expected output (JSON on stdout, exit code 0). The run id, duration and digest
change per run; the counts below are stable:

```json
{
  "run_id": "b0d4b9d0-5a1f-4a6e-9e0f-2d8d1d6f8d31",
  "org_id": "3f6f1c1e-0d2a-4a8b-9d5e-0a7b1c2d3e4f",
  "trigger": "cli",
  "status": "ok",
  "duration_ms": 5,
  "rejected_at_lease": false,
  "lease_holder": null,
  "alert_status": null,
  "alert_recipients": [],
  "checked_count": 12,
  "scanned_count": 12,
  "break_count": 0,
  "first_break_position": null,
  "tampered_ids": [],
  "missing_seqs": [],
  "breaks": [],
  "head_seq": 12,
  "head_hash": "1f0c8a7a0d94d5f2b3c9a1e6b7d4c2f8a0e5b3d1c7a9f2b4d6e8c0a1b3d5f7e9",
  "from_date": null,
  "window_start_seq": null
}
```

The real values from the recorded demo run are in
`docs/evidence/manual-walkthrough.log`.

Run the nightly job once (cron/systemd shape):

```bash
audit-verify-scheduler --once \
  --org 3f6f1c1e-0d2a-4a8b-9d5e-0a7b1c2d3e4f \
  --database-url "sqlite+pysqlite:///./demo.db"
```

Expected output:

```
3f6f1c1e-0d2a-4a8b-9d5e-0a7b1c2d3e4f: ok breaks=0 run=6d1c2f4a-9b3e-4c7d-8a1f-0e5b2c9d4a63
```

## Running on PostgreSQL 16

The production target is PostgreSQL 16 (the platform convention also ships
pgvector). You can run the entire suite and the three acceptance criteria
against a real PostgreSQL 16 server; each test gets its own throw-away schema
and drops it afterwards, so nothing is left behind in the database.

Point `AUDIT_TEST_DSN` at the server and run the suite normally:

```bash
export AUDIT_TEST_DSN="postgresql+psycopg://USER:PASSWORD@HOST:PORT/DBNAME"
python -m pytest -v
```

On PowerShell:

```powershell
$env:AUDIT_TEST_DSN = "postgresql+psycopg://USER:PASSWORD@HOST:PORT/DBNAME"
python -m pytest -v
```

When `AUDIT_TEST_DSN` is unset the suite falls back to SQLite, so the fast local
regression run needs no database at all. The two-process lease race in
`tests/test_ac3_single_instance.py` also runs on PostgreSQL: the workers are
real OS processes that connect to the same server and compete on the same
`audit_verify_lease` row.

Run the migration round trip on PostgreSQL (it prints `Context impl
PostgresqlImpl` instead of `SQLiteImpl`):

```bash
export AUDIT_DATABASE_URL="postgresql+psycopg://USER:PASSWORD@HOST:PORT/DBNAME"
python -m alembic upgrade head
python -m alembic downgrade base
python -m alembic upgrade head
```

Reproduce every PostgreSQL evidence file in one shot:

```bash
export AUDIT_TEST_DSN="postgresql+psycopg://USER:PASSWORD@HOST:PORT/DBNAME"
python scripts/record_pg16_evidence.py
```

This writes `docs/evidence/alembic-roundtrip-pg16.log`,
`docs/evidence/pytest-pg16.log`, `docs/evidence/ac-states-pg16.log` and
`docs/evidence/ac3-two-process-pg16.log`, masking the password and server
address. The recorded run below was against **PostgreSQL 16.16 with pgvector
0.8.7**.

## Tests

```bash
python -m pytest -v
```

SQLite (default, fast local regression), measured on Windows 11, Python
3.11.9, pytest 8.3.4:

```
collected 69 items

tests\test_ac1_tamper_detection.py .........                             [100%]
tests\test_ac2_break_location.py ..........                              [100%]
tests\test_ac2_tail_and_head_guard.py ......                             [100%]
tests\test_ac3_single_instance.py ........                               [100%]
tests\test_scheduler_job.py .......                                      [100%]
tests\test_settings_and_schema.py ..........                             [100%]
tests\test_support_behaviour.py ...................                      [100%]

============================= 69 passed in 6.48s =============================
```

PostgreSQL 16.16 + pgvector 0.8.7 (`AUDIT_TEST_DSN` set), same 69 tests, each
in its own schema:

```
collected 69 items

tests\test_ac1_tamper_detection.py .........                             [ 13%]
tests\test_ac2_break_location.py ..........                              [ 28%]
tests\test_ac2_tail_and_head_guard.py ......                             [ 37%]
tests\test_ac3_single_instance.py ........                               [ 49%]
tests\test_scheduler_job.py .......                                      [ 60%]
tests\test_settings_and_schema.py ..........                             [ 75%]
tests\test_support_behaviour.py ...................                      [100%]

======================= 69 passed in 214.53s (0:03:34) ========================
```

Per-test reruns of the concurrency suite (5 consecutive runs of
`tests/test_ac3_single_instance.py`) all exited 0; see
`docs/evidence/ac-measurements.log` (SQLite) and
`docs/evidence/ac-measurements-pg16.log` (PostgreSQL).

Full recorded logs: `docs/evidence/pytest-sqlite.log` (SQLite) and
`docs/evidence/pytest-pg16.log` (PostgreSQL 16).

### Acceptance criteria map

| AC | Test file | Tests |
| --- | --- | --- |
| 1. tampered record id is reported | `tests/test_ac1_tamper_detection.py` | 9 |
| 2. deleted middle record reports the break location | `tests/test_ac2_break_location.py` | 10 |
| 2b. tail deletion & append-only head anchor | `tests/test_ac2_tail_and_head_guard.py` | 6 |
| 3. two instances, only one verifies | `tests/test_ac3_single_instance.py` | 8 |
| supporting: digest, persistence, alerting, CLI | `tests/test_support_behaviour.py` | 19 |
| supporting: daily job configuration | `tests/test_scheduler_job.py` | 7 |
| supporting: env configuration, site_id coverage, migration present | `tests/test_settings_and_schema.py` | 10 |

## Data model

| Table | Purpose |
| --- | --- |
| `audit_log` | append-only records, unique `(org_id, seq)`, `prev_hash` + `record_hash` |
| `audit_chain_head` | per-org head anchor (last seq + hash) used to detect tail truncation |
| `audit_verify_run` | one row per attempt: status, counts, break list, missing seqs, alert result, lease holder |
| `audit_verify_lease` | single-row lease (`name`, `holder`, `expires_at`, `version`) |
| `notification_recipient` | local stub of the notification module directory (role admin/auditor) |
| `notification_outbox` | alerts queued for the notification worker |

Business columns follow the platform convention: `id`, `org_id`, `site_id`,
`created_at`, `created_by`, `updated_at`, `deleted_at`; amounts are integers in
cents.

### Why `updated_at` and `deleted_at` are not hashed

A maintenance update and a soft delete are legitimate writes that happen after
the record was created. Hashing them would make every routine update look like
tampering. The digest therefore covers the content fields only, and soft-deleted
rows stay in the chain so their `seq` is not reported as missing. This is
covered by `test_updated_at_change_is_not_tampering` and
`test_soft_deleted_row_still_in_chain_is_not_missing`.

## Single-instance guarantee

`DatabaseLease.acquire` is one conditional UPDATE:

```sql
UPDATE audit_verify_lease SET holder = :me, expires_at = :ttl
WHERE name = :name AND expires_at <= :now;
```

Exactly one competing transaction gets `rowcount = 1`; everyone else gets 0 and
either inserts (first ever run) or stands down. The insert happens inside a
savepoint, so a lost race is an `IntegrityError` that is caught instead of
poisoning the transaction. A crashed holder is recovered automatically once
`expires_at` passes (default TTL 900 s, `--lease-ttl`).

Tests start real OS processes (2 and 4 at a time) behind a `multiprocessing`
barrier, so the race is actual, not simulated.

## Alerting integration point

The notification module is a separate work order. This repository talks to it
through the `Notifier` protocol with two implementations:

* `OutboxNotifier` (default) writes `notification_outbox` rows; the
  notification worker drains them. **Integration point:** the worker should send
  `subject`/`body` to `recipient_address` on `channel` and set `status` from
  `pending` to `sent` with `sent_at`.
* `LoggingNotifier` writes to the log only, for a smoke run.

To swap in the real module, pass it to the `VerifyService` constructor as the
`notifier` argument; no other code changes are needed. Recipients are read from
`notification_recipient` where `role in ('admin','auditor')` and
`active is true`; when nobody is subscribed the run records
`alert_status = no_recipients` instead of failing silently.

## Configuration

All configuration is read from the environment in one place,
`audit_chain/settings.py`; no credential and no connection string is
stored in the repository. Operational tunables have documented defaults so the
scheduler can start unattended, but the DSN never does in production: with
`AUDIT_ENV=production` a missing `AUDIT_DATABASE_URL` is a startup error
rather than a silent fall-back (`test_production_requires_an_explicit_dsn`).

| Variable | Required | Default | Meaning |
| --- | --- | --- | --- |
| `AUDIT_DATABASE_URL` | production | local SQLite file in development | SQLAlchemy DSN |
| `AUDIT_ENV` | no | `development` | `production` makes the DSN mandatory |
| `AUDIT_VERIFY_ORGS` | yes for the scheduler | empty | comma-separated org ids |
| `AUDIT_LEASE_TTL_SECONDS` | no | `900` | lease lifetime in seconds |
| `AUDIT_LEASE_HOLDER` | no | `host:pid` | lease holder label |
| `AUDIT_RUN_AT` | no | `02:30` | local time of the daily run |
| `AUDIT_LOG_LEVEL` | no | `INFO` | scheduler log level |

A malformed value (non-numeric TTL, impossible clock time) raises
`ConfigurationError` at start-up instead of being silently ignored.

### Cron / systemd

```cron
30 2 * * *  /opt/app/.venv/bin/audit-verify-scheduler --once --org 3f6f1c1e-0d2a-4a8b-9d5e-0a7b1c2d3e4f
```

A systemd timer works the same way. The lease still matters because a
deployment overlap can start a second copy.

## Repository layout

```
src/audit_chain/
  canonical.py   digest rules and canonical JSON
  chain.py       append path
  verifier.py    chain walk and break classification
  lease.py       database lease
  notifier.py    alert rendering and outbox adapter
  runner.py      verification service (persist, alert, lease gating)
  cli.py         audit-verify
  scheduler.py   audit-verify-scheduler
  models.py      SQLAlchemy 2 models
  settings.py    environment-only configuration
  db.py          engine/session helpers
  seed.py        fictional demo data
scripts/seed_demo.py
migrations/      Alembic environment and initial revision
tests/           pytest suite (69 tests)
docs/evidence/   recorded run logs and AC measurements
```

## Known limits

* The command, the nightly job and the single-instance lease are verified on
  both SQLite (default) and PostgreSQL 16.16 (with `AUDIT_TEST_DSN` set), where
  every test runs in its own schema. The recorded PostgreSQL run and the
  two-process lease race are in `docs/evidence/pytest-pg16.log` and
  `docs/evidence/ac3-two-process-pg16.log`. Load/performance at large volume is
  still not benchmarked.
* `--from YYYY-MM-DD` narrows the reporting window, not the scan: the chain is
  always recomputed from genesis so links resolve. Damage older than the window
  is skipped by design (no re-alerting on history), which is documented in
  `test_from_date_window_reports_only_new_damage`.
* Detecting a rewrite of the entire chain (an attacker recomputes every digest
  and the head anchor) requires an external anchor such as a signed daily
  digest or an append-only object store. The in-database trigger protects the
  head anchor against deletion, rewind, skip-ahead and rewrite, so a tail
  deletion cannot be paired with a matching anchor edit; it cannot stop an
  attacker with full DDL rights from dropping the trigger, which is why the
  external anchor is still recommended for the strongest guarantee.
* Alert transport is the stub outbox described above; e-mail/SMS delivery
  belongs to the notification work order.
* The test suite and the demo create tables with `Base.metadata.create_all`
  for speed. Alembic is configured (`alembic.ini`, `migrations/`, initial
  revision `0001_initial`) and the upgrade -> downgrade -> upgrade round trip
  is recorded on PostgreSQL 16 (`docs/evidence/alembic-roundtrip-pg16.log`,
  showing `PostgresqlImpl`) and on SQLite
  (`docs/evidence/alembic-roundtrip.log`). It is not exercised inside
  pytest because that would need a fresh database per test.