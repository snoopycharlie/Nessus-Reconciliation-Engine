# Nessus Vulnerability Reconciliation Engine

A deterministic vulnerability reconciliation and state reconstruction engine designed for real-time cybersecurity log pipelines. Processes multi-source Nessus scan events, resolves temporal and severity conflicts, handles overlapping scan windows, and provides an auditable idempotent replay ledger — backed by a local dark-mode SOC dashboard.

---

## Architecture & Conflict Resolution Rules

The engine identifies unique vulnerabilities via the composite key `(ip, cve, port, protocol)` and applies deterministic rules:

| Rule | Description |
|------|-------------|
| **R1 — Source Priority** | `Internal` > `External` > `Third-Party`. Higher-tier sources are always authoritative over lower-tier. |
| **R2 — Temporal Priority** | For same-source observations, the strictly later scan timestamp wins. |
| **R3 — Ambiguity Fallback** | Same-source, same-timestamp, conflicting severities → `severity=Medium`, `status=Review Needed`. |
| **R4 — Idempotency** | Duplicate `event_id` submissions are collapsed before reconciliation. |
| **R5 — Order Independence** | Input/file order never affects the result — only timestamps and source priority do. |

---

## Directory Structure

```text
nessus-reconciliation-engine/
├── backend/
│   ├── app/
│   │   ├── __init__.py
│   │   ├── ingest.py         # Phase 1 — Schema validation & normalization
│   │   ├── reconcile.py      # Phase 2 — Deterministic conflict resolution
│   │   ├── state.py          # Phase 3 — Versioned state machine & audit log
│   │   ├── replay.py         # Phase 4 — Deterministic replay & canonical JSON
│   │   ├── cli.py            # CLI entry point
│   │   └── server.py         # Local HTTP API & static file server (stdlib only)
│   ├── fixtures/
│   │   ├── cases/            # Case fixtures for the pytest suite (case1–5)
│   │   ├── event_001.json    # Demo scan events
│   │   ├── event_002.json
│   │   └── event_003.json
│   ├── output/               # Generated: final_state.json & audit_log.json
│   └── tests/
│       └── test_reconciliation.py   # 17 automated edge-case tests
├── frontend/
│   ├── index.html            # Dark-mode SOC dashboard
│   ├── styles.css            # HSL design system, severity badges
│   └── app.js                # Asset table, audit timeline, replay console
├── reconcile.py              # Root CLI wrapper (forwards to backend/app/cli.py)
└── README.md
```

---

## Prerequisites

- **Python 3.9+** (no third-party dependencies for the engine or server)
- **pytest** for the test suite: `pip install pytest`

### PowerShell Execution Policy (Windows)

If you get `cannot be loaded because running scripts is disabled`, run once:

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

---

## Quick Start

All commands are run from the project root:
`c:\Users\...\nessus-reconciliation-engine\`

### 1. Run the Full CLI Pipeline

```powershell
python reconcile.py --input-dir backend/fixtures --output backend/output
```

Expected output:
```
============================================================
  Nessus Vulnerability Reconciliation Engine
============================================================
[*] Ingesting events from: backend/fixtures
[+] Loaded 3 valid NormalizedEvent object(s) across 3 JSON file(s).
[*] Reconciling vulnerability states and building audit trail...
[+] Reconciled 3 unique vulnerability identity(ies).
[+] Total versioned state transitions: 3.
[+] Generated 3 audit log entry(ies).

[+] Outputs written successfully:
    - Final State : backend\output\final_state.json
    - Audit Log   : backend\output\audit_log.json
============================================================
```

### 2. Targeted Event Replay

```powershell
python reconcile.py --input-dir backend/fixtures --replay evt-001
```

Outputs the complete decision trace for `evt-001` in context — showing which vulnerabilities it touched, every audit entry that mentions it, and whether it became the authoritative observation.

### 3. Run as a Python Module

```powershell
python -m backend.app.cli --input-dir backend/fixtures --output backend/output
```

### 4. Run the Automated Test Suite

```powershell
python -m pytest backend/tests/test_reconciliation.py -v
```

Expected: **17 tests pass**.

```
backend/tests/test_reconciliation.py::TestDuplicateIdempotency::test_duplicate_events_collapse_to_one_observation PASSED
backend/tests/test_reconciliation.py::TestDuplicateIdempotency::test_reprocessing_the_same_events_does_not_change_final_state PASSED
backend/tests/test_reconciliation.py::TestDuplicateIdempotency::test_replay_canonical_output_identical_for_a_b_c_and_a_b_c_a_b_c PASSED
...
17 passed in X.XXs
```

### 5. Start the SOC Dashboard

```powershell
# Step 1: generate output files (if not already done)
python reconcile.py --input-dir backend/fixtures --output backend/output

# Step 2: start the server
python backend/app/server.py
```

Then open **http://127.0.0.1:8000** in your browser.

---

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET`  | `/` | SOC Dashboard (frontend/index.html) |
| `GET`  | `/api/state` | Latest reconciled vulnerability state (JSON array) |
| `GET`  | `/api/audit` | Complete audit log (JSON array) |
| `POST` | `/api/replay` | Event trace: `{"event_id": "evt-001"}` → decision lifecycle JSON |
| `GET`  | `/frontend/<path>` | Static assets (CSS, JS) |

---

## Security Hardening (Implemented)

| Layer | Protection |
|-------|-----------|
| **Path traversal** | All file paths resolved via `pathlib.Path.resolve()` and verified to be children of the allowed root |
| **File size limit** | Files > 10 MB are skipped with a warning (CLI) |
| **POST body limit** | POST bodies > 10 MB are rejected with HTTP 413 (server) |
| **Localhost binding** | Server binds strictly to `127.0.0.1:8000` — not reachable externally |
| **Schema validation** | All fields (IP, port 0–65535, protocol tcp/udp, severity tiers, source tiers) validated before state insertion |
| **JSON Content-Type** | POST `/api/replay` requires `Content-Type: application/json` |

---

## Troubleshooting

### `ModuleNotFoundError: No module named 'backend'`

Run from the project root directory (where `reconcile.py` lives):
```powershell
cd c:\Users\Ananya Yadav\Desktop\nessus-reconciliation-engine
python reconcile.py --input-dir backend/fixtures --output backend/output
```

Or add the project root to PYTHONPATH:
```powershell
$env:PYTHONPATH = "c:\Users\Ananya Yadav\Desktop\nessus-reconciliation-engine"
python -m backend.app.cli --input-dir backend/fixtures --output backend/output
```

### Dashboard shows "No data yet"

Generate the output files first:
```powershell
python reconcile.py --input-dir backend/fixtures --output backend/output
```

### `pytest` not found

```powershell
pip install pytest
```

### Port 8000 already in use

```powershell
# Find and kill the process using port 8000
netstat -ano | findstr :8000
# Then: taskkill /PID <PID> /F
```

---

## Fixture Schema Reference

Each scan event JSON must conform to:

```json
{
  "event_id": "evt-001",
  "source": "Internal",
  "ip": "192.168.1.10",
  "timestamp": "2026-08-15T10:00:00Z",
  "vulnerabilities": [
    {
      "cve": "CVE-2025-1234",
      "severity": "Medium",
      "port": 443,
      "protocol": "tcp"
    }
  ]
}
```

| Field | Valid Values |
|-------|-------------|
| `source` | `Internal`, `External`, `Third-Party` |
| `severity` | `Low`, `Medium`, `High`, `Critical` |
| `port` | Integer 0–65535 |
| `protocol` | `tcp`, `udp` |
| `ip` | Valid IPv4 dotted-decimal |
| `timestamp` | ISO-8601 with timezone (e.g. `2026-08-15T10:00:00Z`) |