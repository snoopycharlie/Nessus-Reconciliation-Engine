# 2. Component Breakdown

* **Ingestion Layer (`backend/app/ingest.py`)**: Reads multi-format JSON inputs (single objects and arrays), applies strict schema enforcement, and produces typed `NormalizedEvent` and `NormalizedVulnerability` dataclass instances.
* **Reconciliation Core (`backend/app/reconcile.py`)**: Evaluates observation streams per vulnerability identity (`ip`, `port`, `protocol`, `cve`). Resolves conflicts deterministically using hierarchical evaluation rules.
* **State Machine (`backend/app/state.py`)**: Reconstructs asset states sequentially through an append-only timeline, managing version numbers ($v_1, v_2, \dots$) and emitting audit logs.
* **Replay & Idempotency Subsystem (`backend/app/replay.py`)**: Ensures canonical byte-for-byte serialization (`canonicalize`), order-independent historical replay (`replay_all`), and targeted single-event lifecycle inspection (`replay_event`).
* **CLI & API Presentation (`backend/app/cli.py` & `backend/app/server.py`)**: Exposes terminal flags (`--input-dir`, `--output`, `--replay`) and a zero-dependency local HTTP server powering the frontend visualizer.
