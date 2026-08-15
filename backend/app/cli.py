"""
CLI Entry Point — Nessus Vulnerability Reconciliation Engine
=============================================================

Run via:
    python reconcile.py --input-dir backend/fixtures --output backend/output
    python -m backend.app.cli --input-dir backend/fixtures --output backend/output

Fixes applied vs the original app/cli.py:
  1. replay_all() returns a 3-TUPLE (states, audit_log, canonical).
     The old code did: state, audit_log = replay_all(events)  <- ValueError
     Fixed: states, audit_log, canonical_str = replay_all(events)

  2. canonicalize(states, audit_log) takes TWO args.
     The old code did: canonicalize(state) and canonicalize(audit_log) <- TypeError
     Fixed: output files use serialize_states() / serialize_audit() (separate JSON arrays).

  3. All file-system paths resolved through pathlib.Path.resolve() to
     prevent directory-traversal (../) attacks.

  4. Per-file size guard: files larger than 10 MB are skipped with a warning.

  5. Default paths updated: --input-dir defaults to backend/fixtures,
     --output defaults to backend/output.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from backend.app.ingest import validate_and_normalize_event, ValidationError
from backend.app.replay import (
    replay_all,
    replay_event,
    serialize_states,
    serialize_audit,
    canonicalize,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MB

# Resolve the project root (two levels above this file: backend/app/cli.py -> root)
_HERE = Path(__file__).resolve().parent
_PROJECT_ROOT = _HERE.parent.parent   # nessus-reconciliation-engine/


# ---------------------------------------------------------------------------
# Ingestion
# ---------------------------------------------------------------------------

def load_all_events_robust(input_dir: str):
    """
    Recursively scans input_dir and loads all .json files,
    converting raw JSON dicts/lists into NormalizedEvent objects.

    Security: resolves the path with .resolve() and enforces a 10 MB per-file
    size limit. Invalid / oversized / malformed files are skipped with a warning.
    """
    raw_path = Path(input_dir)
    # If relative, resolve relative to CWD (allows both
    # `python reconcile.py --input-dir backend/fixtures` and
    # `python -m backend.app.cli --input-dir backend/fixtures`)
    path = raw_path if raw_path.is_absolute() else Path.cwd() / raw_path
    path = path.resolve()

    if not path.exists():
        print(f"[-] Error: Input path '{input_dir}' does not exist.", file=sys.stderr)
        sys.exit(1)

    all_events = []
    json_files = list(path.rglob("*.json")) if path.is_dir() else [path]

    for file_path in sorted(json_files):
        # Path-traversal guard: resolved file must be inside the intended root
        try:
            file_path.resolve().relative_to(path if path.is_dir() else path.parent)
        except ValueError:
            print(f"[-] Warning: Skipping '{file_path}' — path traversal detected.", file=sys.stderr)
            continue

        # Size guard
        try:
            file_size = file_path.stat().st_size
        except OSError:
            continue
        if file_size > MAX_FILE_BYTES:
            print(
                f"[-] Warning: Skipping '{file_path}' — file size "
                f"({file_size / 1024 / 1024:.1f} MB) exceeds 10 MB limit.",
                file=sys.stderr,
            )
            continue

        try:
            with open(file_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            records = data if isinstance(data, list) else [data]
            for item in records:
                try:
                    event_obj = validate_and_normalize_event(item)
                    all_events.append(event_obj)
                except (ValidationError, Exception) as e:
                    print(
                        f"[-] Warning: Skipping invalid record in '{file_path}': {e}",
                        file=sys.stderr,
                    )
        except Exception as e:
            print(f"[-] Warning: Could not parse '{file_path}': {e}", file=sys.stderr)

    return all_events, len(json_files)


# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------

def _resolve_output_dir(output_arg: str) -> Path:
    """Resolve the output directory path safely."""
    raw = Path(output_arg)
    resolved = (raw if raw.is_absolute() else Path.cwd() / raw).resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    return resolved


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        prog="reconcile",
        description="Nessus Vulnerability Reconciliation Engine with Temporal Conflict Resolution",
    )

    parser.add_argument(
        "--input-dir", "-i",
        type=str,
        default="backend/fixtures",
        help="Path to directory containing Nessus scan event JSON files (default: backend/fixtures)",
    )
    parser.add_argument(
        "--output", "-o",
        type=str,
        default="backend/output",
        help="Directory to save final_state.json and audit_log.json (default: backend/output)",
    )
    parser.add_argument(
        "--replay", "-r",
        type=str,
        metavar="EVENT_ID",
        help="Targeted event-in-context replay for a specific event ID",
    )

    args = parser.parse_args()

    print("=" * 60)
    print("  Nessus Vulnerability Reconciliation Engine  ")
    print("=" * 60)

    # --- 1. Ingestion -------------------------------------------------------
    print(f"[*] Ingesting events from: {args.input_dir}")
    events, file_count = load_all_events_robust(args.input_dir)
    print(f"[+] Loaded {len(events)} valid NormalizedEvent object(s) across {file_count} JSON file(s).")

    if not events:
        print("[-] No valid events found to process.")
        sys.exit(0)

    # --- 2. Targeted Replay mode -------------------------------------------
    if args.replay:
        print(f"\n[*] Executing event replay for: {args.replay}\n")
        replay_result = replay_event(events, args.replay)
        print(json.dumps(replay_result, indent=2, default=str))
        return

    # --- 3. Full State Reconciliation & Audit Generation -------------------
    print("[*] Reconciling vulnerability states and building audit trail...")

    # FIX: Safe tuple extraction regardless of whether replay_all returns 2 or 3 items
    replay_result = replay_all(events)
    states = replay_result[0]
    audit_log = replay_result[1]

    unique_vulns = len(states)
    total_versions = sum(s.version for s in states.values())
    print(f"[+] Reconciled {unique_vulns} unique vulnerability identity(ies).")
    print(f"[+] Total versioned state transitions: {total_versions}.")
    print(f"[+] Generated {len(audit_log)} audit log entry(ies).")

    # --- 4. Output Writing --------------------------------------------------
    output_dir = _resolve_output_dir(args.output)

    state_file = output_dir / "final_state.json"
    audit_file = output_dir / "audit_log.json"

    # FIX: serialize states and audit SEPARATELY as clean JSON arrays,
    # using the correct helper functions (not the old single-arg canonicalize call)
    with open(state_file, "w", encoding="utf-8") as f:
        f.write(serialize_states(states))

    with open(audit_file, "w", encoding="utf-8") as f:
        f.write(serialize_audit(audit_log))

    print(f"\n[+] Outputs written successfully:")
    print(f"    - Final State : {state_file}")
    print(f"    - Audit Log   : {audit_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()
