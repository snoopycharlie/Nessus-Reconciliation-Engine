import argparse
import json
import os
import sys
from pathlib import Path

from app.ingest import validate_and_normalize_event
from app.replay import canonicalize, replay_all, replay_event


def load_all_events_robust(input_dir: str):
    """
    Recursively scans input_dir and loads all .json files,
    converting raw JSON dicts into NormalizedEvent objects.
    """
    path = Path(input_dir)
    if not path.exists():
        print(f"[-] Error: Input path '{input_dir}' does not exist.", file=sys.stderr)
        sys.exit(1)

    all_events = []
    json_files = list(path.rglob("*.json")) if path.is_dir() else [path]

    for file_path in sorted(json_files):
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, list):
                    for item in data:
                        event_obj = validate_and_normalize_event(item)
                        all_events.append(event_obj)
                elif isinstance(data, dict):
                    event_obj = validate_and_normalize_event(data)
                    all_events.append(event_obj)
        except Exception as e:
            print(f"[-] Warning: Skipping invalid entry in '{file_path}': {e}", file=sys.stderr)

    return all_events, len(json_files)


def main():
    parser = argparse.ArgumentParser(
        prog="reconcile",
        description="Nessus Vulnerability Reconciliation Engine with Temporal Conflict Resolution"
    )

    parser.add_argument(
        "--input-dir",
        "-i",
        type=str,
        default="fixtures",
        help="Path to directory containing Nessus scan event JSON files (default: fixtures)"
    )
    parser.add_argument(
        "--output",
        "-o",
        type=str,
        default="output",
        help="Directory to save final_state.json and audit_log.json (default: output)"
    )
    parser.add_argument(
        "--replay",
        "-r",
        type=str,
        metavar="EVENT_ID",
        help="Targeted event-in-context replay for a specific event ID"
    )

    args = parser.parse_args()

    print("=" * 60)
    print(" Nessus Vulnerability Reconciliation Engine ")
    print("=" * 60)

    # 1. Ingestion
    print(f"[*] Ingesting events from: {args.input_dir}")
    events, file_count = load_all_events_robust(args.input_dir)
    print(f"[+] Loaded {len(events)} valid NormalizedEvent object(s) across {file_count} JSON file(s).")

    if not events:
        print("[-] No valid events found to process.")
        sys.exit(0)

    # 2. Targeted Replay mode
    if args.replay:
        print(f"\n[*] Executing event replay for: {args.replay}\n")
        replay_result = replay_event(events, args.replay)
        print(canonicalize(replay_result))
        return

    # 3. State Reconciliation & Audit Generation
    print("[*] Reconciling vulnerability states and building audit trail...")
    state, audit_log = replay_all(events)

    unique_vulns = sum(len(vulns) for vulns in state.values())
    print(f"[+] Reconciled {len(state)} asset(s) with {unique_vulns} unique vulnerability tracking record(s).")
    print(f"[+] Generated {len(audit_log)} audit log transition(s).")

    # 4. Output Writing
    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    state_file = output_dir / "final_state.json"
    audit_file = output_dir / "audit_log.json"

    with open(state_file, "w", encoding="utf-8") as f:
        f.write(canonicalize(state))

    with open(audit_file, "w", encoding="utf-8") as f:
        f.write(canonicalize(audit_log))

    print(f"\n[+] Outputs written successfully:")
    print(f"    - Final State: {state_file}")
    print(f"    - Audit Log:   {audit_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()