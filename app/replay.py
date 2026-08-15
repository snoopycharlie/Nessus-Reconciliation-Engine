"""
Phase 4 — Replay + Idempotency
=================================

Builds on app/ingest.py, app/reconcile.py, and app/state.py. Adds no new
conflict-resolution rules: replay means "run the existing Phase 3 engine
fresh, from raw events, every time" and prove that doing so is order-
independent and duplicate-safe.

This module does NOT do (later phases):
  - CLI / frontend
  - automated test suite

Run directly:
    python -m app.replay


--------------------------------------------------------------------------
WHY REPLAY IS ALREADY SAFE, AND WHAT THIS FILE ADDS
--------------------------------------------------------------------------

Phase 3's `build_state_and_audit(events)`:
  - never reads or depends on any previously computed state (it only takes
    a list of NormalizedEvent and returns fresh state + audit from
    scratch) -> satisfies "rebuild state from scratch / not load prior
    final state as source of truth".
  - deduplicates by event_id before doing anything else (Phase 2's
    `deduplicate_events`, reused unchanged) -> satisfies idempotency
    (A B C and A B C A B C produce the same input set).
  - groups and then sorts each vulnerability's observations by
    (timestamp, event_id), never by list/file position, and iterates
    vulnerability keys in sorted order -> satisfies "work regardless of
    event/input order" and "reconstruction based on timestamps, not
    arrival order".

So `replay_all()` below is intentionally a thin wrapper: it exists to make
"replay from raw events, no hidden state" an explicit, callable, testable
entry point, and to add:

  1. `replay_all(events)` — full deterministic rebuild (state + audit),
     plus a canonical serialization for byte-for-byte comparison.
  2. `replay_event(events, event_id)` — replay the FULL history as above,
     then report what happened to the specific event_id's vulnerability
     within that context (its audit entries, current state, which version
     it caused, if any). This deliberately does NOT run a separate
     "single event" algorithm — a lone event out of context is not
     enough information to reconcile anything against source priority or
     other timestamps, so it is always replayed inside its full event
     history, per the instructions.

Canonical serialization: plain nested dict/list of JSON-safe values only
(strings, ints, None), timestamps rendered as fixed-format ISO-8601
strings, then `json.dumps(..., sort_keys=True, separators=(",", ":"))`.
No sets, no wall-clock, no random IDs — so two replays of the same event
set always produce an identical string, and can be diffed directly.
"""

from __future__ import annotations

import json
from typing import Optional

from app.ingest import NormalizedEvent, load_and_normalize_fixtures, ValidationError
from app.reconcile import VulnerabilityKey
from app.state import (
    AuditEntry,
    VulnerabilityState,
    build_state_and_audit,
)

# ---------------------------------------------------------------------------
# Canonical (byte-for-byte deterministic) serialization
# ---------------------------------------------------------------------------

def _key_to_dict(key: VulnerabilityKey) -> dict:
    return {"ip": key.ip, "cve": key.cve, "port": key.port, "protocol": key.protocol}


def _state_to_dict(state: VulnerabilityState) -> dict:
    return {
        "key": _key_to_dict(state.key),
        "version": state.version,
        "current": state.current.as_dict(),
        "history": [
            {
                "version": h.version,
                "snapshot": h.snapshot.as_dict(),
                "caused_by_event_id": h.caused_by_event_id,
                "event_timestamp": h.event_timestamp.isoformat(),
            }
            for h in state.history
        ],
    }


def _audit_to_dict(entry: AuditEntry) -> dict:
    return {
        "audit_id": entry.audit_id,
        "event_ids_considered": list(entry.event_ids_considered),
        "ip": entry.ip,
        "cve": entry.cve,
        "port": entry.port,
        "protocol": entry.protocol,
        "decision": entry.decision,
        "reason": entry.reason,
        "previous_state": entry.previous_state,
        "final_state": entry.final_state,
        "version": entry.version,
        "event_timestamp": entry.event_timestamp.isoformat(),
    }


def canonicalize(
    states: dict[VulnerabilityKey, VulnerabilityState],
    audit_log: list[AuditEntry],
) -> str:
    """Render the full replay result as a single canonical JSON string.

    Deterministic by construction: vulnerability keys are sorted, the
    audit log is already produced in a fixed sorted-key/chronological
    order by Phase 3, and json.dumps uses sort_keys + fixed separators.
    """
    payload = {
        "states": [_state_to_dict(states[k]) for k in sorted(states)],
        "audit_log": [_audit_to_dict(a) for a in audit_log],
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


# ---------------------------------------------------------------------------
# Replay entry points
# ---------------------------------------------------------------------------

def replay_all(
    events: list[NormalizedEvent],
) -> tuple[dict[VulnerabilityKey, VulnerabilityState], list[AuditEntry], str]:
    """Rebuild state and audit log from scratch, purely from raw events.

    No prior state is read or assumed. Safe to call repeatedly, in any
    input order, with any duplicate events present — the result is always
    the same for the same underlying event set.
    """
    states, audit_log = build_state_and_audit(events)
    canonical = canonicalize(states, audit_log)
    return states, audit_log, canonical


def replay_event(
    events: list[NormalizedEvent], event_id: str
) -> dict:
    """Replay the full event history, then report what happened to the
    vulnerability(ies) touched by `event_id`, within that full context.

    This does not reconcile `event_id` in isolation — a single event
    carries no information about source priority or competing timestamps
    on its own, so "replay this event" means "show me this event's role
    in the full, correctly-ordered reconciliation", not a separate
    algorithm.
    """
    states, audit_log, _ = replay_all(events)

    matching_source_event = next((e for e in events if e.event_id == event_id), None)
    if matching_source_event is None:
        return {"event_id": event_id, "found": False, "keys": []}

    touched_keys = [
        VulnerabilityKey(ip=matching_source_event.ip, cve=v.cve, port=v.port, protocol=v.protocol)
        for v in matching_source_event.vulnerabilities
    ]

    result = {"event_id": event_id, "found": True, "keys": []}
    for key in touched_keys:
        state = states.get(key)
        entries = [a for a in audit_log if event_id in a.event_ids_considered and a.ip == key.ip
                   and a.cve == key.cve and a.port == key.port and a.protocol == key.protocol]
        caused_version_entry = next((a for a in entries if event_id in (
            [] if a.final_state is None else [a.final_state.get("event_id")]
        )), None)
        result["keys"].append(
            {
                "key": _key_to_dict(key),
                "final_state": state.current.as_dict() if state else None,
                "final_version": state.version if state else None,
                "audit_entries_mentioning_this_event": [_audit_to_dict(a) for a in entries],
                "did_this_event_become_authoritative": caused_version_entry.audit_id
                if caused_version_entry
                else None,
            }
        )
    return result


# ---------------------------------------------------------------------------
# Manual run — verification scenarios
# ---------------------------------------------------------------------------

def _load_fixture_events() -> list[NormalizedEvent]:
    import os

    here = os.path.dirname(os.path.abspath(__file__))
    fixtures_path = os.path.join(os.path.dirname(here), "fixtures")
    return load_and_normalize_fixtures(fixtures_path)


def _assert_same(label: str, canonical_a: str, canonical_b: str) -> None:
    status = "MATCH" if canonical_a == canonical_b else "MISMATCH"
    print(f"  [{status}] {label}")
    if status == "MISMATCH":
        print(f"    A: {canonical_a}")
        print(f"    B: {canonical_b}")


if __name__ == "__main__":
    from datetime import datetime, timezone
    from app.ingest import NormalizedVulnerability

    print("=" * 78)
    print("1) NORMAL REPLAY — existing fixtures")
    print("=" * 78)
    base_events = _load_fixture_events()
    states, audit_log, canonical_base = replay_all(base_events)
    for key in sorted(states):
        s = states[key]
        print(f"  {key} -> severity={s.current.severity} status={s.current.status} "
              f"source={s.current.source} event_id={s.current.event_id} version={s.version}")
    print(f"  audit entries: {len(audit_log)}")

    print("\n" + "=" * 78)
    print("2) DUPLICATE EVENTS — A B C  vs  A B C A B C")
    print("=" * 78)
    _, _, canonical_dup = replay_all(base_events + base_events)
    _assert_same("A B C  ==  A B C A B C", canonical_base, canonical_dup)

    print("\n" + "=" * 78)
    print("3) REVERSED INPUT ORDER — A B C  vs  C B A")
    print("=" * 78)
    _, _, canonical_reversed = replay_all(list(reversed(base_events)))
    _assert_same("A B C  ==  C B A", canonical_base, canonical_reversed)

    print("\n" + "=" * 78)
    print("4) SEVERAL DIFFERENT ORDERS — A B C / C A B / B C A")
    print("=" * 78)
    a, b, c = base_events
    orders = {
        "A B C": [a, b, c],
        "C A B": [c, a, b],
        "B C A": [b, c, a],
    }
    canon_by_order = {}
    for label, ordered in orders.items():
        _, _, canon = replay_all(ordered)
        canon_by_order[label] = canon
    reference = canon_by_order["A B C"]
    for label, canon in canon_by_order.items():
        _assert_same(f"{label}  ==  A B C", reference, canon)

    print("\n" + "=" * 78)
    print("5) LATE-ARRIVING EARLIER EVENT")
    print("   10:20 Internal High arrives first in the file,")
    print("   10:00 Internal Medium arrives second (later, but stamped earlier)")
    print("=" * 78)

    high_first = NormalizedEvent(
        event_id="evt-late-a",
        source="Internal",
        ip="10.0.0.9",
        timestamp=datetime(2026, 8, 15, 10, 20, 0, tzinfo=timezone.utc),
        timestamp_raw="2026-08-15T10:20:00Z",
        vulnerabilities=[
            NormalizedVulnerability(cve="CVE-2025-7777", severity="High", port=443, protocol="tcp")
        ],
    )
    medium_late_arrival = NormalizedEvent(
        event_id="evt-late-b",
        source="Internal",
        ip="10.0.0.9",
        timestamp=datetime(2026, 8, 15, 10, 0, 0, tzinfo=timezone.utc),
        timestamp_raw="2026-08-15T10:00:00Z",
        vulnerabilities=[
            NormalizedVulnerability(cve="CVE-2025-7777", severity="Medium", port=443, protocol="tcp")
        ],
    )

    # Fed to the engine in ARRIVAL order: High (10:20) first, Medium (10:00) second.
    late_states, late_audit, _ = replay_all([high_first, medium_late_arrival])
    late_key = next(iter(late_states))
    final = late_states[late_key]
    print(f"  input/arrival order: evt-late-a (10:20 High) THEN evt-late-b (10:00 Medium)")
    print(f"  final: severity={final.current.severity} status={final.current.status} "
          f"source={final.current.source} event_id={final.current.event_id} version={final.version}")
    for h in final.history:
        print(f"    v{h.version}: severity={h.snapshot.severity} event_id={h.snapshot.event_id} "
              f"at {h.event_timestamp.isoformat()} (caused_by={h.caused_by_event_id})")
    for entry in late_audit:
        print(f"    {entry.audit_id}: {entry.decision} :: {entry.reason}")

    # Same two events, fed in the OPPOSITE file order, must match exactly.
    late_states_rev, late_audit_rev, _ = replay_all([medium_late_arrival, high_first])
    canon_a = canonicalize(late_states, late_audit)
    canon_b = canonicalize(late_states_rev, late_audit_rev)
    _assert_same("file order does not change late-event result", canon_a, canon_b)

    print("\n" + "=" * 78)
    print("6) REPLAY A SPECIFIC EVENT_ID IN CONTEXT — evt-002")
    print("=" * 78)
    report = replay_event(base_events, "evt-002")
    print(json.dumps(report, indent=2, default=str))
