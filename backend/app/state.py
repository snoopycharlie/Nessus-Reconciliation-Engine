"""
Phase 3 — Versioned State + Audit Log
=======================================

Builds on backend/app/ingest.py (loading/validation) and backend/app/reconcile.py
(identity model + the deterministic reconciliation rules). This module does not
redefine or change any rule from Phase 2 — it reuses
`reconcile.build_observation_streams` and `reconcile.reconcile_key` exactly
as they are, and adds a *history dimension* on top: for each vulnerability,
what did the state look like after each observation was taken into account,
and why.

This module does NOT do (later phases):
  - replay
  - CLI / frontend
  - automated test suite

Run directly:
    python -m backend.app.state


--------------------------------------------------------------------------
DETERMINISTIC PROCESSING MODEL (decided before writing any code)
--------------------------------------------------------------------------

Phase 2 answers "given ALL observations for a vulnerability, what is the
final result?". Phase 3 needs something Phase 2 doesn't produce on its own:
a *sequence* of decisions, so each one can be versioned and explained.

To build that sequence without inventing any new conflict rule, each
vulnerability's observations (already deduplicated by Phase 2's
`build_observation_streams`) are replayed one at a time, in a single fixed
order:

    sorted by (timestamp ascending, event_id ascending)

This order is chosen because:
  - It does not depend on input/file order (same requirement as Phase 2).
  - It matches the plain-language framing used throughout the spec
    ("a later scan superseded the earlier observation") — i.e. state is
    built up as scans happen over time, oldest first.
  - Tie-break by event_id keeps it fully deterministic even if two
    observations share a timestamp.

At each step, the observations seen "so far" (steps 0..i) are passed
into Phase 2's own `reconcile_key(key, observations)` UNCHANGED — so the
actual conflict resolution logic is never duplicated or reimplemented
here. The state after step i is whatever Phase 2 would compute from the
observations available at that point.

State tracked per vulnerability = (severity, status, contributing_source,
contributing_event_id). This is the same as Phase 2's ReconciliationResult,
minus the free-text `reason` (Phase 3 writes its own reasons, see below).

Version number increments only when this 4-tuple actually changes
(including when only the contributing_event_id changes, e.g. a later scan
reconfirms the same severity — that is still a new authoritative event and
is treated as a new version). Adding an observation that changes nothing
about the tuple does NOT bump the version, but IS still logged in the
audit trail, because it represents a real decision ("did not supersede").

Audit reason templates (deterministic, derived from what changed):
  - First observation for a vulnerability:
        "Initial vulnerability state established from {source} scan"
  - A later observation from the SAME source that changes severity:
        "Updated from {old} to {new} because a later {source} scan
         superseded the earlier {source} observation"
  - A later observation from the SAME source, same severity (only the
    authoritative event_id moves forward):
        "Reconfirmed at {severity} because a later {source} scan
         superseded the earlier {source} observation with the same
         severity"
  - A new observation from a source that is NOT the current authoritative
    source, and does not change the result:
        "{new_source} observation did not supersede {current_source}
         observation because {current_source} has higher source priority"
  - A new observation from a HIGHER-priority source than the one currently
    authoritative, which takes over:
        "Updated from {old} to {new} because {new_source} observation
         ({event_id}) supersedes {old_source} observation due to higher
         source priority"
  - Same-source tie at the latest timestamp with disagreeing severities
    (Phase 2's ambiguous case):
        "Conflicting observations at the same latest timestamp from the
         same source; defaulted to Medium and flagged Review Needed"
  - A later observation resolves a previously ambiguous state:
        "Updated from Review Needed (Medium) to {new} because {source}
         observation ({event_id}) provided a clear result"

No randomness, no wall-clock timestamps: audit_id is assigned as a
sequential counter over a fixed, sorted iteration order (vulnerability
keys sorted, then chronological replay order within each key), so the
same input always produces the same audit log.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

from backend.app.ingest import NormalizedEvent, load_and_normalize_fixtures, ValidationError
from backend.app.reconcile import (
    VulnerabilityKey,
    Observation,
    build_observation_streams,
    reconcile_key,
    RESOLVED_STATUS,
    FALLBACK_STATUS,
    FALLBACK_SEVERITY,
)

# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class StateSnapshot:
    """The (severity, status, source, event_id) tuple at a point in time."""
    severity: str
    status: str
    source: Optional[str]
    event_id: Optional[str]

    def as_dict(self) -> Optional[dict]:
        return {
            "severity": self.severity,
            "status": self.status,
            "source": self.source,
            "event_id": self.event_id,
        }


@dataclass(frozen=True)
class HistoryEntry:
    """One versioned state, i.e. one point where the tuple actually changed."""
    version: int
    snapshot: StateSnapshot
    caused_by_event_id: str
    event_timestamp: datetime


@dataclass
class VulnerabilityState:
    key: VulnerabilityKey
    version: int
    current: StateSnapshot
    history: list[HistoryEntry] = field(default_factory=list)


@dataclass(frozen=True)
class AuditEntry:
    audit_id: str
    event_ids_considered: tuple[str, ...]
    ip: str
    cve: str
    port: int
    protocol: str
    decision: str
    reason: str
    previous_state: Optional[dict]
    final_state: dict
    version: int
    event_timestamp: datetime


# ---------------------------------------------------------------------------
# Reason/decision derivation (pure text generation — no new conflict rules)
# ---------------------------------------------------------------------------

def _snapshot_from_result(result) -> StateSnapshot:
    return StateSnapshot(
        severity=result.severity,
        status=result.status,
        source=result.contributing_source,
        event_id=result.contributing_event_id,
    )


def _describe_transition(
    new_obs: Observation,
    previous: Optional[StateSnapshot],
    new: StateSnapshot,
) -> tuple[str, str]:
    """Returns (decision_code, reason_text) for moving from `previous` to `new`
    after incorporating `new_obs`. Purely descriptive — the transition itself
    was already decided by reconcile.reconcile_key; this only explains it."""

    # --- first observation ever for this vulnerability -------------------
    if previous is None:
        return (
            "ESTABLISHED",
            f"Initial vulnerability state established from {new.source} scan",
        )

    # --- newly ambiguous ---------------------------------------------------
    if new.status == FALLBACK_STATUS and previous.status != FALLBACK_STATUS:
        return (
            "AMBIGUOUS_FALLBACK",
            "Conflicting observations at the same latest timestamp from the "
            "same source; defaulted to Medium and flagged Review Needed",
        )

    # --- resolved out of a previous ambiguous state -------------------------
    if previous.status == FALLBACK_STATUS and new.status == RESOLVED_STATUS:
        return (
            "RESOLVED_FROM_AMBIGUOUS",
            f"Updated from Review Needed ({FALLBACK_SEVERITY}) to {new.severity} "
            f"because {new.source} observation ({new.event_id}) provided a "
            f"clear result",
        )

    # --- state unchanged: this observation was outranked --------------------
    if previous == new:
        if new_obs.source != new.source:
            return (
                "NO_CHANGE_LOWER_PRIORITY_SOURCE",
                f"{new_obs.source} observation did not supersede {new.source} "
                f"observation because {new.source} has higher source priority",
            )
        # Same source, same tuple: a same-source observation arrived that was
        # not the latest (or tied without changing the agreed severity).
        return (
            "NO_CHANGE_NOT_LATEST",
            f"{new_obs.source} observation ({new_obs.event_id}) did not "
            f"supersede the current {new.source} observation ({new.event_id}) "
            f"because it is not the latest {new.source} scan",
        )

    # --- state changed, same authoritative source ---------------------------
    if previous.source == new.source:
        if previous.severity != new.severity:
            return (
                "UPDATED_SAME_SOURCE_SEVERITY_CHANGE",
                f"Updated from {previous.severity} to {new.severity} because "
                f"a later {new.source} scan superseded the earlier {new.source} "
                f"observation",
            )
        return (
            "UPDATED_SAME_SOURCE_EVENT_ONLY",
            f"Reconfirmed at {new.severity} because a later {new.source} scan "
            f"superseded the earlier {new.source} observation with the same "
            f"severity",
        )

    # --- state changed, a higher-priority source has taken over -------------
    return (
        "UPDATED_HIGHER_PRIORITY_SOURCE",
        f"Updated from {previous.severity} to {new.severity} because "
        f"{new.source} observation ({new.event_id}) supersedes "
        f"{previous.source} observation due to higher source priority",
    )


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------

def build_state_and_audit(
    events: list[NormalizedEvent],
) -> tuple[dict[VulnerabilityKey, VulnerabilityState], list[AuditEntry]]:
    streams = build_observation_streams(events)

    states: dict[VulnerabilityKey, VulnerabilityState] = {}
    audit_log: list[AuditEntry] = []
    audit_counter = 0

    for key in sorted(streams):
        observations = sorted(streams[key], key=lambda o: (o.timestamp, o.event_id))

        state: Optional[VulnerabilityState] = None
        previous_snapshot: Optional[StateSnapshot] = None
        considered: list[str] = []

        for obs in observations:
            considered.append(obs.event_id)
            considered_so_far = sorted(considered)

            # Reuse Phase 2's own reconciliation logic, unchanged, over the
            # observations accumulated up to and including this step.
            step_observations = [o for o in observations if o.event_id in considered]
            result = reconcile_key(key, step_observations)
            new_snapshot = _snapshot_from_result(result)

            decision, reason = _describe_transition(obs, previous_snapshot, new_snapshot)

            if state is None:
                state = VulnerabilityState(key=key, version=1, current=new_snapshot)
                state.history.append(
                    HistoryEntry(
                        version=1,
                        snapshot=new_snapshot,
                        caused_by_event_id=obs.event_id,
                        event_timestamp=obs.timestamp,
                    )
                )
            elif new_snapshot != previous_snapshot:
                state.version += 1
                state.current = new_snapshot
                state.history.append(
                    HistoryEntry(
                        version=state.version,
                        snapshot=new_snapshot,
                        caused_by_event_id=obs.event_id,
                        event_timestamp=obs.timestamp,
                    )
                )

            audit_counter += 1
            audit_log.append(
                AuditEntry(
                    audit_id=f"AUD-{audit_counter:04d}",
                    event_ids_considered=tuple(considered_so_far),
                    ip=key.ip,
                    cve=key.cve,
                    port=key.port,
                    protocol=key.protocol,
                    decision=decision,
                    reason=reason,
                    previous_state=previous_snapshot.as_dict() if previous_snapshot else None,
                    final_state=new_snapshot.as_dict(),
                    version=state.version,
                    event_timestamp=obs.timestamp,
                )
            )

            previous_snapshot = new_snapshot

        states[key] = state

    return states, audit_log


# ---------------------------------------------------------------------------
# Manual run
# ---------------------------------------------------------------------------

def _print_states(states: dict[VulnerabilityKey, VulnerabilityState]) -> None:
    print("=" * 78)
    print("FINAL VULNERABILITY STATE")
    print("=" * 78)
    for key in sorted(states):
        s = states[key]
        print(f"\n  vulnerability : {key}")
        print(f"  severity      : {s.current.severity}")
        print(f"  status        : {s.current.status}")
        print(f"  source        : {s.current.source}")
        print(f"  event_id      : {s.current.event_id}")
        print(f"  version       : {s.version}")
        print(f"  history:")
        for h in s.history:
            print(
                f"    v{h.version}: severity={h.snapshot.severity} "
                f"status={h.snapshot.status} source={h.snapshot.source} "
                f"event_id={h.snapshot.event_id} "
                f"(caused_by={h.caused_by_event_id} at {h.event_timestamp.isoformat()})"
            )


def _print_audit_log(audit_log: list[AuditEntry]) -> None:
    print("\n" + "=" * 78)
    print("AUDIT LOG")
    print("=" * 78)
    for a in audit_log:
        print(f"\n  audit_id            : {a.audit_id}")
        print(f"  vulnerability       : {a.ip}:{a.port}/{a.protocol} {a.cve}")
        print(f"  event_ids_considered: {list(a.event_ids_considered)}")
        print(f"  decision            : {a.decision}")
        print(f"  reason              : {a.reason}")
        print(f"  previous_state      : {a.previous_state}")
        print(f"  final_state         : {a.final_state}")
        print(f"  version             : {a.version}")
        print(f"  event_timestamp     : {a.event_timestamp.isoformat()}")


if __name__ == "__main__":
    import os

    here = os.path.dirname(os.path.abspath(__file__))
    fixtures_path = os.path.join(os.path.dirname(os.path.dirname(here)), "backend", "fixtures")

    try:
        events = load_and_normalize_fixtures(fixtures_path)
    except (ValidationError, FileNotFoundError) as exc:
        print(f"FAILED: {exc}")
        raise SystemExit(1)

    states, audit_log = build_state_and_audit(events)
    _print_states(states)
    _print_audit_log(audit_log)
