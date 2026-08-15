"""
Phase 2 — Vulnerability Identity + Deterministic Conflict Resolution
=====================================================================

Builds on backend/app/ingest.py. Groups normalized events into per-vulnerability
"observation streams" and reconciles each stream into a single, deterministic
result: a severity and a status.

This module does NOT do (later phases):
  - audit logging / version history
  - replay
  - CLI / frontend

Run directly:
    python -m backend.app.reconcile


--------------------------------------------------------------------------
DETERMINISTIC PRECEDENCE ORDER (decided before writing any code)
--------------------------------------------------------------------------

Vulnerability identity
    A vulnerability is the tuple (ip, cve, port, protocol). All events
    that report the same tuple are observations of the *same* vulnerability
    and are reconciled together.

Given rules to reconcile:
    R1. Source priority:            Internal > External > Third-Party
    R2. Severity ranking:           Low < Medium < High < Critical
    R3. Same-source temporal rule:  Later timestamp > Earlier timestamp
    R4. Duplicate event_id must not change the result (idempotency).
    R5. Input/file order must never affect the result.
    R6. If rules cannot determine a clear result -> severity=Medium,
        status="Review Needed".

The spec gives two axes (source priority, same-source recency) but does not
say how they compose. The smallest deterministic reading that satisfies
every stated rule literally, without inventing new ones, is:

    STEP 0 — Idempotency filter
        Deduplicate events by event_id before anything else (R4). If the
        same event_id appears more than once, only one copy is used. Which
        copy is irrelevant to the result because duplicate delivery of the
        same event_id is expected to carry identical content; we just need
        a rule that can't be swayed by list order (R5), so events are first
        sorted by event_id and the first occurrence is kept.

    STEP 1 — Resolve WITHIN each source first
        R3 ("later scan > earlier scan") is explicitly scoped to
        "same-source". So, per source, observations are sorted by
        timestamp (not by file/list order, satisfying R5):
          - If one observation has the strictly latest timestamp, that
            observation's severity IS the source's result. This is how
            "a higher severity from a later scan escalates the state" is
            satisfied — later simply overrides earlier, in either
            direction, because the spec only tells us later wins, not
            that it wins conditionally on being higher.
          - If two or more observations from the same source tie on the
            latest timestamp:
              - and they agree on severity -> no conflict, that severity
                is the source's result.
              - and they disagree on severity -> the source cannot
                produce a single answer on its own (R6 applies to this
                source).

    STEP 2 — Resolve ACROSS sources using source priority (R1)
        Only R1 (Internal > External > Third-Party) governs cross-source
        conflicts; the spec never says a later timestamp from a
        lower-priority source can outrank a higher-priority source, so
        timestamps are never compared across sources.
        The highest-priority source that reported this vulnerability at
        all is authoritative:
          - If that source's Step-1 result is unambiguous, it becomes the
            final result (severity + status="Resolved"), regardless of
            what lower-priority sources reported. A higher-priority
            source's disagreement with a lower-priority source is not an
            unresolvable conflict — R1 exists precisely to make that
            deterministic.
          - If that source's Step-1 result IS ambiguous (see Step 1's tie
            case), the specification gives no rule for "fall through to
            the next-priority source", and inventing one would be a
            silent new business rule. So this falls to R6:
            severity=Medium, status="Review Needed".

    STEP 3 — Fallback (R6)
        Used only when Step 2 says so (top-priority source itself is
        internally contradictory). No other case reaches it, because R1
        and R3 together produce a decision for every other combination.

Worked examples from the spec, decided with the above precedence:

  1. Internal Medium vs Internal High (different timestamps)
     -> same source, later timestamp wins outright -> whichever is later.

  2. Internal High vs External Critical
     -> different sources -> R1 decides -> Internal wins -> result High.
     (Internal's own severity is lower than External's, but R1 says
     Internal is authoritative regardless of severity value.)

  3. External High vs Third-Party Critical
     -> different sources -> R1 decides -> External wins -> result High.

  4. Same source + same timestamp + different severity
     -> Step 1 tie, disagreement -> ambiguous -> Medium / Review Needed.

  5. Same source + same timestamp + same severity
     -> Step 1 tie, agreement -> no conflict -> that severity, Resolved.

  6. Exact duplicate observation (same event_id repeated)
     -> removed by Step 0 -> has no effect on the result.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from backend.app.ingest import NormalizedEvent, load_and_normalize_fixtures, ValidationError

# ---------------------------------------------------------------------------
# Rule tables (R1, R2)
# ---------------------------------------------------------------------------

SOURCE_PRIORITY = {
    "Internal": 3,
    "External": 2,
    "Third-Party": 1,
}
# Highest priority first, for iterating deterministically.
SOURCE_PRIORITY_ORDER = tuple(
    sorted(SOURCE_PRIORITY, key=lambda s: SOURCE_PRIORITY[s], reverse=True)
)

SEVERITY_RANK = {
    "Low": 1,
    "Medium": 2,
    "High": 3,
    "Critical": 4,
}

FALLBACK_SEVERITY = "Medium"
FALLBACK_STATUS = "Review Needed"
RESOLVED_STATUS = "Resolved"


# ---------------------------------------------------------------------------
# Vulnerability identity
# ---------------------------------------------------------------------------

@dataclass(frozen=True, order=True)
class VulnerabilityKey:
    """Uniquely identifies a vulnerability: IP + CVE + port + protocol."""
    ip: str
    cve: str
    port: int
    protocol: str

    def __str__(self) -> str:
        return f"{self.ip}:{self.port}/{self.protocol} {self.cve}"


@dataclass(frozen=True)
class Observation:
    """One (event, vulnerability-entry) pair, flattened for reconciliation."""
    event_id: str
    source: str
    timestamp: datetime
    severity: str


@dataclass(frozen=True)
class ReconciliationResult:
    key: VulnerabilityKey
    severity: str
    status: str                       # "Resolved" | "Review Needed"
    contributing_source: Optional[str]      # None only for fallback with no clear source
    contributing_event_id: Optional[str]
    reason: str                       # human-readable explanation of the decision


# ---------------------------------------------------------------------------
# Step 0 — Idempotency filter
# ---------------------------------------------------------------------------

def deduplicate_events(events: list[NormalizedEvent]) -> list[NormalizedEvent]:
    """Keep one event per event_id. Order-independent (R5): events are
    sorted by event_id before the first occurrence is chosen, so file/list
    order never affects which copy survives (they are expected to be
    identical anyway, per R4)."""
    by_id: dict[str, NormalizedEvent] = {}
    for event in sorted(events, key=lambda e: e.event_id):
        by_id.setdefault(event.event_id, event)
    return [by_id[k] for k in sorted(by_id)]


# ---------------------------------------------------------------------------
# Build per-vulnerability observation streams
# ---------------------------------------------------------------------------

def build_observation_streams(
    events: list[NormalizedEvent],
) -> dict[VulnerabilityKey, list[Observation]]:
    streams: dict[VulnerabilityKey, list[Observation]] = {}
    for event in deduplicate_events(events):
        for vuln in event.vulnerabilities:
            key = VulnerabilityKey(ip=event.ip, cve=vuln.cve, port=vuln.port, protocol=vuln.protocol)
            obs = Observation(
                event_id=event.event_id,
                source=event.source,
                timestamp=event.timestamp,
                severity=vuln.severity,
            )
            streams.setdefault(key, []).append(obs)
    return streams


# ---------------------------------------------------------------------------
# Step 1 — Resolve within a single source
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class _SourceResult:
    ambiguous: bool
    severity: Optional[str] = None
    event_id: Optional[str] = None
    detail: str = ""


def _resolve_within_source(observations: list[Observation]) -> _SourceResult:
    """observations: all observations from ONE source for ONE vulnerability key."""
    latest_ts = max(o.timestamp for o in observations)
    latest_obs = [o for o in observations if o.timestamp == latest_ts]

    if len(latest_obs) == 1:
        winner = latest_obs[0]
        return _SourceResult(
            ambiguous=False,
            severity=winner.severity,
            event_id=winner.event_id,
            detail=(
                f"latest timestamp {latest_ts.isoformat()} ({winner.event_id}) "
                f"is strictly later than any other {winner.source} observation "
                f"for this vulnerability -> same-source temporal priority wins "
                f"-> severity={winner.severity}."
            ),
        )

    # Tie on the latest timestamp within this source.
    severities = {o.severity for o in latest_obs}
    tied_ids = ", ".join(sorted(o.event_id for o in latest_obs))
    if len(severities) == 1:
        agreed_severity = next(iter(severities))
        return _SourceResult(
            ambiguous=False,
            severity=agreed_severity,
            event_id=sorted(o.event_id for o in latest_obs)[0],
            detail=(
                f"events [{tied_ids}] share the same latest timestamp "
                f"{latest_ts.isoformat()} and agree on severity={agreed_severity} "
                f"-> no conflict."
            ),
        )

    return _SourceResult(
        ambiguous=True,
        detail=(
            f"events [{tied_ids}] share the same latest timestamp "
            f"{latest_ts.isoformat()} but disagree on severity "
            f"({sorted(severities)}) -> same-source temporal priority cannot "
            f"break the tie."
        ),
    )


# ---------------------------------------------------------------------------
# Step 2/3 — Resolve across sources, else fallback
# ---------------------------------------------------------------------------

def reconcile_key(key: VulnerabilityKey, observations: list[Observation]) -> ReconciliationResult:
    by_source: dict[str, list[Observation]] = {}
    for o in observations:
        by_source.setdefault(o.source, []).append(o)

    for source in SOURCE_PRIORITY_ORDER:
        if source not in by_source:
            continue

        # This is the highest-priority source that reported this vulnerability.
        other_sources = [s for s in by_source if s != source]
        result = _resolve_within_source(by_source[source])

        if not result.ambiguous:
            reason = (
                f"Sources present: {sorted(by_source)}. "
                f"'{source}' is the highest-priority source present "
                f"(Internal > External > Third-Party) and is authoritative"
                + (f" over {other_sources}" if other_sources else "")
                + f". Within '{source}': {result.detail}"
            )
            return ReconciliationResult(
                key=key,
                severity=result.severity,
                status=RESOLVED_STATUS,
                contributing_source=source,
                contributing_event_id=result.event_id,
                reason=reason,
            )

        # Highest-priority source is internally ambiguous -> no rule says to
        # fall through to a lower-priority source -> fallback (R6).
        reason = (
            f"Sources present: {sorted(by_source)}. "
            f"'{source}' is the highest-priority source present but is "
            f"internally ambiguous: {result.detail} No rule authorizes "
            f"falling back to a lower-priority source, so the rules cannot "
            f"determine a clear result."
        )
        return ReconciliationResult(
            key=key,
            severity=FALLBACK_SEVERITY,
            status=FALLBACK_STATUS,
            contributing_source=None,
            contributing_event_id=None,
            reason=reason,
        )

    # Unreachable in practice: every observation has a source, and every
    # valid source is in SOURCE_PRIORITY_ORDER. Kept only for safety.
    return ReconciliationResult(
        key=key,
        severity=FALLBACK_SEVERITY,
        status=FALLBACK_STATUS,
        contributing_source=None,
        contributing_event_id=None,
        reason="No recognized source produced any observations.",
    )


def reconcile_all(events: list[NormalizedEvent]) -> list[ReconciliationResult]:
    """Reconcile every vulnerability identity found across all events.

    Returns results sorted by VulnerabilityKey for deterministic output
    order, independent of input/file order (R5).
    """
    streams = build_observation_streams(events)
    results = [reconcile_key(key, obs) for key, obs in streams.items()]
    results.sort(key=lambda r: r.key)
    return results


# ---------------------------------------------------------------------------
# Manual run
# ---------------------------------------------------------------------------

def _print_results(results: list[ReconciliationResult]) -> None:
    print(f"Reconciled {len(results)} vulnerability identity(ies):\n")
    for r in results:
        print(f"  key        : {r.key}")
        print(f"  severity   : {r.severity}")
        print(f"  status     : {r.status}")
        print(f"  source     : {r.contributing_source}")
        print(f"  event_id   : {r.contributing_event_id}")
        print(f"  reason     : {r.reason}")
        print()


if __name__ == "__main__":
    import os

    here = os.path.dirname(os.path.abspath(__file__))
    fixtures_path = os.path.join(os.path.dirname(os.path.dirname(here)), "backend", "fixtures")

    try:
        events = load_and_normalize_fixtures(fixtures_path)
    except (ValidationError, FileNotFoundError) as exc:
        print(f"FAILED: {exc}")
        raise SystemExit(1)

    results = reconcile_all(events)
    _print_results(results)
