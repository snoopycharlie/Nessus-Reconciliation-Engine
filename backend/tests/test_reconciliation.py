"""
Phase 5 — Pytest Suite
=========================

Exercises backend/app/ingest.py, backend/app/reconcile.py, backend/app/state.py,
and backend/app/replay.py against five purpose-built fixtures in
backend/fixtures/cases/. No new engine logic is introduced here — every
assertion checks behavior that Phases 1-4 already implement.

Fixture files under backend/fixtures/cases/ are each a JSON *array* of raw
event objects (unlike the top-level backend/fixtures/ directory, where each
file is a single event consumed by load_and_normalize_fixtures for the
Phase 1-4 demo runs). Keeping the case fixtures in their own subdirectory
means they are exercised only by this suite and never pollute the demo output.

Run:
    python -m pytest backend/tests/test_reconciliation.py -v
    # or from the project root:
    pytest backend/tests/test_reconciliation.py -v
"""

from __future__ import annotations

import json
import os

import pytest

from backend.app.ingest import NormalizedEvent, ValidationError, validate_and_normalize_event
from backend.app.reconcile import VulnerabilityKey, reconcile_all
from backend.app.state import build_state_and_audit
from backend.app.replay import canonicalize, replay_all

# ---------------------------------------------------------------------------
# Path: backend/fixtures/cases/  (case fixture JSON files live here)
# ---------------------------------------------------------------------------

CASES_DIR = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),  # backend/tests/
    "..",                                         # backend/
    "fixtures",
    "cases",
)


# ---------------------------------------------------------------------------
# Fixture loading helper (test-only; does not modify backend/app/ingest.py)
# ---------------------------------------------------------------------------

def load_case(filename: str) -> list[NormalizedEvent]:
    """Load a fixtures/cases/*.json file (a JSON array of raw event dicts)
    and validate+normalize every entry via the real Phase 1 validator."""
    path = os.path.join(CASES_DIR, filename)
    with open(path, "r", encoding="utf-8") as fh:
        raw_events = json.load(fh)
    return [validate_and_normalize_event(raw) for raw in raw_events]


def key_for(ip: str, cve: str, port: int, protocol: str) -> VulnerabilityKey:
    return VulnerabilityKey(ip=ip, cve=cve, port=port, protocol=protocol)


# ---------------------------------------------------------------------------
# Fixtures (pytest fixtures, not to be confused with the JSON fixtures)
# ---------------------------------------------------------------------------

@pytest.fixture
def case1_events():
    return load_case("case1_duplicates.json")


@pytest.fixture
def case2_events():
    return load_case("case2_late_arrival.json")


@pytest.fixture
def case3_events():
    return load_case("case3_conflicting_severity.json")


@pytest.fixture
def case4_events():
    return load_case("case4_overlapping_windows.json")


@pytest.fixture
def case5_events():
    return load_case("case5_ambiguous_conflict.json")


# ---------------------------------------------------------------------------
# Case 1 — Duplicate event idempotency
# ---------------------------------------------------------------------------

class TestDuplicateIdempotency:
    def test_duplicate_events_collapse_to_one_observation(self, case1_events):
        # The fixture itself already contains the same event_id twice.
        results = reconcile_all(case1_events)
        assert len(results) == 1
        r = results[0]
        assert r.severity == "High"
        assert r.status == "Resolved"
        assert r.contributing_source == "Internal"
        assert r.contributing_event_id == "evt-c1-001"

    def test_reprocessing_the_same_events_does_not_change_final_state(self, case1_events):
        states_once, _ = build_state_and_audit(case1_events)
        states_twice, _ = build_state_and_audit(case1_events + case1_events)

        key = next(iter(states_once))
        assert states_once[key].current == states_twice[key].current
        assert states_once[key].version == states_twice[key].version == 1

    def test_replay_canonical_output_identical_for_a_b_c_and_a_b_c_a_b_c(self, case1_events):
        _, _, canonical_once = replay_all(case1_events)
        _, _, canonical_thrice = replay_all(case1_events * 3)
        assert canonical_once == canonical_thrice


# ---------------------------------------------------------------------------
# Case 2 — Late / out-of-order arrival determinism
# ---------------------------------------------------------------------------

class TestLateArrivalDeterminism:
    def test_result_is_driven_by_timestamp_not_file_order(self, case2_events):
        # File order in the fixture is: later scan (11:30) first, earlier
        # scan (11:00) second. The engine must still treat 11:30 as latest.
        states, _ = build_state_and_audit(case2_events)
        key = key_for("192.168.10.2", "CVE-2025-3001", 22, "tcp")
        state = states[key]

        assert state.current.severity == "Critical"
        assert state.current.event_id == "evt-c2-002"
        assert state.version == 2  # Medium (11:00) established, then superseded by 11:30

    def test_reversed_file_order_produces_identical_canonical_output(self, case2_events):
        _, _, canonical_as_given = replay_all(case2_events)
        _, _, canonical_reversed = replay_all(list(reversed(case2_events)))
        assert canonical_as_given == canonical_reversed


# ---------------------------------------------------------------------------
# Case 3 — Source priority & severity escalation
# ---------------------------------------------------------------------------

class TestSourcePriorityAndEscalation:
    def test_internal_wins_despite_lower_severity_and_earlier_timestamp(self, case3_events):
        # Third-Party (Critical, 08:00) and External (High, 08:10) both
        # report a higher severity than Internal (Medium, 08:05), but
        # Internal must still be authoritative.
        results = reconcile_all(case3_events)
        assert len(results) == 1
        r = results[0]
        assert r.severity == "Medium"
        assert r.status == "Resolved"
        assert r.contributing_source == "Internal"
        assert r.contributing_event_id == "evt-c3-003"

    def test_audit_trail_explains_priority_over_severity(self, case3_events):
        _, audit_log = build_state_and_audit(case3_events)
        decisions = {a.decision for a in audit_log}

        # Internal (arriving after Third-Party chronologically) must take
        # over specifically because of source priority, not severity.
        assert "UPDATED_HIGHER_PRIORITY_SOURCE" in decisions
        priority_entry = next(a for a in audit_log if a.decision == "UPDATED_HIGHER_PRIORITY_SOURCE")
        assert "higher source priority" in priority_entry.reason
        assert "Internal" in priority_entry.reason

        # External's later, higher-severity report must be explicitly
        # rejected by source priority, not silently dropped.
        assert "NO_CHANGE_LOWER_PRIORITY_SOURCE" in decisions
        rejected_entry = next(a for a in audit_log if a.decision == "NO_CHANGE_LOWER_PRIORITY_SOURCE")
        assert rejected_entry.reason == (
            "External observation did not supersede Internal observation "
            "because Internal has higher source priority"
        )

    def test_shuffled_input_orders_all_agree(self, case3_events):
        a, b, c = case3_events
        orders = [[a, b, c], [c, a, b], [b, c, a], [c, b, a]]
        canon = [replay_all(o)[2] for o in orders]
        assert all(x == canon[0] for x in canon)


# ---------------------------------------------------------------------------
# Case 4 — Overlapping scan windows across a common asset
# ---------------------------------------------------------------------------

class TestOverlappingScanWindows:
    def test_port_443_resolves_to_latest_internal_scan(self, case4_events):
        states, _ = build_state_and_audit(case4_events)
        key = key_for("192.168.10.4", "CVE-2025-5003", 443, "tcp")
        state = states[key]

        # Internal 07:00 Medium -> External 07:10 Critical (overlaps, but
        # rejected by priority) -> Internal 07:15 High (overlaps, wins by
        # same-source recency).
        assert state.current.severity == "High"
        assert state.current.source == "Internal"
        assert state.current.event_id == "evt-c4-003"
        assert state.version == 2

    def test_port_8080_resolves_to_sole_internal_scan_despite_overlap(self, case4_events):
        states, _ = build_state_and_audit(case4_events)
        key = key_for("192.168.10.4", "CVE-2025-5005", 8080, "udp")
        state = states[key]

        # Internal 07:05 Low is the only Internal observation; External's
        # overlapping 07:12 High report cannot outrank it.
        assert state.current.severity == "Low"
        assert state.current.source == "Internal"
        assert state.current.event_id == "evt-c4-004"
        assert state.version == 1

    def test_two_independent_vulnerability_identities_are_tracked_separately(self, case4_events):
        states, _ = build_state_and_audit(case4_events)
        assert len(states) == 2


# ---------------------------------------------------------------------------
# Case 5 — Ambiguity fallback
# ---------------------------------------------------------------------------

class TestAmbiguityFallback:
    def test_same_source_same_timestamp_conflict_defaults_to_medium_review_needed(self, case5_events):
        results = reconcile_all(case5_events)
        assert len(results) == 1
        r = results[0]
        assert r.severity == "Medium"
        assert r.status == "Review Needed"
        assert r.contributing_source is None
        assert r.contributing_event_id is None

    def test_audit_log_records_the_exact_ambiguity_reason(self, case5_events):
        _, audit_log = build_state_and_audit(case5_events)
        fallback_entries = [a for a in audit_log if a.decision == "AMBIGUOUS_FALLBACK"]
        assert len(fallback_entries) == 1
        assert fallback_entries[0].reason == (
            "Conflicting observations at the same latest timestamp from the "
            "same source; defaulted to Medium and flagged Review Needed"
        )
        assert fallback_entries[0].final_state == {
            "severity": "Medium",
            "status": "Review Needed",
            "source": None,
            "event_id": None,
        }


# ---------------------------------------------------------------------------
# Byte-for-byte canonical replay across shuffled inputs (cross-case)
# ---------------------------------------------------------------------------

class TestCanonicalReplayAcrossShuffles:
    @pytest.fixture
    def all_events(self, case1_events, case2_events, case3_events, case4_events, case5_events):
        return case1_events + case2_events + case3_events + case4_events + case5_events

    def test_multiple_manual_orderings_produce_identical_canonical_output(self, all_events):
        original = list(all_events)
        reversed_order = list(reversed(all_events))
        rotated = all_events[len(all_events) // 2 :] + all_events[: len(all_events) // 2]
        sorted_by_event_id_desc = sorted(all_events, key=lambda e: e.event_id, reverse=True)
        interleaved = all_events[::2] + all_events[1::2]

        canonical_outputs = [
            replay_all(ordering)[2]
            for ordering in (original, reversed_order, rotated, sorted_by_event_id_desc, interleaved)
        ]

        assert len(set(canonical_outputs)) == 1, "canonical replay output diverged across input orderings"

    def test_duplicated_full_event_set_matches_single_copy(self, all_events):
        _, _, canonical_single = replay_all(all_events)
        _, _, canonical_doubled = replay_all(all_events + all_events)
        assert canonical_single == canonical_doubled

    def test_canonical_output_is_valid_and_stable_json(self, all_events):
        states, audit_log = build_state_and_audit(all_events)
        canonical = canonicalize(states, audit_log)
        # Must parse back cleanly and be reproducible byte-for-byte.
        parsed = json.loads(canonical)
        assert "states" in parsed and "audit_log" in parsed
        states2, audit_log2 = build_state_and_audit(all_events)
        canonical_again = canonicalize(states2, audit_log2)
        assert canonical == canonical_again


# ---------------------------------------------------------------------------
# Sanity: invalid raw data is still rejected (Phase 1 contract holds)
# ---------------------------------------------------------------------------

class TestValidationStillEnforced:
    def test_bad_source_is_rejected(self):
        bad = {
            "event_id": "evt-bad-001",
            "source": "Not-A-Real-Source",
            "ip": "10.0.0.1",
            "timestamp": "2026-01-01T00:00:00Z",
            "vulnerabilities": [
                {"cve": "CVE-2025-0001", "severity": "Low", "port": 80, "protocol": "tcp"}
            ],
        }
        with pytest.raises(ValidationError):
            validate_and_normalize_event(bad)
