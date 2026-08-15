"""
Phase 1 — Event Ingestion & Normalization Layer
=================================================

Reads raw Nessus-style JSON scan events from fixtures/, validates their
structure, and normalizes them into a consistent internal representation.

This module intentionally does NOT do any of the following (later phases):
  - conflict resolution
  - audit logging
  - replay
  - CLI / frontend

Run directly:
    python -m backend.app.ingest
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

VALID_SOURCES = {"Internal", "External", "Third-Party"}
VALID_SEVERITIES = {"Low", "Medium", "High", "Critical"}
VALID_PROTOCOLS = {"tcp", "udp"}

REQUIRED_EVENT_FIELDS = ["event_id", "source", "ip", "timestamp", "vulnerabilities"]
REQUIRED_VULN_FIELDS = ["cve", "severity", "port", "protocol"]


class ValidationError(Exception):
    """Raised when a raw event fails structural or value validation."""


# ---------------------------------------------------------------------------
# Normalized internal representation
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class NormalizedVulnerability:
    cve: str
    severity: str
    port: int
    protocol: str


@dataclass(frozen=True)
class NormalizedEvent:
    event_id: str
    source: str
    ip: str
    timestamp: datetime          # parsed, timezone-aware UTC
    timestamp_raw: str           # original string, kept for audit purposes later
    vulnerabilities: list[NormalizedVulnerability] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

def _require_fields(d: dict, fields: list[str], context: str) -> None:
    missing = [f for f in fields if f not in d]
    if missing:
        raise ValidationError(f"{context} missing required field(s): {missing}")


def _validate_ip(ip: Any) -> str:
    if not isinstance(ip, str) or not ip.strip():
        raise ValidationError(f"Invalid ip: {ip!r}")
    parts = ip.split(".")
    if len(parts) != 4 or not all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        raise ValidationError(f"Invalid IPv4 address: {ip!r}")
    return ip


def _validate_timestamp(ts: Any) -> datetime:
    if not isinstance(ts, str):
        raise ValidationError(f"Invalid timestamp type: {ts!r}")
    try:
        # Support trailing 'Z' as UTC
        normalized = ts.replace("Z", "+00:00")
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValidationError(f"Unparseable timestamp: {ts!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _validate_vulnerability(raw_vuln: dict, context: str) -> NormalizedVulnerability:
    if not isinstance(raw_vuln, dict):
        raise ValidationError(f"{context}: vulnerability entry is not an object")
    _require_fields(raw_vuln, REQUIRED_VULN_FIELDS, context)

    cve = raw_vuln["cve"]
    if not isinstance(cve, str) or not cve.upper().startswith("CVE-"):
        raise ValidationError(f"{context}: invalid CVE id: {cve!r}")

    severity = raw_vuln["severity"]
    if severity not in VALID_SEVERITIES:
        raise ValidationError(
            f"{context}: invalid severity {severity!r}, must be one of {sorted(VALID_SEVERITIES)}"
        )

    port = raw_vuln["port"]
    if not isinstance(port, int) or isinstance(port, bool) or not (0 <= port <= 65535):
        raise ValidationError(f"{context}: invalid port: {port!r}")

    protocol = raw_vuln["protocol"]
    if not isinstance(protocol, str) or protocol.lower() not in VALID_PROTOCOLS:
        raise ValidationError(f"{context}: invalid protocol: {protocol!r}")

    return NormalizedVulnerability(
        cve=cve.upper(),
        severity=severity,
        port=port,
        protocol=protocol.lower(),
    )


def validate_and_normalize_event(raw_event: dict) -> NormalizedEvent:
    """Validate a single raw event dict and return its normalized form.

    Raises ValidationError on any structural or value problem.
    """
    if not isinstance(raw_event, dict):
        raise ValidationError("Event is not a JSON object")

    _require_fields(raw_event, REQUIRED_EVENT_FIELDS, "Event")

    event_id = raw_event["event_id"]
    if not isinstance(event_id, str) or not event_id.strip():
        raise ValidationError(f"Invalid event_id: {event_id!r}")

    source = raw_event["source"]
    if source not in VALID_SOURCES:
        raise ValidationError(
            f"Event {event_id}: invalid source {source!r}, must be one of {sorted(VALID_SOURCES)}"
        )

    ip = _validate_ip(raw_event["ip"])
    timestamp = _validate_timestamp(raw_event["timestamp"])

    raw_vulns = raw_event["vulnerabilities"]
    if not isinstance(raw_vulns, list) or len(raw_vulns) == 0:
        raise ValidationError(f"Event {event_id}: vulnerabilities must be a non-empty list")

    vulnerabilities = [
        _validate_vulnerability(v, context=f"Event {event_id} vuln[{i}]")
        for i, v in enumerate(raw_vulns)
    ]

    return NormalizedEvent(
        event_id=event_id,
        source=source,
        ip=ip,
        timestamp=timestamp,
        timestamp_raw=raw_event["timestamp"],
        vulnerabilities=vulnerabilities,
    )


# ---------------------------------------------------------------------------
# Loading from fixtures/
# ---------------------------------------------------------------------------

def load_raw_events(fixtures_dir: str) -> list[tuple[str, dict]]:
    """Load all *.json files from fixtures_dir. Returns (filename, raw_dict) pairs.

    Files are sorted by filename for deterministic ordering.
    Only reads files directly inside fixtures_dir (not subdirectories).
    """
    if not os.path.isdir(fixtures_dir):
        raise FileNotFoundError(f"Fixtures directory not found: {fixtures_dir}")

    filenames = sorted(f for f in os.listdir(fixtures_dir) if f.endswith(".json"))
    results = []
    for filename in filenames:
        path = os.path.join(fixtures_dir, filename)
        if not os.path.isfile(path):
            continue
        with open(path, "r", encoding="utf-8") as fh:
            try:
                raw = json.load(fh)
            except json.JSONDecodeError as exc:
                raise ValidationError(f"{filename}: not valid JSON ({exc})") from exc
        results.append((filename, raw))
    return results


def load_and_normalize_fixtures(fixtures_dir: str) -> list[NormalizedEvent]:
    """Load, validate, and normalize every event in fixtures_dir.

    Returns normalized events in filename order. Raises ValidationError
    (with the offending filename identified) on the first bad event.
    Handles both single-object and array JSON files.
    """
    normalized_events = []
    for filename, raw in load_raw_events(fixtures_dir):
        try:
            if isinstance(raw, list):
                for item in raw:
                    normalized_events.append(validate_and_normalize_event(item))
            elif isinstance(raw, dict):
                normalized_events.append(validate_and_normalize_event(raw))
            else:
                raise ValidationError(f"{filename}: root JSON value must be object or array")
        except ValidationError as exc:
            raise ValidationError(f"{filename}: {exc}") from exc
    return normalized_events


# ---------------------------------------------------------------------------
# Manual run
# ---------------------------------------------------------------------------

def _print_summary(events: list[NormalizedEvent]) -> None:
    print(f"Loaded and normalized {len(events)} event(s):\n")
    for e in events:
        print(f"  event_id   : {e.event_id}")
        print(f"  source     : {e.source}")
        print(f"  ip         : {e.ip}")
        print(f"  timestamp  : {e.timestamp.isoformat()} (raw: {e.timestamp_raw})")
        for v in e.vulnerabilities:
            print(f"    - cve={v.cve} severity={v.severity} port={v.port} protocol={v.protocol}")
        print()


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    fixtures_path = os.path.join(os.path.dirname(os.path.dirname(here)), "backend", "fixtures")

    try:
        events = load_and_normalize_fixtures(fixtures_path)
    except (ValidationError, FileNotFoundError) as exc:
        print(f"FAILED: {exc}")
        raise SystemExit(1)

    _print_summary(events)
