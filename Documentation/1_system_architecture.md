# 1. High-Level System Architecture

```text
+-------------------------------------------------------------------------+
|                              INGESTION                                  |
|   JSON Fixtures / Scans (Internal, External, Third-Party)               |
+-------------------------------------------------------------------------+
                                     │
                                     ▼
+-------------------------------------------------------------------------+
|                  NORMALIZATION & SCHEMA VALIDATION                      |
|   • IP & Port Validation (0–65535)                                      |
|   • Schema Typing & Conversion into NormalizedEvent Dataclasses         |
+-------------------------------------------------------------------------+
                                     │
                                     ▼
+-------------------------------------------------------------------------+
|                   DEDUPLICATION & TIMELINE ORDERING                     |
|   • Primary Key Deduplication (event_id)                                |
|   • Strict Temporal Sort: timestamp ASC, source_priority DESC           |
+-------------------------------------------------------------------------+
                                     │
                                     ▼
+-------------------------------------------------------------------------+
|                  STATE MACHINE & RECONCILIATION ENGINE                  |
|   • Identity Hashing: (IP, Port, Protocol, CVE)                         |
|   • Precedence Engine (Source Tier > Timestamp > Severity Escalation)   |
|   • Ambiguity Flagging ("Review Needed", Default: "Medium")             |
+-------------------------------------------------------------------------+
                     │                                   │
                     ▼                                   ▼
+------------------------------------+ +----------------------------------+
|           STATE LEDGER             | |           AUDIT ENGINE           |
| • Versioned Asset State Records    | | • Immutable Audit Trail Entries  |
| • Status Transitions               | | • Explicit Decision Reasoning    |
+------------------------------------+ +----------------------------------+
                     │                                   │
                     └─────────────────┬─────────────────┘
                                       ▼
+-------------------------------------------------------------------------+
|                 CANONICAL SERIALIZER & PRESENTATION                     |
|   • Canonical JSON Writers (final_state.json, audit_log.json)           |
|   • Replay Engine (Point-in-Time Event Context Tracing)                 |
|   • Local REST API & SOC Dashboard (Vanilla JS / Python HTTP Server)    |
+-------------------------------------------------------------------------+
```
