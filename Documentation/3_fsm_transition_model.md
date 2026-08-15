# 3. Finite State Machine (FSM) Transition Model

Each detected vulnerability identity transitions through lifecycle states based on scan observations:

```text
                 [ Incoming Observation ]
                            │
                            ▼
                    ( Initial Scan )
                            │
                            ▼
                     [ State: v1 ]
                     Severity: S_init
                     Status: Resolved / Review Needed
                            │
            ┌───────────────┴───────────────┐
            ▼                               ▼
 [ Higher Priority / Recency ]   [ Ambiguous Conflict ]
   • Overrides prior severity      • Identical timestamp & source tier
   • Version increments (v+1)      • Status: "Review Needed"
   • Action: UPDATE / ESCALATE     • Severity: "Medium"
            │                               │
            └───────────────┬───────────────┘
                            ▼
                  [ State: Final vn ]
```

## Transition Action Matrix

| Transition Action | Trigger Condition | Emitted Audit Reason Example |
| :--- | :--- | :--- |
| **INITIALIZE** | First observed scan for vulnerability identity. | "Initial detection as Medium severity from Internal scan." |
| **SOURCE_OVERRIDE** | Higher-tier scan origin supersedes lower-tier finding. | "Internal scan (Priority 1) superseded External scan (Priority 2)." |
| **RECENCY_UPDATE** | Newer scan from equal source tier replaces older finding. | "Updated to Low severity due to later scan timestamp." |
| **SEVERITY_ESCALATION** | Higher severity detected on subsequent observation. | "Severity escalated from Medium to Critical based on latest findings." |
| **AMBIGUITY_FALLBACK** | Conflicting reports with equal source tier and timestamp. | "Equal-priority conflict detected; defaulted to Medium and flagged for review." |
