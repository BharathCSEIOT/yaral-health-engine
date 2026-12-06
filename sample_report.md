# YARA-L Rule Health & Governance Audit Report

- **Generated At:** `2026-12-06T15:51:15Z`
- **Scan Mode:** `full`
- **Rules Scanned:** `5`
- **Total Findings:** `5` (HIGH: `3`, MEDIUM: `2`, LOW: `0`)

## Summary by Severity

| Severity | Count |
| --- | ---: |
| HIGH | 3 |
| MEDIUM | 2 |
| LOW | 0 |

## HIGH Severity Findings

### Module: `drift_auditor`

1. **`rule_01_encoded_powershell`** — Content hash drift detected between Git (7d5e2dd1cab7) and tenant (755774e005d3).
   - *Recommendation:* Reconcile manual console edits against Git and re-deploy the authoritative version from version control.

### Module: `field_auditor`

1. **`rule_02_suspicious_lsass_access`** — UDM field 'target.process.file.sha256' has 92% null rate (threshold 80%) across 10,000 events.
   - *Recommendation:* Verify ingestion/parser mapping for 'target.process.file.sha256' or replace it with a consistently populated UDM field to prevent blind spots.

### Module: `overlap_detector`

1. **`rule_04_cred_dump_rundll32 <-> rule_05_cred_dump_comsvcs`** — Pairwise Jaccard similarity is 80% (>= 60% threshold); combined 7d detections: 60.
   - *Recommendation:* Consider consolidating overlapping logic (shared: event:PROCESS_LAUNCH, field:metadata.event_type, field:principal.hostname, field:principal.process.file.full_path, field:principal.user.userid) or narrowing scope with distinct process/argument filters.

## MEDIUM Severity Findings

### Module: `drift_auditor`

1. **`rule_03_unusual_outbound_smb`** — High 7d detection volume (140 > 50) without required tuning metadata: last_tuned_reason.
   - *Recommendation:* Add missing meta fields (last_tuned_reason) to document tuning rationale before further deployment:     last_tuned_reason = "<required>"

### Module: `field_auditor`

1. **`rule_03_unusual_outbound_smb`** — UDM field 'target.ip' is dominated by value '198.51.100.42' (68% > 40% threshold).
   - *Recommendation:* Evaluate adding a benign-value exclusion in the events section: $e.target.ip != "198.51.100.42"
