from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class ParsedRule:
    rule_name: str
    file_path: str
    metadata: dict[str, str] = field(default_factory=dict)
    event_types: list[str] = field(default_factory=list)
    udm_fields: list[str] = field(default_factory=list)
    mitre_attack: list[str] = field(default_factory=list)
    content_hash: str = ""
    raw_text: str = ""


@dataclass
class TenantRuleState:
    rule_id: str
    rule_name: str
    rule_text: str
    live_rule_enabled: bool = True
    alerting_enabled: bool = True
    compilation_state: str = "SUCCEEDED"
    detection_count_7d: int = 0
    last_updated: str = ""


@dataclass
class FieldStat:
    field_path: str
    total_events: int
    null_count: int
    null_rate: float
    top_values: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class Finding:
    module: str
    severity: str
    rule_name: str
    summary: str
    recommendation: str
    snippet: str = ""


@dataclass
class AuditReport:
    generated_at: str
    mode: str
    rules_scanned: int
    findings: list[Finding] = field(default_factory=list)

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for finding in self.findings:
            sev = finding.severity.upper()
            counts[sev] = counts.get(sev, 0) + 1
        return counts

    @property
    def module_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for finding in self.findings:
            counts[finding.module] = counts.get(finding.module, 0) + 1
        return counts
