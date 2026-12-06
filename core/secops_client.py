from __future__ import annotations

import json
from pathlib import Path

from core.models import FieldStat, TenantRuleState


class SecOpsClient:
    """Adapter for loading YARA-L rule states and UDM field telemetry."""

    def load_mock_data(
        self, fixtures_dir: str | Path
    ) -> tuple[list[TenantRuleState], dict[str, FieldStat]]:
        base = Path(fixtures_dir)
        rules_path = base / "tenant_rules.json"
        stats_path = base / "udm_field_stats.json"

        raw_rules = json.loads(rules_path.read_text(encoding="utf-8"))
        tenant_rules = [
            TenantRuleState(
                rule_id=item["ruleId"],
                rule_name=item["ruleName"],
                rule_text=item["ruleText"],
                live_rule_enabled=bool(item.get("liveRuleEnabled", True)),
                alerting_enabled=bool(item.get("alertingEnabled", True)),
                compilation_state=str(item.get("compilationState", "SUCCEEDED")),
                detection_count_7d=int(item.get("detectionCount7d", 0)),
                last_updated=str(item.get("lastUpdated", "")),
            )
            for item in raw_rules
        ]

        raw_stats = json.loads(stats_path.read_text(encoding="utf-8"))
        field_stats: dict[str, FieldStat] = {}
        for item in raw_stats:
            stat = FieldStat(
                field_path=item["fieldPath"],
                total_events=int(item["totalEvents"]),
                null_count=int(item["nullCount"]),
                null_rate=float(item["nullRate"]),
                top_values=list(item.get("topValues", [])),
            )
            field_stats[stat.field_path] = stat

        return tenant_rules, field_stats

    def fetch_live_data(self) -> tuple[list[TenantRuleState], dict[str, FieldStat]]:
        raise NotImplementedError("Configure live SecOps REST credentials in .env")
