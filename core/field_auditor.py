from __future__ import annotations

from typing import Any

from core.models import FieldStat, Finding, ParsedRule


def audit_fields(
    rules: list[ParsedRule],
    field_stats: dict[str, FieldStat],
    policy: dict[str, Any],
) -> list[Finding]:
    """Audit rule UDM fields for excessive null rates and dominant noisy values."""
    findings: list[Finding] = []
    max_null_rate = float(policy.get("max_null_rate", 0.80))
    noisy_threshold = float(policy.get("noisy_value_threshold", 0.40))

    for rule in rules:
        for field_path in rule.udm_fields:
            stat = field_stats.get(field_path)
            if stat is None:
                continue

            if stat.null_rate > max_null_rate:
                findings.append(
                    Finding(
                        module="field_auditor",
                        severity="HIGH",
                        rule_name=rule.rule_name,
                        summary=(
                            f"UDM field '{field_path}' has {stat.null_rate:.0%} null rate "
                            f"(threshold {max_null_rate:.0%}) across {stat.total_events:,} events."
                        ),
                        recommendation=(
                            f"Verify ingestion/parser mapping for '{field_path}' or replace it with "
                            "a consistently populated UDM field to prevent blind spots."
                        ),
                    )
                )

            for top in stat.top_values:
                ratio = float(top.get("ratio", 0.0))
                if ratio > noisy_threshold:
                    val = str(top.get("value", ""))
                    escaped_val = val.replace("\\", "\\\\").replace('"', '\\"')
                    snippet = f'$e.{field_path} != "{escaped_val}"'
                    findings.append(
                        Finding(
                            module="field_auditor",
                            severity="MEDIUM",
                            rule_name=rule.rule_name,
                            summary=(
                                f"UDM field '{field_path}' is dominated by value '{val}' "
                                f"({ratio:.0%} > {noisy_threshold:.0%} threshold)."
                            ),
                            recommendation=(
                                f"Evaluate adding a benign-value exclusion in the events section:\n{snippet}"
                            ),
                            snippet=snippet,
                        )
                    )

    return findings
