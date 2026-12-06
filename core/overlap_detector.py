from __future__ import annotations

from typing import Any

from core.models import Finding, ParsedRule, TenantRuleState


def _feature_set(rule: ParsedRule) -> set[str]:
    features: set[str] = set()
    features.update(f"event:{et}" for et in rule.event_types)
    features.update(f"field:{fld}" for fld in rule.udm_fields)
    features.update(f"mitre:{mid}" for mid in rule.mitre_attack)
    return features


def detect_overlaps(
    rules: list[ParsedRule],
    tenant_rules: list[TenantRuleState],
    policy: dict[str, Any],
) -> list[Finding]:
    """Compute pairwise Jaccard similarity across rules and flag high-overlap pairs."""
    findings: list[Finding] = []
    min_sim = float(policy.get("min_overlap_similarity", 0.60))
    high_det_threshold = int(policy.get("high_detection_threshold_7d", 50))
    det_by_name = {tr.rule_name: tr.detection_count_7d for tr in tenant_rules}

    feature_cache = {rule.rule_name: _feature_set(rule) for rule in rules}

    for i in range(len(rules)):
        for j in range(i + 1, len(rules)):
            rule_a, rule_b = rules[i], rules[j]
            set_a = feature_cache[rule_a.rule_name]
            set_b = feature_cache[rule_b.rule_name]
            union = set_a | set_b
            if not union:
                continue
            shared = set_a & set_b
            similarity = len(shared) / len(union)

            if similarity >= min_sim:
                combined_7d = det_by_name.get(rule_a.rule_name, 0) + det_by_name.get(
                    rule_b.rule_name, 0
                )
                severity = "HIGH" if combined_7d > high_det_threshold else "MEDIUM"
                shared_preview = ", ".join(sorted(shared)[:5])
                findings.append(
                    Finding(
                        module="overlap_detector",
                        severity=severity,
                        rule_name=f"{rule_a.rule_name} <-> {rule_b.rule_name}",
                        summary=(
                            f"Pairwise Jaccard similarity is {similarity:.0%} "
                            f"(>= {min_sim:.0%} threshold); combined 7d detections: {combined_7d}."
                        ),
                        recommendation=(
                            f"Consider consolidating overlapping logic (shared: {shared_preview}) "
                            "or narrowing scope with distinct process/argument filters."
                        ),
                    )
                )

    return findings
