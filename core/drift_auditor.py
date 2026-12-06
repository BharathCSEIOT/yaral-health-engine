from __future__ import annotations

from typing import Any

from core.models import Finding, ParsedRule, TenantRuleState
from core.yaral_parser import normalize_and_hash_rule

_DEFAULT_META_FIELDS = [
    "author",
    "description",
    "mitre_attack",
    "severity",
    "tuning_status",
    "last_tuned_reason",
]


def audit_drift(
    rules: list[ParsedRule],
    tenant_rules: list[TenantRuleState],
    policy: dict[str, Any],
) -> list[Finding]:
    """Compare local Git YARA-L rules against tenant deployment state and tuning hygiene."""
    findings: list[Finding] = []
    tenant_by_name = {tr.rule_name: tr for tr in tenant_rules}
    required_meta = list(policy.get("required_meta_fields", _DEFAULT_META_FIELDS))
    high_det_threshold = int(policy.get("high_detection_threshold_7d", 50))

    for rule in rules:
        tenant = tenant_by_name.get(rule.rule_name)
        if tenant is None:
            findings.append(
                Finding(
                    module="drift_auditor",
                    severity="MEDIUM",
                    rule_name=rule.rule_name,
                    summary="Rule exists in local repository but is missing from the SecOps tenant.",
                    recommendation="Deploy the rule via CI/CD or verify if it was retired in the tenant.",
                )
            )
            continue

        tenant_hash = normalize_and_hash_rule(tenant.rule_text)
        if rule.content_hash != tenant_hash:
            findings.append(
                Finding(
                    module="drift_auditor",
                    severity="HIGH",
                    rule_name=rule.rule_name,
                    summary=(
                        f"Content hash drift detected between Git ({rule.content_hash[:12]}) "
                        f"and tenant ({tenant_hash[:12]})."
                    ),
                    recommendation=(
                        "Reconcile manual console edits against Git and re-deploy the authoritative "
                        "version from version control."
                    ),
                )
            )

        state_issues: list[str] = []
        if not tenant.live_rule_enabled:
            state_issues.append("liveRuleEnabled=false")
        if not tenant.alerting_enabled:
            state_issues.append("alertingEnabled=false")
        if tenant.compilation_state.upper() != "SUCCEEDED":
            state_issues.append(f"compilationState={tenant.compilation_state}")

        if state_issues:
            findings.append(
                Finding(
                    module="drift_auditor",
                    severity="HIGH",
                    rule_name=rule.rule_name,
                    summary=f"Tenant rule state mismatch: {', '.join(state_issues)}.",
                    recommendation=(
                        "Inspect compilation diagnostics and re-enable live execution and alerting "
                        "after resolving errors."
                    ),
                )
            )

        if tenant.detection_count_7d > high_det_threshold:
            missing_meta = [
                field_name
                for field_name in required_meta
                if not rule.metadata.get(field_name, "").strip()
            ]
            if missing_meta:
                meta_snippet = "\n".join(
                    f'    {field_name} = "<required>"' for field_name in missing_meta
                )
                findings.append(
                    Finding(
                        module="drift_auditor",
                        severity="MEDIUM",
                        rule_name=rule.rule_name,
                        summary=(
                            f"High 7d detection volume ({tenant.detection_count_7d} > {high_det_threshold}) "
                            f"without required tuning metadata: {', '.join(missing_meta)}."
                        ),
                        recommendation=(
                            f"Add missing meta fields ({', '.join(missing_meta)}) to document tuning "
                            "rationale before further deployment:\n" + meta_snippet
                        ),
                        snippet=meta_snippet,
                    )
                )

    return findings
