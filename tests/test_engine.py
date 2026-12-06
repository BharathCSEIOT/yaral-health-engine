from __future__ import annotations

from pathlib import Path

from core.drift_auditor import audit_drift
from core.field_auditor import audit_fields
from core.models import FieldStat, ParsedRule, TenantRuleState
from core.overlap_detector import detect_overlaps
from core.secops_client import SecOpsClient
from core.yaral_parser import normalize_and_hash_rule, parse_rules_directory, parse_yaral_text
from main import load_policy, run_audit
from outputs.html_dashboard_builder import build_html_dashboard
from outputs.report_builder import build_markdown_report
from outputs.teams_card_builder import build_teams_card

ROOT = Path(__file__).resolve().parent.parent


def test_yaral_parser_extraction_and_hash_normalization() -> None:
    sample_a = """
    rule demo_rule {
      meta:
        author = "SecOps"
        mitre_attack = "T1059.001"
      events:
        // comment ignored
        $e.metadata.event_type = "PROCESS_LAUNCH"
        $e.target.process.command_line = /powershell/ nocase
      condition:
        $e
    }
    """
    sample_b = """
    rule demo_rule {
      meta:
        author = "SecOps"
        mitre_attack = "T1059.001"
      events:
        /* multi-line comment */
        $e.metadata.event_type   =   "PROCESS_LAUNCH"
        $e.target.process.command_line = /powershell/ nocase
      condition:
        $e
    }
    """
    parsed = parse_yaral_text(sample_a)
    assert parsed.rule_name == "demo_rule"
    assert parsed.metadata["author"] == "SecOps"
    assert parsed.event_types == ["PROCESS_LAUNCH"]
    assert "target.process.command_line" in parsed.udm_fields
    assert parsed.mitre_attack == ["T1059.001"]
    assert parsed.content_hash == normalize_and_hash_rule(sample_b)


def test_drift_field_and_overlap_modules_on_fixtures() -> None:
    policy = load_policy(ROOT / "config" / "policy.yaml")
    rules = parse_rules_directory(ROOT / "fixtures" / "rules")
    tenant_rules, field_stats = SecOpsClient().load_mock_data(ROOT / "fixtures" / "mock_tenant")

    drift = audit_drift(rules, tenant_rules, policy)
    assert any(f.rule_name == "rule_01_encoded_powershell" and f.severity == "HIGH" for f in drift)
    assert any(f.rule_name == "rule_03_unusual_outbound_smb" and f.severity == "MEDIUM" for f in drift)

    field_findings = audit_fields(rules, field_stats, policy)
    assert any(f.rule_name == "rule_02_suspicious_lsass_access" and f.severity == "HIGH" for f in field_findings)
    assert any(f.rule_name == "rule_03_unusual_outbound_smb" and f.severity == "MEDIUM" for f in field_findings)

    overlaps = detect_overlaps(rules, tenant_rules, policy)
    assert len(overlaps) == 1
    assert "rule_04_cred_dump_rundll32" in overlaps[0].rule_name
    assert "rule_05_cred_dump_comsvcs" in overlaps[0].rule_name


def test_outputs_markdown_teams_card_and_html() -> None:
    report, rules = run_audit(
        rules_dir=ROOT / "fixtures" / "rules",
        fixtures_dir=ROOT / "fixtures" / "mock_tenant",
        policy_path=ROOT / "config" / "policy.yaml",
    )

    md = build_markdown_report(report)
    assert "# YARA-L Rule Health & Governance Audit Report" in md
    assert "## HIGH Severity Findings" in md
    assert "drift_auditor" in md
    assert "field_auditor" in md
    assert "overlap_detector" in md

    raw_card = build_teams_card(report, envelope=False)
    assert raw_card["type"] == "AdaptiveCard"
    assert raw_card["version"] == "1.4"
    assert raw_card["$schema"] == "http://adaptivecards.io/schemas/adaptive-card.json"

    envelope_card = build_teams_card(report, envelope=True)
    assert envelope_card["type"] == "message"
    assert envelope_card["attachments"][0]["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert envelope_card["attachments"][0]["contentUrl"] is None
    assert envelope_card["attachments"][0]["content"]["type"] == "AdaptiveCard"

    html_doc = build_html_dashboard(report, rules, envelope_card)
    assert "<!DOCTYPE html>" in html_doc
    for rule in rules:
        assert rule.rule_name in html_doc
    for sev in ("HIGH", "MEDIUM", "LOW"):
        assert sev in html_doc
    assert 'id="ruleSearch"' in html_doc
    assert 'data-filter-type="module"' in html_doc


def test_zero_detection_rule_not_flagged_noisy() -> None:
    policy = load_policy(ROOT / "config" / "policy.yaml")
    rule = ParsedRule(
        rule_name="quiet_rule",
        file_path="quiet.yaral",
        metadata={
            "author": "SecOps",
            "description": "Low volume rule",
            "mitre_attack": "T1059",
            "severity": "LOW",
            "tuning_status": "active",
        },
        content_hash="abc123",
    )
    tenant = TenantRuleState(
        rule_id="r1",
        rule_name="quiet_rule",
        rule_text="rule quiet_rule { condition: $e }",
        detection_count_7d=0,
    )
    rule.content_hash = normalize_and_hash_rule(tenant.rule_text)

    findings = audit_drift([rule], [tenant], policy)
    assert findings == []


def test_disabled_or_failed_rule_triggers_high_drift() -> None:
    policy = load_policy(ROOT / "config" / "policy.yaml")
    rule_text = "rule broken_rule { condition: $e }"
    rule = ParsedRule(
        rule_name="broken_rule",
        file_path="broken.yaral",
        content_hash=normalize_and_hash_rule(rule_text),
    )

    disabled_tenant = TenantRuleState(
        rule_id="r2",
        rule_name="broken_rule",
        rule_text=rule_text,
        live_rule_enabled=False,
        alerting_enabled=True,
        compilation_state="SUCCEEDED",
    )
    findings_disabled = audit_drift([rule], [disabled_tenant], policy)
    assert any(f.severity == "HIGH" and "liveRuleEnabled=false" in f.summary for f in findings_disabled)

    failed_tenant = TenantRuleState(
        rule_id="r3",
        rule_name="broken_rule",
        rule_text=rule_text,
        live_rule_enabled=True,
        alerting_enabled=True,
        compilation_state="FAILED",
    )
    findings_failed = audit_drift([rule], [failed_tenant], policy)
    assert any(f.severity == "HIGH" and "compilationState=FAILED" in f.summary for f in findings_failed)


def test_custom_policy_threshold_override() -> None:
    rule = ParsedRule(
        rule_name="lsass_rule",
        file_path="lsass.yaral",
        udm_fields=["target.process.file.sha256"],
    )
    stats = {
        "target.process.file.sha256": FieldStat(
            field_path="target.process.file.sha256",
            total_events=1000,
            null_count=920,
            null_rate=0.92,
            top_values=[],
        )
    }

    strict_findings = audit_fields([rule], stats, {"max_null_rate": 0.80, "noisy_value_threshold": 0.40})
    assert len(strict_findings) == 1
    assert strict_findings[0].severity == "HIGH"

    relaxed_findings = audit_fields([rule], stats, {"max_null_rate": 0.95, "noisy_value_threshold": 0.40})
    assert relaxed_findings == []
