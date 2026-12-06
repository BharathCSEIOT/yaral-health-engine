from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from core.drift_auditor import audit_drift
from core.field_auditor import audit_fields
from core.models import AuditReport, Finding
from core.overlap_detector import detect_overlaps
from core.secops_client import SecOpsClient
from core.yaral_parser import parse_rules_directory
from outputs.html_dashboard_builder import build_html_dashboard
from outputs.report_builder import build_markdown_report
from outputs.teams_card_builder import build_teams_card


def load_policy(policy_path: str | Path) -> dict[str, Any]:
    path = Path(policy_path)
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def run_audit(
    rules_dir: str | Path = "fixtures/rules",
    fixtures_dir: str | Path = "fixtures/mock_tenant",
    policy_path: str | Path = "config/policy.yaml",
    mode: str = "full",
    mock: bool = True,
) -> tuple[AuditReport, list[Any]]:
    policy = load_policy(policy_path)
    rules = parse_rules_directory(rules_dir)

    client = SecOpsClient()
    if mock:
        tenant_rules, field_stats = client.load_mock_data(fixtures_dir)
    else:
        tenant_rules, field_stats = client.fetch_live_data()

    findings: list[Finding] = []
    findings.extend(audit_drift(rules, tenant_rules, policy))
    findings.extend(audit_fields(rules, field_stats, policy))
    findings.extend(detect_overlaps(rules, tenant_rules, policy))

    severity_rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    findings.sort(key=lambda f: (severity_rank.get(f.severity.upper(), 3), f.module, f.rule_name))

    report = AuditReport(
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        mode=mode,
        rules_scanned=len(rules),
        findings=findings,
    )
    return report, rules


def _write_output(path_str: str, content: str) -> Path:
    out_path = Path(path_str)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(content, encoding="utf-8")
    return out_path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="YARA-L Rule Health & Governance Engine"
    )
    parser.add_argument(
        "--rules-dir",
        default="fixtures/rules",
        help="Directory containing .yaral rule files (default: fixtures/rules)",
    )
    parser.add_argument(
        "--mock",
        action="store_true",
        default=True,
        help="Use mock SecOps tenant fixtures (default: True)",
    )
    parser.add_argument(
        "--live",
        dest="mock",
        action="store_false",
        help="Attempt live SecOps REST API fetch instead of mock fixtures",
    )
    parser.add_argument(
        "--fixtures-dir",
        default="fixtures/mock_tenant",
        help="Directory containing mock tenant JSON fixtures (default: fixtures/mock_tenant)",
    )
    parser.add_argument(
        "--policy",
        default="config/policy.yaml",
        help="Path to audit policy YAML (default: config/policy.yaml)",
    )
    parser.add_argument(
        "--mode",
        choices=["full", "pr-check"],
        default="full",
        help="Audit execution mode (default: full)",
    )
    parser.add_argument("--out-md", help="Output path for Markdown audit report")
    parser.add_argument("--out-teams-json", help="Output path for Microsoft Teams Adaptive Card JSON")
    parser.add_argument(
        "--teams-envelope",
        action="store_true",
        default=False,
        help="Wrap Adaptive Card JSON in Microsoft Teams Workflows webhook message envelope",
    )
    parser.add_argument("--out-html", help="Output path for self-contained static HTML dashboard")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    report, rules = run_audit(
        rules_dir=args.rules_dir,
        fixtures_dir=args.fixtures_dir,
        policy_path=args.policy,
        mode=args.mode,
        mock=args.mock,
    )

    md_text = build_markdown_report(report)
    teams_payload = build_teams_card(report, envelope=args.teams_envelope)

    if args.out_md:
        _write_output(args.out_md, md_text)
    if args.out_teams_json:
        _write_output(args.out_teams_json, json.dumps(teams_payload, indent=2) + "\n")
    if args.out_html:
        html_text = build_html_dashboard(report, rules, teams_payload)
        _write_output(args.out_html, html_text)

    if not args.out_md:
        print(md_text)

    counts = report.severity_counts
    print(
        f"Audit complete ({report.mode}): {report.rules_scanned} rules scanned, "
        f"{len(report.findings)} findings (HIGH={counts['HIGH']}, MEDIUM={counts['MEDIUM']}, LOW={counts['LOW']})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
