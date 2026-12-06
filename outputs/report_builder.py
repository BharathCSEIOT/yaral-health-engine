from __future__ import annotations

from collections import defaultdict

from core.models import AuditReport, Finding

_SEVERITY_ORDER = ("HIGH", "MEDIUM", "LOW")


def build_markdown_report(report: AuditReport) -> str:
    """Render an AuditReport as a structured Markdown summary grouped by severity and module."""
    counts = report.severity_counts
    lines: list[str] = [
        "# YARA-L Rule Health & Governance Audit Report",
        "",
        f"- **Generated At:** `{report.generated_at}`",
        f"- **Scan Mode:** `{report.mode}`",
        f"- **Rules Scanned:** `{report.rules_scanned}`",
        f"- **Total Findings:** `{len(report.findings)}` "
        f"(HIGH: `{counts['HIGH']}`, MEDIUM: `{counts['MEDIUM']}`, LOW: `{counts['LOW']}`)",
        "",
        "## Summary by Severity",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]
    for sev in _SEVERITY_ORDER:
        lines.append(f"| {sev} | {counts.get(sev, 0)} |")

    if not report.findings:
        lines.extend(["", "No rule health findings detected."])
        return "\n".join(lines) + "\n"

    grouped: dict[str, dict[str, list[Finding]]] = defaultdict(lambda: defaultdict(list))
    for finding in report.findings:
        grouped[finding.severity.upper()][finding.module].append(finding)

    for sev in _SEVERITY_ORDER:
        modules = grouped.get(sev)
        if not modules:
            continue
        lines.extend(["", f"## {sev} Severity Findings"])
        for module_name in sorted(modules):
            lines.extend(["", f"### Module: `{module_name}`", ""])
            for idx, item in enumerate(modules[module_name], start=1):
                lines.append(f"{idx}. **`{item.rule_name}`** — {item.summary}")
                rec = item.recommendation.replace("\n", " ")
                lines.append(f"   - *Recommendation:* {rec}")

    return "\n".join(lines) + "\n"
