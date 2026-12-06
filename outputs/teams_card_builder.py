from __future__ import annotations

from typing import Any

from core.models import AuditReport


def build_teams_card(report: AuditReport, envelope: bool = False) -> dict[str, Any]:
    """Build a Microsoft Teams Adaptive Card v1.4 payload (optionally wrapped in webhook envelope)."""
    counts = report.severity_counts
    total_findings = len(report.findings)
    top_findings = sorted(
        report.findings,
        key=lambda f: {"HIGH": 0, "MEDIUM": 1, "LOW": 2}.get(f.severity.upper(), 3),
    )[:6]

    finding_blocks: list[dict[str, Any]] = []
    for item in top_findings:
        color = "Attention" if item.severity.upper() == "HIGH" else (
            "Warning" if item.severity.upper() == "MEDIUM" else "Accent"
        )
        finding_blocks.append(
            {
                "type": "Container",
                "separator": True,
                "spacing": "Small",
                "items": [
                    {
                        "type": "ColumnSet",
                        "columns": [
                            {
                                "type": "Column",
                                "width": "auto",
                                "items": [
                                    {
                                        "type": "TextBlock",
                                        "text": f"[{item.severity.upper()}]",
                                        "weight": "Bolder",
                                        "color": color,
                                        "size": "Small",
                                    }
                                ],
                            },
                            {
                                "type": "Column",
                                "width": "stretch",
                                "items": [
                                    {
                                        "type": "TextBlock",
                                        "text": f"**{item.rule_name}** (`{item.module}`)",
                                        "wrap": True,
                                        "size": "Small",
                                    }
                                ],
                            },
                        ],
                    },
                    {
                        "type": "TextBlock",
                        "text": item.summary,
                        "wrap": True,
                        "size": "Small",
                        "isSubtle": True,
                        "spacing": "None",
                    },
                ],
            }
        )

    if not finding_blocks:
        finding_blocks.append(
            {
                "type": "TextBlock",
                "text": "All scanned YARA-L rules passed drift, field, and overlap checks.",
                "wrap": True,
                "color": "Good",
            }
        )

    card: dict[str, Any] = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "body": [
            {
                "type": "TextBlock",
                "text": "YARA-L Rule Health & Governance Audit",
                "weight": "Bolder",
                "size": "Large",
                "wrap": True,
            },
            {
                "type": "TextBlock",
                "text": f"Mode: {report.mode} | Generated: {report.generated_at}",
                "isSubtle": True,
                "size": "Small",
                "spacing": "None",
                "wrap": True,
            },
            {
                "type": "FactSet",
                "separator": True,
                "facts": [
                    {"title": "Rules Scanned", "value": str(report.rules_scanned)},
                    {"title": "Total Findings", "value": str(total_findings)},
                    {"title": "HIGH", "value": str(counts["HIGH"])},
                    {"title": "MEDIUM", "value": str(counts["MEDIUM"])},
                    {"title": "LOW", "value": str(counts["LOW"])},
                ],
            },
            {
                "type": "TextBlock",
                "text": "Top Audit Findings",
                "weight": "Bolder",
                "size": "Medium",
                "separator": True,
                "spacing": "Medium",
            },
            *finding_blocks,
        ],
    }

    if not envelope:
        return card

    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": card,
            }
        ],
    }
