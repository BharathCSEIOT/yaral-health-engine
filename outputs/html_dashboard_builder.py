from __future__ import annotations

import html
import json
from typing import Any

from core.models import AuditReport, ParsedRule


def _unwrap_card(payload: dict[str, Any]) -> dict[str, Any]:
    if payload.get("type") == "message" and isinstance(payload.get("attachments"), list):
        attachments = payload["attachments"]
        if attachments and isinstance(attachments[0], dict) and "content" in attachments[0]:
            return dict(attachments[0]["content"])
    return payload


def build_html_dashboard(
    report: AuditReport,
    rules: list[ParsedRule],
    teams_card_payload: dict[str, Any],
) -> str:
    """Render a self-contained static HTML dashboard with inline CSS and vanilla JS."""
    counts = report.severity_counts
    total_findings = len(report.findings)
    card_content = _unwrap_card(teams_card_payload)
    raw_json_str = json.dumps(teams_card_payload, indent=2)
    escaped_json_html = html.escape(raw_json_str)

    finding_cards_html: list[str] = []
    for idx, f in enumerate(report.findings):
        sev = f.severity.upper()
        sev_cls = sev.lower()
        copy_text = f.snippet.strip() if f.snippet.strip() else f.recommendation.strip()
        finding_cards_html.append(
            f"""
            <article class="finding-card" data-severity="{html.escape(sev)}" data-module="{html.escape(f.module)}" data-rule="{html.escape(f.rule_name.lower())}">
              <div class="finding-head">
                <div class="badges">
                  <span class="badge sev-{html.escape(sev_cls)}">{html.escape(sev)}</span>
                  <span class="badge mod-badge">{html.escape(f.module)}</span>
                </div>
                <h3 class="finding-rule">{html.escape(f.rule_name)}</h3>
              </div>
              <p class="finding-summary">{html.escape(f.summary)}</p>
              <div class="rec-box">
                <div class="rec-header">
                  <span>Tuning Recommendation &amp; Snippet</span>
                  <button type="button" class="copy-btn" data-copy-target="rec-{idx}">Copy</button>
                </div>
                <pre class="rec-code" id="rec-{idx}">{html.escape(copy_text)}</pre>
                {f'<p class="rec-note">{html.escape(f.recommendation)}</p>' if f.snippet.strip() else ''}
              </div>
            </article>
            """
        )

    if not finding_cards_html:
        finding_cards_html.append(
            '<div class="empty-state">No findings detected. All scanned rules passed governance checks.</div>'
        )

    rule_rows_html: list[str] = []
    for rule in rules:
        events_str = ", ".join(rule.event_types) if rule.event_types else "—"
        mitre_str = ", ".join(rule.mitre_attack) if rule.mitre_attack else "—"
        rule_rows_html.append(
            f"""
            <tr>
              <td><code>{html.escape(rule.rule_name)}</code></td>
              <td>{html.escape(events_str)}</td>
              <td>{html.escape(mitre_str)}</td>
              <td class="num">{len(rule.udm_fields)}</td>
              <td><code>{html.escape(rule.content_hash[:12])}</code></td>
            </tr>
            """
        )

    facts_html = "".join(
        f'<div class="teams-fact"><span class="fact-k">{html.escape(str(item["title"]))}</span>'
        f'<span class="fact-v">{html.escape(str(item["value"]))}</span></div>'
        for item in next(
            (b.get("facts", []) for b in card_content.get("body", []) if b.get("type") == "FactSet"),
            [],
        )
    )

    teams_items_html: list[str] = []
    for block in card_content.get("body", []):
        if block.get("type") == "Container":
            cols = block.get("items", [{}])[0].get("columns", [])
            sev_txt = cols[0]["items"][0]["text"] if len(cols) > 0 else ""
            title_txt = cols[1]["items"][0]["text"] if len(cols) > 1 else ""
            sub_txt = block.get("items", [{}, {}])[1].get("text", "") if len(block.get("items", [])) > 1 else ""
            sev_badge_cls = "sev-high" if "HIGH" in sev_txt else ("sev-medium" if "MEDIUM" in sev_txt else "sev-low")
            teams_items_html.append(
                f"""
                <div class="teams-item">
                  <div class="teams-item-top">
                    <span class="badge {sev_badge_cls}">{html.escape(sev_txt)}</span>
                    <span class="teams-item-title">{html.escape(title_txt.replace('**', ''))}</span>
                  </div>
                  <div class="teams-item-sub">{html.escape(sub_txt)}</div>
                </div>
                """
            )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>YARA-L Rule Health &amp; Governance Engine</title>
  <style>
    :root {{
      --bg: #0b1120;
      --surface: #111827;
      --surface-2: #1e293b;
      --border: #334155;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --high: #f87171;
      --high-bg: rgba(248, 113, 113, 0.14);
      --med: #fbbf24;
      --med-bg: rgba(251, 191, 36, 0.14);
      --low: #34d399;
      --low-bg: rgba(52, 211, 153, 0.14);
      --code-bg: #020617;
    }}
    @media (prefers-color-scheme: light) {{
      :root {{
        --bg: #f8fafc;
        --surface: #ffffff;
        --surface-2: #f1f5f9;
        --border: #cbd5e1;
        --text: #0f172a;
        --muted: #475569;
        --accent: #0284c7;
        --high: #dc2626;
        --high-bg: rgba(220, 38, 38, 0.10);
        --med: #d97706;
        --med-bg: rgba(217, 119, 6, 0.10);
        --low: #059669;
        --low-bg: rgba(5, 150, 105, 0.10);
        --code-bg: #0f172a;
      }}
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .container {{
      max-width: 1200px;
      margin: 0 auto;
      padding: 24px 20px 60px;
    }}
    .banner {{
      background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
      color: #f8fafc;
      border: 1px solid #334155;
      border-radius: 14px;
      padding: 24px 28px;
      margin-bottom: 22px;
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 16px;
    }}
    .banner h1 {{
      margin: 0 0 6px;
      font-size: 1.55rem;
      letter-spacing: -0.02em;
    }}
    .banner p {{
      margin: 0;
      color: #cbd5e1;
      font-size: 0.95rem;
    }}
    .banner-meta {{
      display: flex;
      flex-direction: column;
      align-items: flex-end;
      gap: 6px;
      font-size: 0.85rem;
      color: #94a3b8;
    }}
    .mode-pill {{
      background: rgba(56, 189, 248, 0.18);
      color: #7dd3fc;
      border: 1px solid rgba(56, 189, 248, 0.4);
      padding: 3px 10px;
      border-radius: 999px;
      font-weight: 600;
      text-transform: uppercase;
      font-size: 0.75rem;
    }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
      gap: 14px;
      margin-bottom: 24px;
    }}
    .kpi-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px 18px;
    }}
    .kpi-label {{
      font-size: 0.78rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--muted);
      font-weight: 600;
    }}
    .kpi-value {{
      font-size: 1.9rem;
      font-weight: 700;
      margin-top: 4px;
    }}
    .kpi-high {{ color: var(--high); }}
    .kpi-medium {{ color: var(--med); }}
    .kpi-low {{ color: var(--low); }}
    .section-title {{
      font-size: 1.15rem;
      margin: 28px 0 12px;
      font-weight: 700;
    }}
    .filter-bar {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 12px 14px;
      margin-bottom: 16px;
    }}
    .filter-btn {{
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text);
      padding: 6px 12px;
      border-radius: 8px;
      cursor: pointer;
      font-size: 0.85rem;
      font-weight: 600;
    }}
    .filter-btn.active {{
      background: var(--accent);
      color: #0b1120;
      border-color: var(--accent);
    }}
    .search-input {{
      margin-left: auto;
      min-width: 220px;
      padding: 7px 12px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--bg);
      color: var(--text);
      font-size: 0.9rem;
    }}
    .findings-list {{
      display: grid;
      gap: 14px;
    }}
    .finding-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px 18px;
    }}
    .finding-card.hidden {{
      display: none;
    }}
    .finding-head {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 10px;
      margin-bottom: 8px;
    }}
    .badges {{
      display: flex;
      gap: 6px;
    }}
    .badge {{
      font-size: 0.72rem;
      font-weight: 700;
      padding: 3px 8px;
      border-radius: 6px;
      letter-spacing: 0.03em;
    }}
    .sev-high {{ background: var(--high-bg); color: var(--high); border: 1px solid var(--high); }}
    .sev-medium {{ background: var(--med-bg); color: var(--med); border: 1px solid var(--med); }}
    .sev-low {{ background: var(--low-bg); color: var(--low); border: 1px solid var(--low); }}
    .mod-badge {{
      background: var(--surface-2);
      color: var(--accent);
      border: 1px solid var(--border);
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    }}
    .finding-rule {{
      margin: 0;
      font-size: 1rem;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    }}
    .finding-summary {{
      margin: 0 0 12px;
      color: var(--text);
      font-size: 0.94rem;
    }}
    .rec-box {{
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 12px;
    }}
    .rec-header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-size: 0.78rem;
      color: var(--muted);
      font-weight: 600;
      margin-bottom: 6px;
    }}
    .copy-btn {{
      background: var(--surface);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 3px 10px;
      font-size: 0.78rem;
      cursor: pointer;
      font-weight: 600;
    }}
    .copy-btn:hover {{
      border-color: var(--accent);
      color: var(--accent);
    }}
    .rec-code {{
      margin: 0;
      padding: 8px 10px;
      background: var(--code-bg);
      color: #e2e8f0;
      border-radius: 6px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 0.83rem;
      overflow-x: auto;
      white-space: pre-wrap;
    }}
    .rec-note {{
      margin: 8px 0 0;
      font-size: 0.84rem;
      color: var(--muted);
    }}
    .table-wrap {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      overflow-x: auto;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 0.9rem;
    }}
    th, td {{
      padding: 12px 14px;
      text-align: left;
      border-bottom: 1px solid var(--border);
    }}
    th {{
      background: var(--surface-2);
      color: var(--muted);
      font-size: 0.78rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }}
    tr:last-child td {{ border-bottom: none; }}
    td.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
    .teams-grid {{
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 16px;
    }}
    @media (max-width: 860px) {{
      .teams-grid {{ grid-template-columns: 1fr; }}
    }}
    .teams-mockup {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-left: 4px solid #6264a7;
      border-radius: 10px;
      padding: 16px 18px;
    }}
    .teams-channel {{
      font-size: 0.75rem;
      color: var(--muted);
      margin-bottom: 6px;
      font-weight: 600;
    }}
    .teams-title {{
      font-size: 1.05rem;
      font-weight: 700;
      margin: 0 0 2px;
    }}
    .teams-sub {{
      font-size: 0.8rem;
      color: var(--muted);
      margin-bottom: 12px;
    }}
    .teams-facts {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(110px, 1fr));
      gap: 8px;
      padding: 10px 0;
      border-top: 1px solid var(--border);
      border-bottom: 1px solid var(--border);
      margin-bottom: 10px;
    }}
    .teams-fact {{
      display: flex;
      flex-direction: column;
    }}
    .fact-k {{ font-size: 0.75rem; color: var(--muted); }}
    .fact-v {{ font-size: 0.95rem; font-weight: 700; }}
    .teams-item {{
      padding: 8px 0;
      border-bottom: 1px solid var(--border);
    }}
    .teams-item:last-child {{ border-bottom: none; }}
    .teams-item-top {{ display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }}
    .teams-item-title {{ font-size: 0.85rem; font-weight: 600; }}
    .teams-item-sub {{ font-size: 0.8rem; color: var(--muted); margin-top: 2px; }}
    .json-drawer {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 14px 16px;
    }}
    .json-drawer summary {{
      cursor: pointer;
      font-weight: 600;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }}
    .json-pre {{
      margin: 12px 0 0;
      padding: 12px;
      background: var(--code-bg);
      color: #e2e8f0;
      border-radius: 8px;
      max-height: 360px;
      overflow: auto;
      font-size: 0.8rem;
    }}
    .empty-state {{
      padding: 24px;
      text-align: center;
      color: var(--muted);
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
    }}
  </style>
</head>
<body>
  <div class="container">
    <header class="banner">
      <div>
        <h1>YARA-L Rule Health &amp; Governance Engine</h1>
        <p>Automated Git-vs-Tenant Drift Auditing, UDM Field &amp; Noise Telemetry Checks, and Cross-Rule Overlap Detection.</p>
      </div>
      <div class="banner-meta">
        <span class="mode-pill">Mode: {html.escape(report.mode)}</span>
        <span>Generated: {html.escape(report.generated_at)}</span>
      </div>
    </header>

    <section class="kpi-grid" aria-label="Executive KPI Summary">
      <div class="kpi-card">
        <div class="kpi-label">Rules Scanned</div>
        <div class="kpi-value">{report.rules_scanned}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Total Findings</div>
        <div class="kpi-value">{total_findings}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">HIGH Severity</div>
        <div class="kpi-value kpi-high">{counts["HIGH"]}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">MEDIUM Severity</div>
        <div class="kpi-value kpi-medium">{counts["MEDIUM"]}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">LOW Severity</div>
        <div class="kpi-value kpi-low">{counts["LOW"]}</div>
      </div>
    </section>

    <h2 class="section-title">Audit Findings</h2>
    <div class="filter-bar" role="region" aria-label="Findings Filter Controls">
      <button type="button" class="filter-btn active" data-filter-type="all">All</button>
      <button type="button" class="filter-btn" data-filter-type="severity" data-filter-val="HIGH">HIGH</button>
      <button type="button" class="filter-btn" data-filter-type="severity" data-filter-val="MEDIUM">MEDIUM</button>
      <button type="button" class="filter-btn" data-filter-type="module" data-filter-val="drift_auditor">drift_auditor</button>
      <button type="button" class="filter-btn" data-filter-type="module" data-filter-val="field_auditor">field_auditor</button>
      <button type="button" class="filter-btn" data-filter-type="module" data-filter-val="overlap_detector">overlap_detector</button>
      <input type="search" id="ruleSearch" class="search-input" placeholder="Search by rule name..." aria-label="Search findings by rule name" />
    </div>

    <section class="findings-list" id="findingsList">
      {"".join(finding_cards_html)}
    </section>

    <h2 class="section-title">Rule Inventory &amp; Telemetry Overview</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Rule Name</th>
            <th>Event Types</th>
            <th>MITRE ATT&amp;CK</th>
            <th class="num">UDM Fields</th>
            <th>Normalized SHA-256</th>
          </tr>
        </thead>
        <tbody>
          {"".join(rule_rows_html)}
        </tbody>
      </table>
    </div>

    <h2 class="section-title">Microsoft Teams Adaptive Card &amp; Webhook Payload</h2>
    <div class="teams-grid">
      <div class="teams-mockup">
        <div class="teams-channel">SOC Governance Channel &bull; Workflows Webhook Preview</div>
        <div class="teams-title">YARA-L Rule Health &amp; Governance Audit</div>
        <div class="teams-sub">Mode: {html.escape(report.mode)} | Generated: {html.escape(report.generated_at)}</div>
        <div class="teams-facts">{facts_html}</div>
        <div>{"".join(teams_items_html)}</div>
      </div>
      <div class="json-drawer">
        <details open>
          <summary>
            <span>Adaptive Card Webhook JSON (v1.4)</span>
            <button type="button" class="copy-btn" data-copy-target="teamsJsonPayload">Copy Webhook JSON</button>
          </summary>
          <pre class="json-pre" id="teamsJsonPayload">{escaped_json_html}</pre>
        </details>
      </div>
    </div>
  </div>

  <script>
    (function () {{
      var activeType = "all";
      var activeVal = "";
      var buttons = document.querySelectorAll(".filter-btn");
      var searchInput = document.getElementById("ruleSearch");
      var cards = document.querySelectorAll(".finding-card");

      function applyFilters() {{
        var query = (searchInput.value || "").trim().toLowerCase();
        cards.forEach(function (card) {{
          var sev = card.getAttribute("data-severity") || "";
          var mod = card.getAttribute("data-module") || "";
          var rule = card.getAttribute("data-rule") || "";
          var matchesFilter =
            activeType === "all" ||
            (activeType === "severity" && sev === activeVal) ||
            (activeType === "module" && mod === activeVal);
          var matchesSearch = !query || rule.indexOf(query) !== -1;
          card.classList.toggle("hidden", !(matchesFilter && matchesSearch));
        }});
      }}

      buttons.forEach(function (btn) {{
        btn.addEventListener("click", function () {{
          buttons.forEach(function (b) {{ b.classList.remove("active"); }});
          btn.classList.add("active");
          activeType = btn.getAttribute("data-filter-type") || "all";
          activeVal = btn.getAttribute("data-filter-val") || "";
          applyFilters();
        }});
      }});

      searchInput.addEventListener("input", applyFilters);

      document.querySelectorAll(".copy-btn").forEach(function (btn) {{
        btn.addEventListener("click", function (ev) {{
          ev.stopPropagation();
          var targetId = btn.getAttribute("data-copy-target");
          var el = document.getElementById(targetId);
          if (!el) return;
          var text = el.textContent || "";
          if (navigator.clipboard && navigator.clipboard.writeText) {{
            navigator.clipboard.writeText(text).then(function () {{
              var orig = btn.textContent;
              btn.textContent = "Copied!";
              setTimeout(function () {{ btn.textContent = orig; }}, 1400);
            }});
          }}
        }});
      }});
    }})();
  </script>
</body>
</html>
"""
