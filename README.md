# yaral-health-engine

Offline-first governance and health auditing engine for YARA-L 2.0 detection rules.

## Capabilities
- **Git-vs-Tenant Drift (`core/drift_auditor.py`)**: Compares normalized SHA-256 hashes (ignoring comments/whitespace), verifies live/alerting/compilation state, and flags high-volume rules missing required `meta:` tuning documentation.
- **UDM Field & Noise Auditing (`core/field_auditor.py`)**: Detects sparse/dead UDM fields exceeding `max_null_rate` and noisy dominant values exceeding `noisy_value_threshold` with copyable YARA-L exclusion snippets.
- **Cross-Rule Overlap Detection (`core/overlap_detector.py`)**: Computes pairwise Jaccard similarity across `metadata.event_type`, UDM field paths, and MITRE ATT&CK IDs.
- **Outputs**: Markdown report (`--out-md`), Microsoft Teams Adaptive Card v1.4 JSON (`--out-teams-json`, `--teams-envelope`), and self-contained interactive HTML dashboard (`--out-html`).

## Setup
```bash
pip install -r requirements.txt
pytest -q
```

## CLI Usage
```bash
python main.py \
  --rules-dir fixtures/rules \
  --mock \
  --fixtures-dir fixtures/mock_tenant \
  --mode full \
  --out-md sample_report.md \
  --out-teams-json sample_card.json \
  --out-html docs/index.html \
  --teams-envelope
```

Use `--live` (with credentials configured from `.env.example` in `.env`) once you wire `SecOpsClient.fetch_live_data()` to your SecOps REST endpoint.

## Power Automate Teams Webhook Mapping
1. Create a Power Automate flow with trigger **When a Teams webhook request is received** (or HTTP request trigger) followed by **Post card in a chat or channel**.
2. Pass `--teams-envelope` when running `main.py` so `sample_card.json` is wrapped in:
   ```json
   {
     "type": "message",
     "attachments": [
       {
         "contentType": "application/vnd.microsoft.card.adaptive",
         "contentUrl": null,
         "content": { "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": [] }
       }
     ]
   }
   ```
3. POST `sample_card.json` directly to your Power Automate / Teams Workflows webhook URL.

## Live GitHub Pages Dashboard
The workflow in `.github/workflows/ci-and-pages.yml` runs `pytest`, executes the audit, appends `sample_report.md` to the GitHub Actions run summary, and publishes `docs/index.html` to GitHub Pages.
1. Push this repository to GitHub with `main` as the default branch.
2. In GitHub, open **Settings > Pages** and set **Source** to **GitHub Actions**.
3. Preview the generated dashboard locally at any time by opening `docs/index.html` in a browser after running `main.py --out-html docs/index.html`.

https://bharathcseiot.github.io/yaral-health-engine/
