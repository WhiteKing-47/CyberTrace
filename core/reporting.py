import html
import json
from datetime import datetime
from pathlib import Path


def _esc(value):
    return html.escape(str(value))


def write_html_report(case: dict, reports_dir: str) -> Path:
    out_dir = Path(reports_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{case['case_id']}_report.html"
    generated = datetime.now().astimezone().isoformat()
    targets = case.get("targets", [])
    evidence = case.get("evidence", [])

    target_rows = []
    for target in targets:
        target_rows.append(
            f"<tr><td>{_esc(target.get('target_id'))}</td>"
            f"<td>{_esc(target.get('type'))}</td>"
            f"<td>{_esc(target.get('value'))}</td>"
            f"<td>{len(target.get('reconnaissance', []))}</td>"
            f"<td>{len(target.get('rdap', []))}</td></tr>"
        )
    evidence_rows = []
    for item in evidence:
        evidence_rows.append(
            f"<tr><td>{_esc(item.get('evidence_id'))}</td>"
            f"<td>{_esc(item.get('filename'))}</td>"
            f"<td><code>{_esc(item.get('sha256'))}</code></td>"
            f"<td>{_esc(item.get('integrity_status', 'UNVERIFIED'))}</td></tr>"
        )

    body = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Case {_esc(case['case_id'])}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:1100px;margin:40px auto;padding:0 20px;line-height:1.5}}table{{border-collapse:collapse;width:100%;margin:16px 0 32px}}th,td{{border:1px solid #ddd;padding:8px;text-align:left;vertical-align:top}}th{{background:#f4f4f4}}code{{word-break:break-all}}.meta{{display:grid;grid-template-columns:180px 1fr;gap:6px 16px}}</style></head>
<body><h1>Cyber Investigation Case Report</h1>
<div class="meta"><strong>Case ID</strong><span>{_esc(case['case_id'])}</span><strong>Title</strong><span>{_esc(case.get('title',''))}</span><strong>Investigator</strong><span>{_esc(case.get('investigator',''))}</span><strong>Status</strong><span>{_esc(case.get('status',''))}</span><strong>Created</strong><span>{_esc(case.get('created_at',''))}</span><strong>Report generated</strong><span>{_esc(generated)}</span></div>
<h2>Description</h2><p>{_esc(case.get('description',''))}</p>
<h2>Targets</h2><table><thead><tr><th>ID</th><th>Type</th><th>Value</th><th>Recon runs</th><th>RDAP runs</th></tr></thead><tbody>{''.join(target_rows) or '<tr><td colspan="5">None</td></tr>'}</tbody></table>
<h2>Evidence</h2><table><thead><tr><th>ID</th><th>Filename</th><th>SHA-256</th><th>Integrity</th></tr></thead><tbody>{''.join(evidence_rows) or '<tr><td colspan="4">None</td></tr>'}</tbody></table>
<h2>Raw case data</h2><pre>{_esc(json.dumps(case, indent=2, ensure_ascii=False))}</pre>
</body></html>"""
    path.write_text(body, encoding="utf-8")
    return path
