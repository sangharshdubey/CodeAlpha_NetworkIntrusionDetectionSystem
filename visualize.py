"""
Generate Matplotlib security charts and an interactive HTML SOC dashboard
for the CodeAlpha Task 4 Network Intrusion Detection System.
"""

from __future__ import annotations

import html
import json
from collections import Counter
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from responder import AlertEvent


def generate_png_dashboard(alerts: list[AlertEvent], out_path: Path) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.style.use("dark_background")
    fig, axes = plt.subplots(2, 2, figsize=(13, 8), facecolor="#0f172a")
    fig.suptitle(
        "CodeAlpha NIDS — Intrusion Detection & Threat Analytics Dashboard",
        fontsize=15,
        fontweight="bold",
        color="#38bdf8",
        y=0.98,
    )

    for ax in axes.flat:
        ax.set_facecolor("#1e293b")
        ax.grid(color="#334155", linestyle="--", linewidth=0.5, alpha=0.6)

    # Panel 1: Severity breakdown
    sev_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    sev_colors = ["#ef4444", "#f97316", "#eab308", "#38bdf8"]
    sev_counts = Counter(a.severity for a in alerts)
    axes[0, 0].bar(sev_order, [sev_counts.get(s, 0) for s in sev_order], color=sev_colors)
    axes[0, 0].set_title("Alerts by Severity", color="#e2e8f0", fontweight="bold")
    axes[0, 0].set_ylabel("Alert Count")

    # Panel 2: Attack Categories
    cat_counts = Counter(a.classtype for a in alerts).most_common(6)
    if cat_counts:
        labels, values = zip(*reversed(cat_counts))
        axes[0, 1].barh(labels, values, color="#38bdf8")
    axes[0, 1].set_title("Top Attack Classifications", color="#e2e8f0", fontweight="bold")
    axes[0, 1].set_xlabel("Alerts")

    # Panel 3: Top Attacker Source IPs
    src_counts = Counter(a.src_ip for a in alerts if a.src_ip).most_common(6)
    if src_counts:
        ips, hits = zip(*reversed(src_counts))
        axes[1, 0].barh(ips, hits, color="#f43f5e")
    axes[1, 0].set_title("Top Threat Source IPs", color="#e2e8f0", fontweight="bold")
    axes[1, 0].set_xlabel("Triggered Alerts")

    # Panel 4: Detection Mode Split
    mode_counts = Counter(a.detection_mode for a in alerts)
    if mode_counts:
        axes[1, 1].pie(
            mode_counts.values(),
            labels=mode_counts.keys(),
            autopct="%1.0f%%",
            colors=["#22d3ee", "#a855f7", "#4ade80"][: len(mode_counts)],
            textprops={"color": "#e2e8f0"},
        )
    axes[1, 1].set_title("Detection Engine Breakdown", color="#e2e8f0", fontweight="bold")

    plt.tight_layout(rect=[0, 0.02, 1, 0.94])
    fig.savefig(out_path, dpi=140, facecolor=fig.get_facecolor())
    plt.close(fig)


def generate_html_dashboard(
    alerts: list[AlertEvent],
    blocked_ips: dict[str, dict],
    packets_inspected: int,
    rules_loaded: int,
    out_path: Path,
) -> None:
    sev_counts = Counter(a.severity for a in alerts)
    alerts_json = json.dumps([asdict(a) for a in alerts])
    blocked_rows = []
    for ip, info in blocked_ips.items():
        blocked_rows.append(
            f"<tr>"
            f"<td><code>{html.escape(ip)}</code></td>"
            f"<td><span class='badge sev-{html.escape(info['severity'])}'>{html.escape(info['severity'])}</span></td>"
            f"<td>{html.escape(info['reason'])}</td>"
            f"<td><span class='pill'>{html.escape(info['mode'])}</span></td>"
            f"<td><code>{html.escape(info['command'])}</code></td>"
            f"</tr>"
        )

    blocked_html = (
        "".join(blocked_rows)
        if blocked_rows
        else "<tr><td colspan='5' style='color:#94a3b8'>No IPs blocked in this run.</td></tr>"
    )

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>CodeAlpha NIDS — SOC Dashboard</title>
<style>
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 28px; }}
  .wrap {{ max-width: 1280px; margin: 0 auto; }}
  header {{ display: flex; justify-content: space-between; align-items: end; margin-bottom: 24px; border-bottom: 1px solid #1e293b; padding-bottom: 14px; }}
  h1 {{ margin: 0; color: #38bdf8; font-size: 24px; }}
  .sub {{ color: #94a3b8; font-size: 13px; margin-top: 4px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 14px; margin-bottom: 24px; }}
  .kpi {{ background: #131c31; border: 1px solid #1e293b; border-radius: 12px; padding: 16px; }}
  .kpi .lbl {{ font-size: 11px; color: #94a3b8; text-transform: uppercase; letter-spacing: .06em; }}
  .kpi .num {{ font-size: 30px; font-weight: 700; margin-top: 6px; }}
  .crit {{ color: #f87171; }} .high {{ color: #fb923c; }} .blue {{ color: #38bdf8; }} .green {{ color: #4ade80; }}
  .panel {{ background: #131c31; border: 1px solid #1e293b; border-radius: 12px; padding: 18px; margin-bottom: 22px; }}
  .panel img {{ width: 100%; border-radius: 8px; display: block; }}
  .controls {{ display: flex; gap: 10px; margin-bottom: 12px; }}
  input, select {{ background: #0b1120; color: #e2e8f0; border: 1px solid #334155; padding: 8px 12px; border-radius: 8px; font-size: 13px; }}
  input {{ flex: 1; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid #1e293b; vertical-align: top; }}
  th {{ color: #38bdf8; background: #0f172a; }}
  code {{ background: #0b1120; padding: 2px 6px; border-radius: 4px; font-size: 12px; color: #cbd5e1; }}
  .badge {{ padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; color: #fff; }}
  .sev-CRITICAL {{ background: #dc2626; }} .sev-HIGH {{ background: #ea580c; }}
  .sev-MEDIUM {{ background: #ca8a04; }} .sev-LOW {{ background: #0284c7; }}
  .pill {{ background: #1e293b; border: 1px solid #334155; padding: 2px 8px; border-radius: 6px; font-size: 11px; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>CodeAlpha NIDS — Security Operations Dashboard</h1>
      <div class="sub">Intern: Sangharsh Sandesh Dubey (CA/DF1/572068) &bull; Task 4: Network Intrusion Detection System &bull; Rules Loaded: {rules_loaded}</div>
    </div>
    <div class="sub">Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</div>
  </header>

  <div class="kpis">
    <div class="kpi"><div class="lbl">Packets Inspected</div><div class="num blue">{packets_inspected}</div></div>
    <div class="kpi"><div class="lbl">Total Alerts</div><div class="num">{len(alerts)}</div></div>
    <div class="kpi"><div class="lbl">Critical Alerts</div><div class="num crit">{sev_counts['CRITICAL']}</div></div>
    <div class="kpi"><div class="lbl">High Alerts</div><div class="num high">{sev_counts['HIGH']}</div></div>
    <div class="kpi"><div class="lbl">IPs Blocked</div><div class="num green">{len(blocked_ips)}</div></div>
  </div>

  <div class="panel">
    <h2 style="margin-top:0;font-size:16px;color:#e2e8f0">Threat Analytics Overview</h2>
    <img src="ids_dashboard.png" alt="NIDS Analytics Charts">
  </div>

  <div class="panel">
    <h2 style="margin-top:0;font-size:16px;color:#e2e8f0">Automated Response — Blocked IPs &amp; Firewall Actions</h2>
    <table>
      <thead><tr><th>Source IP</th><th>Severity</th><th>Trigger Reason</th><th>Mode</th><th>Firewall Command</th></tr></thead>
      <tbody>{blocked_html}</tbody>
    </table>
  </div>

  <div class="panel">
    <h2 style="margin-top:0;font-size:16px;color:#e2e8f0">Intrusion Alert Feed</h2>
    <div class="controls">
      <input id="search" type="text" placeholder="Filter by IP, SID, rule message, or class...">
      <select id="sevFilter">
        <option value="">All Severities</option>
        <option value="CRITICAL">CRITICAL</option>
        <option value="HIGH">HIGH</option>
        <option value="MEDIUM">MEDIUM</option>
        <option value="LOW">LOW</option>
      </select>
    </div>
    <table>
      <thead><tr><th>Time</th><th>SID</th><th>Severity</th><th>Mode</th><th>Source &rarr; Dest</th><th>Message</th><th>Response</th></tr></thead>
      <tbody id="alertBody"></tbody>
    </table>
  </div>
</div>

<script>
const ALERTS = {alerts_json};
const body = document.getElementById('alertBody');
const search = document.getElementById('search');
const sevFilter = document.getElementById('sevFilter');

function esc(s) {{
  return String(s ?? '').replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
}}

function render() {{
  const q = search.value.trim().toLowerCase();
  const sev = sevFilter.value;
  const filtered = ALERTS.filter(a => {{
    if (sev && a.severity !== sev) return false;
    if (!q) return true;
    const hay = `${{a.sid}} ${{a.src_ip}} ${{a.dst_ip}} ${{a.message}} ${{a.classtype}} ${{a.protocol}}`.toLowerCase();
    return hay.includes(q);
  }});
  body.innerHTML = filtered.map(a => `
    <tr>
      <td><code>${{esc(a.timestamp.slice(11, 19))}}</code></td>
      <td><code>${{esc(a.sid)}}</code></td>
      <td><span class="badge sev-${{esc(a.severity)}}">${{esc(a.severity)}}</span></td>
      <td><span class="pill">${{esc(a.detection_mode)}}</span></td>
      <td><code>${{esc(a.src_ip)}}</code> &rarr; <code>${{esc(a.dst_ip)}}</code></td>
      <td>${{esc(a.message)}}</td>
      <td><code>${{esc(a.action_taken)}}</code></td>
    </tr>`).join('') || '<tr><td colspan="7" style="color:#94a3b8">No matching alerts.</td></tr>';
}}

search.addEventListener('input', render);
sevFilter.addEventListener('change', render);
render();
</script>
</body>
</html>
"""
    out_path.write_text(page, encoding="utf-8")


def generate_dashboard_assets(
    alerts: list[AlertEvent],
    blocked_ips: dict[str, dict],
    packets_inspected: int,
    rules_loaded: int,
    reports_dir: Path,
) -> tuple[Path, Path]:
    reports_dir.mkdir(parents=True, exist_ok=True)
    png_path = reports_dir / "ids_dashboard.png"
    html_path = reports_dir / "ids_dashboard.html"
    generate_png_dashboard(alerts, png_path)
    generate_html_dashboard(alerts, blocked_ips, packets_inspected, rules_loaded, html_path)
    return png_path, html_path
