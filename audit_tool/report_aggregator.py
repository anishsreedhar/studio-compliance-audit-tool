"""Executive HTML Dashboard, CSV Summary & Prometheus Textfile Collector Aggregator."""

from __future__ import annotations

import csv
import html
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .config import PRIORITY_VENDORS, classify_vendor

LogCallback = Callable[[str], None]


def _safe_write_text(target: Path, content: str, log: LogCallback) -> Path:
    """Atomic temp-file write with lock-safe timestamped fallback (prevents SMB/Excel file-in-use crashes)."""
    tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(content, encoding="utf-8")
        os.replace(tmp, target)
        return target
    except OSError:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        fallback = target.with_name(f"{target.stem}_{ts}{target.suffix}")
        fallback.write_text(content, encoding="utf-8")
        log(f"[!] Target file locked ({target.name}); wrote instead to: {fallback.name}")
        return fallback


def aggregate_reports(
    reports_dir: str | Path = "./reports",
    log_cb: LogCallback | None = None,
) -> tuple[Path, Path, Path]:
    """
    Combine all workstation *_audit_report.json files (both directly in reports_dir AND inside
    per-host subfolders reports_dir/<HOSTNAME>/*_audit_report.json) plus storage_compliance_report.json
    into:
      1. compliance_dashboard.html (offline interactive dark-mode executive dashboard)
      2. studio_compliance.prom (Prometheus node_exporter textfile collector)
      3. all_findings_export.csv (flat CSV for ticketing/SIEM/Excel triage)
    """
    log = log_cb or (lambda m: print(m))
    rdir = Path(reports_dir)
    rdir.mkdir(parents=True, exist_ok=True)

    # Recursively discover *_audit_report.json (supports both flat reports/ and per-host reports/<HOST>/)
    # Deduplicate by hostname keeping the newest report if a host exists in multiple places
    latest_by_host: dict[str, tuple[str, dict[str, Any]]] = {}
    for ep_path in sorted(rdir.rglob("*_audit_report.json")):
        try:
            data = json.loads(ep_path.read_text(encoding="utf-8-sig"))
        except Exception as exc:
            log(f"[!] Skipping unreadable report {ep_path}: {exc}")
            continue
        host = str(data.get("hostname") or ep_path.stem).upper()
        ts = str(data.get("scan_timestamp", ""))
        prev = latest_by_host.get(host)
        if prev is None or ts >= prev[0]:
            latest_by_host[host] = (ts, data)

    endpoints: list[dict[str, Any]] = [item[1] for _, item in sorted(latest_by_host.items())]
    tot_crit = tot_high = tot_med = tot_tamper = 0
    for data in endpoints:
        summ = data.get("summary", {})
        tot_crit += int(summ.get("critical", 0))
        tot_high += int(summ.get("high", 0))
        tot_med += int(summ.get("medium", 0))
        tot_tamper += int(summ.get("anti_forensic_flags", 0))

    storage_report: dict[str, Any] = {}
    storage_file = rdir / "storage_compliance_report.json"
    if storage_file.exists():
        try:
            storage_report = json.loads(storage_file.read_text(encoding="utf-8-sig"))
        except Exception as exc:
            log(f"[!] Could not parse {storage_file}: {exc}")

    storage_violations = storage_report.get("violations", [])
    peak_conc = storage_report.get("peak_hourly_save_concurrency", {})

    # 1. Prometheus metrics (.prom)
    prom_lines = [
        "# HELP studio_compliance_endpoints_scanned Total workstations scanned",
        "# TYPE studio_compliance_endpoints_scanned gauge",
        f"studio_compliance_endpoints_scanned {len(endpoints)}",
        "# HELP studio_compliance_findings_total Total endpoint findings by severity",
        "# TYPE studio_compliance_findings_total gauge",
        f'studio_compliance_findings_total{{severity="critical"}} {tot_crit}',
        f'studio_compliance_findings_total{{severity="high"}} {tot_high}',
        f'studio_compliance_findings_total{{severity="medium"}} {tot_med}',
        "# HELP studio_compliance_anti_forensic_flags Total anti-forensic tampering/reformat flags",
        "# TYPE studio_compliance_anti_forensic_flags gauge",
        f"studio_compliance_anti_forensic_flags {tot_tamper}",
        "# HELP studio_compliance_storage_violations Total non-commercial/educational scene files detected",
        "# TYPE studio_compliance_storage_violations gauge",
        f"studio_compliance_storage_violations {len(storage_violations)}",
    ]
    if peak_conc:
        prom_lines.append("# HELP studio_compliance_peak_hourly_saves Peak scene file saves per hour by DCC")
        prom_lines.append("# TYPE studio_compliance_peak_hourly_saves gauge")
        for dcc, info in peak_conc.items():
            saves = info.get("saves_in_peak_hour", info.get("saves_in_hour", 0))
            prom_lines.append(f'studio_compliance_peak_hourly_saves{{dcc="{dcc}"}} {saves}')

    prom_path = rdir / "studio_compliance.prom"

    # 2. Combined CSV Export (with Priority Vendor tagging)
    csv_rows: list[dict[str, str]] = []
    vendor_totals: dict[str, int] = {v: 0 for v in (*PRIORITY_VENDORS, "Other")}

    for ep in endpoints:
        host = ep.get("hostname", "")
        user = ep.get("logged_in_user", "")
        for f in ep.get("findings", []):
            v = f.get("vendor")
            is_prio = f.get("priority_vendor")
            if not v:
                v, is_prio = classify_vendor(
                    f"{f.get('indicator', '')} {f.get('detail', '')} {f.get('evidence_path', '')}"
                )
            vendor_totals[v] = vendor_totals.get(v, 0) + 1
            csv_rows.append(
                {
                    "source": host,
                    "user": user,
                    "vendor": v,
                    "priority_vendor": "YES" if is_prio else "NO",
                    "severity": f.get("severity", ""),
                    "category": f.get("category", ""),
                    "indicator": f.get("indicator", ""),
                    "detail": f.get("detail", ""),
                    "evidence_path": f.get("evidence_path", ""),
                }
            )
    for sv in storage_violations:
        v, is_prio = classify_vendor(f"{sv.get('code', '')} {sv.get('detail', '')} {sv.get('file_path', '')}")
        vendor_totals[v] = vendor_totals.get(v, 0) + 1
        csv_rows.append(
            {
                "source": "CENTRAL_STORAGE",
                "user": "",
                "vendor": v,
                "priority_vendor": "YES" if is_prio else "NO",
                "severity": sv.get("severity", ""),
                "category": "STORAGE_METADATA",
                "indicator": sv.get("code", ""),
                "detail": sv.get("detail", ""),
                "evidence_path": sv.get("file_path", ""),
            }
        )

    # Append priority vendor Prometheus gauges
    tot_uninst = sum(int(ep.get("summary", {}).get("uninstalled_priority_versions", 0)) for ep in endpoints)
    prom_lines.append("# HELP studio_compliance_uninstalled_priority_software Uninstalled historical priority DCC versions detected")
    prom_lines.append("# TYPE studio_compliance_uninstalled_priority_software gauge")
    prom_lines.append(f"studio_compliance_uninstalled_priority_software {tot_uninst}")
    prom_lines.append("# HELP studio_compliance_priority_vendor_findings Total findings by priority vendor")
    prom_lines.append("# TYPE studio_compliance_priority_vendor_findings gauge")
    for pv in PRIORITY_VENDORS:
        prom_lines.append(f'studio_compliance_priority_vendor_findings{{vendor="{pv}"}} {vendor_totals.get(pv, 0)}')
    prom_path = _safe_write_text(rdir / "studio_compliance.prom", "\n".join(prom_lines) + "\n", log)

    import io
    csv_buf = io.StringIO()
    writer = csv.DictWriter(
        csv_buf,
        fieldnames=["source", "user", "vendor", "priority_vendor", "severity", "category", "indicator", "detail", "evidence_path"],
        lineterminator="\n",
    )
    writer.writeheader()
    writer.writerows(csv_rows)
    csv_path = _safe_write_text(rdir / "all_findings_export.csv", csv_buf.getvalue(), log)

    # 3. Build Executive HTML Dashboard (100% offline, interactive filtering)
    def _sev_color(sev: str) -> str:
        return {"CRITICAL": "#dc2626", "HIGH": "#d97706", "MEDIUM": "#2563eb"}.get(sev, "#475569")

    def _status_color(st: str) -> str:
        return {
            "CRITICAL_VIOLATION": "#dc2626",
            "HIGH_RISK": "#d97706",
            "REVIEW_REQUIRED": "#2563eb",
            "COMPLIANT": "#16a34a",
        }.get(st, "#475569")

    host_rows = []
    for ep in endpoints:
        st = ep.get("overall_status", "UNKNOWN")
        summ = ep.get("summary", {})
        age = ep.get("os_install_age_days")
        age_txt = f"{age}d" if age is not None else "N/A"
        admin_txt = "Admin" if ep.get("is_admin") else "Standard (Limited)"
        host_rows.append(
            f"""
            <tr>
              <td><strong>{html.escape(ep.get('hostname', ''))}</strong><br><small style="color:#94a3b8;">{html.escape(ep.get('os_version', ''))}</small></td>
              <td>{html.escape(ep.get('logged_in_user', ''))}<br><small style="color:#94a3b8;">{admin_txt}</small></td>
              <td>{html.escape(str(ep.get('os_install_date_utc', ''))[:10] or 'N/A')} <small style="color:#94a3b8;">({age_txt})</small></td>
              <td><span class="badge" style="background:{_status_color(st)};">{html.escape(st)}</span></td>
              <td style="color:#f87171;font-weight:700;">{summ.get('critical', 0)}</td>
              <td style="color:#fbbf24;font-weight:700;">{summ.get('high', 0)}</td>
              <td style="color:#60a5fa;font-weight:700;">{summ.get('medium', 0)}</td>
              <td style="color:#f472b6;font-weight:700;">{summ.get('anti_forensic_flags', 0)}</td>
            </tr>
            """
        )

    sw_history_rows = []
    for ep in endpoints:
        host = ep.get("hostname", "")
        for sw in ep.get("software_history", []):
            st = sw.get("status", "")
            st_bg = "#16a34a" if st == "INSTALLED" else ("#dc2626" if sw.get("execution_proven") else "#d97706")
            st_lbl = "INSTALLED" if st == "INSTALLED" else ("UNINSTALLED (EXECUTED)" if sw.get("execution_proven") else "UNINSTALLED (RESIDUE)")
            vend = sw.get("vendor", "Other")
            v_color = {"Foundry": "#eab308", "SideFX": "#f97316", "Adobe": "#ef4444", "Autodesk": "#06b6d4"}.get(vend, "#475569")
            srcs = ", ".join(sw.get("sources", []))
            ev = sw.get("evidence_paths", [""])[0] if sw.get("evidence_paths") else ""
            sw_history_rows.append(
                f"""
                <tr>
                  <td><strong>{html.escape(host)}</strong></td>
                  <td><span class="badge" style="background:{v_color};color:#020617;">{html.escape(vend)}</span></td>
                  <td><strong>{html.escape(sw.get('product', ''))} {html.escape(sw.get('version', ''))}</strong></td>
                  <td><span class="badge" style="background:{st_bg};">{st_lbl}</span></td>
                  <td>{html.escape(srcs)}<br><small style="color:#94a3b8;">{html.escape(sw.get('last_seen_utc', ''))}</small></td>
                  <td><code>{html.escape(ev)}</code></td>
                </tr>
                """
            )

    conc_rows = []
    for dcc, info in peak_conc.items():
        seats = info.get("licensed_seats")
        seats_str = str(seats) if seats is not None else "Not configured"
        p_hr = info.get("saves_in_peak_hour", info.get("saves_in_hour", 0))
        p_10 = info.get("saves_in_peak_10min", "-")
        conc_rows.append(
            f"""
            <tr>
              <td><strong>{html.escape(dcc)}</strong></td>
              <td>{info.get('total_files', '-')}</td>
              <td>{p_hr} <small style="color:#94a3b8;">({html.escape(str(info.get('peak_hour_utc', '')))})</small></td>
              <td>{p_10} <small style="color:#94a3b8;">({html.escape(str(info.get('peak_10min_utc', '')))})</small></td>
              <td>{html.escape(seats_str)}</td>
            </tr>
            """
        )

    finding_rows = []
    for row in csv_rows:
        sev = row["severity"]
        vend = row["vendor"]
        prio = row["priority_vendor"]
        v_color = {"Foundry": "#eab308", "SideFX": "#f97316", "Adobe": "#ef4444", "Autodesk": "#06b6d4"}.get(vend, "#475569")
        finding_rows.append(
            f"""
            <tr class="finding-row" data-sev="{html.escape(sev)}" data-cat="{html.escape(row['category'])}" data-vendor="{html.escape(vend)}" data-prio="{html.escape(prio)}">
              <td><strong>{html.escape(row['source'])}</strong><br><small style="color:#94a3b8;">{html.escape(row['user'])}</small></td>
              <td><span class="badge" style="background:{v_color};color:#020617;">{html.escape(vend)}</span></td>
              <td><span class="badge" style="background:{_sev_color(sev)};">{html.escape(sev)}</span></td>
              <td><code>{html.escape(row['category'])}</code></td>
              <td>{html.escape(row['indicator'])}</td>
              <td>{html.escape(row['detail'])}<br><code>{html.escape(row['evidence_path'])}</code></td>
            </tr>
            """
        )

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Studio Software Compliance Audit Dashboard (v{__version__})</title>
<style>
  :root {{ --bg: #0f172a; --panel: #1e293b; --border: #334155; --text: #e2e8f0; --muted: #94a3b8; }}
  * {{ box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 24px; line-height: 1.45; }}
  h1 {{ margin: 0 0 6px 0; color: #f8fafc; font-size: 24px; }}
  h2 {{ margin: 28px 0 12px 0; color: #f1f5f9; font-size: 16px; text-transform: uppercase; letter-spacing: 0.05em; }}
  .banner {{ background: #1e1b4b; border: 1px solid #4338ca; border-left: 4px solid #818cf8; padding: 12px 16px; border-radius: 6px; margin: 14px 0 22px 0; font-size: 13px; color: #e0e7ff; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 14px; margin-bottom: 22px; }}
  .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 14px 18px; }}
  .card .lbl {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }}
  .card .num {{ font-size: 28px; font-weight: 700; margin-top: 6px; }}
  .controls {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 12px; align-items: center; }}
  input, select {{ background: var(--panel); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 8px 12px; font-size: 13px; }}
  input {{ min-width: 280px; }}
  table {{ width: 100%; border-collapse: collapse; background: var(--panel); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; margin-bottom: 18px; }}
  th, td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid var(--border); font-size: 13px; vertical-align: top; }}
  th {{ background: #020617; color: var(--muted); text-transform: uppercase; font-size: 11px; letter-spacing: 0.05em; }}
  tr:hover td {{ background: rgba(255,255,255,0.02); }}
  code {{ color: #38bdf8; word-break: break-all; font-size: 12px; }}
  .badge {{ color: #fff; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; display: inline-block; }}
</style>
</head>
<body>
  <h1>Studio Software Compliance &amp; Anti-Piracy Audit Dashboard</h1>
  <div style="color:#94a3b8;font-size:13px;">
    Generated: <strong>{now_utc}</strong> &nbsp;|&nbsp; Tool: <strong>StudioSAM v{__version__}</strong> &nbsp;|&nbsp; Operational Mode: <strong style="color:#4ade80;">STRICTLY READ-ONLY</strong>
  </div>
  <div class="banner">
    <strong>Governance &amp; Audit-Freeze Notice:</strong> Never delete Prefetch files, Amcache, $UsnJrnl, or Event Logs after receiving a formal vendor or BSA audit notice. During routine internal sweeps prior to any notice, quarantine flagged hosts from production VLANs, preserve JSON evidence, and perform a clean PXE/MDT golden re-image.
  </div>

  <div class="cards">
    <div class="card"><div class="lbl">Workstations</div><div class="num">{len(endpoints)}</div></div>
    <div class="card"><div class="lbl">Critical</div><div class="num" style="color:#f87171;">{tot_crit}</div></div>
    <div class="card"><div class="lbl">High Risk</div><div class="num" style="color:#fbbf24;">{tot_high}</div></div>
    <div class="card"><div class="lbl">Anti-Forensic Flags</div><div class="num" style="color:#f472b6;">{tot_tamper}</div></div>
    <div class="card"><div class="lbl">Foundry (Nuke)</div><div class="num" style="color:#facc15;">{vendor_totals.get('Foundry', 0)}</div></div>
    <div class="card"><div class="lbl">SideFX (Houdini)</div><div class="num" style="color:#fb923c;">{vendor_totals.get('SideFX', 0)}</div></div>
    <div class="card"><div class="lbl">Adobe</div><div class="num" style="color:#f87171;">{vendor_totals.get('Adobe', 0)}</div></div>
    <div class="card"><div class="lbl">Autodesk</div><div class="num" style="color:#22d3ee;">{vendor_totals.get('Autodesk', 0)}</div></div>
  </div>

  <h2>Workstation Summary</h2>
  <table>
    <thead>
      <tr><th>Host / OS</th><th>User / Privilege</th><th>OS Install Date</th><th>Status</th><th>Crit</th><th>High</th><th>Med</th><th>Tamper</th></tr>
    </thead>
    <tbody>
      {"".join(host_rows) if host_rows else '<tr><td colspan="8" style="text-align:center;color:#94a3b8;">No workstation endpoint reports (*_audit_report.json) found in this directory.</td></tr>'}
    </tbody>
  </table>

  {"<h2>Priority Software Version History (Installed vs Previously Installed / Uninstalled)</h2><table><thead><tr><th>Host</th><th>Vendor</th><th>Product &amp; Version</th><th>Status</th><th>Forensic Sources / Last Seen</th><th>Evidence Path</th></tr></thead><tbody>" + "".join(sw_history_rows) + "</tbody></table>" if sw_history_rows else ""}

  {"<h2>Central Storage Save Concurrency &amp; Seat Reconciliation</h2><table><thead><tr><th>DCC Family</th><th>Files Scanned</th><th>Peak Hourly Saves</th><th>Peak 10-Min Saves</th><th>Licensed Seats</th></tr></thead><tbody>" + "".join(conc_rows) + "</tbody></table>" if conc_rows else ""}

  <h2>Detailed Findings ({len(csv_rows)})</h2>
  <div class="controls">
    <input type="text" id="searchBox" placeholder="Filter by host, path, indicator, category..." oninput="filterTable()">
    <select id="vendorFilter" onchange="filterTable()">
      <option value="">All Vendors</option>
      <option value="PRIORITY_ONLY">Priority Only (Foundry / Houdini / Adobe / Autodesk)</option>
      <option value="Foundry">Foundry (Nuke / Mari / Katana)</option>
      <option value="SideFX">SideFX (Houdini)</option>
      <option value="Adobe">Adobe (PS / AE / Premiere / Substance)</option>
      <option value="Autodesk">Autodesk (Maya / 3dsMax / Arnold)</option>
      <option value="Other">Other / General</option>
    </select>
    <select id="sevFilter" onchange="filterTable()">
      <option value="">All Severities</option>
      <option value="CRITICAL">CRITICAL</option>
      <option value="HIGH">HIGH</option>
      <option value="MEDIUM">MEDIUM</option>
    </select>
    <span id="visibleCount" style="color:#94a3b8;font-size:12px;"></span>
  </div>
  <table id="findingsTable">
    <thead>
      <tr><th>Host / Source</th><th>Vendor</th><th>Severity</th><th>Category</th><th>Indicator</th><th>Detail &amp; Evidence Path</th></tr>
    </thead>
    <tbody>
      {"".join(finding_rows) if finding_rows else '<tr><td colspan="6" style="text-align:center;color:#4ade80;">Zero compliance violations detected across scanned endpoints and storage.</td></tr>'}
    </tbody>
  </table>

  <script>
    function filterTable() {{
      const q = document.getElementById('searchBox').value.toLowerCase();
      const sev = document.getElementById('sevFilter').value;
      const vend = document.getElementById('vendorFilter').value;
      const rows = document.querySelectorAll('.finding-row');
      let shown = 0;
      rows.forEach(r => {{
        const matchSev = !sev || r.dataset.sev === sev;
        const matchVend = !vend || (vend === 'PRIORITY_ONLY' ? r.dataset.prio === 'YES' : r.dataset.vendor === vend);
        const matchTxt = !q || r.innerText.toLowerCase().includes(q);
        const vis = matchSev && matchVend && matchTxt;
        r.style.display = vis ? '' : 'none';
        if (vis) shown++;
      }});
      document.getElementById('visibleCount').textContent = rows.length ? `Showing ${{shown}} of ${{rows.length}} findings` : '';
    }}
    filterTable();
  </script>
</body>
</html>
"""

    html_path = _safe_write_text(rdir / "compliance_dashboard.html", html_doc, log)
    log(f"[+] Executive HTML Dashboard: {html_path}")
    log(f"[+] Prometheus Metrics File : {prom_path}")
    log(f"[+] Flat CSV Export         : {csv_path}")
    return html_path, prom_path, csv_path
