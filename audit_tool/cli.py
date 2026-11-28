"""Hybrid CLI Entrypoint for StudioSAM v2.0 (Headless GPO/PDQ/Deadline + GUI Launch)."""

from __future__ import annotations

import argparse
import sys
import webbrowser
from pathlib import Path

from . import __version__
from .config import get_default_output_dir, get_default_per_host_subdir, get_default_priority_only
from .endpoint_audit import EndpointAuditor
from .fleet_audit import run_fleet_audit
from .manifest import generate_golden_manifest
from .report_aggregator import aggregate_reports
from .storage_audit import parse_licensed_seats, run_storage_audit
from .win_utils import hide_console_if_standalone


def build_parser() -> argparse.ArgumentParser:
    default_out = get_default_output_dir(for_gui=False)
    default_per_host = get_default_per_host_subdir()
    default_priority = get_default_priority_only()
    per_host_state = "ON" if default_per_host else "OFF"
    priority_state = "ON" if default_priority else "OFF"
    parser = argparse.ArgumentParser(
        prog="StudioComplianceAudit",
        description=(
            f"Studio Software Compliance & Anti-Piracy Audit Tool (StudioSAM v{__version__}) — "
            "Strictly READ-ONLY. Run with no arguments to open the interactive GUI."
        ),
    )
    parser.add_argument("--version", action="version", version=f"StudioSAM {__version__}")

    sub = parser.add_subparsers(dest="command", help="Audit mode (omit to launch GUI)")

    # 1. gui
    sub.add_parser("gui", help="Launch the interactive desktop GUI")

    # 2. endpoint
    p_ep = sub.add_parser("endpoint", help="Run read-only Windows endpoint & anti-forensic audit")
    p_ep.add_argument("--output-dir", default=default_out, help=f"Directory for JSON report output (default: {default_out})")
    p_ep.add_argument("--manifest", default="./golden_manifest.json", help="Path to golden_manifest.json")
    p_ep.add_argument("--no-deep-scan", action="store_true", help="Skip recursive secondary/user drive sweep")
    p_ep.add_argument("--skip-event-logs", action="store_true", help="Skip Windows Event Log queries")
    p_ep.add_argument(
        "--priority-only",
        action=argparse.BooleanOptionalAction,
        default=default_priority,
        help=f"Report only Foundry, SideFX Houdini, Adobe, Autodesk & anti-forensic flags (default: {priority_state})",
    )
    p_ep.add_argument(
        "--per-host-subdir",
        action=argparse.BooleanOptionalAction,
        default=default_per_host,
        help=f"Save reports into <output-dir>\\<HOSTNAME>\\ for collision-free multi-PC fleet runs (default: {per_host_state})",
    )
    p_ep.add_argument("--reformat-days", type=int, default=7, help="Flag OS installs newer than N days")
    p_ep.add_argument("--workers", type=int, default=None, help="Parallel worker threads (default: auto 8-16)")
    p_ep.add_argument("--exclude", action="append", default=[], help="Additional folder path to exclude (repeatable)")
    p_ep.add_argument("--fail-on-findings", action="store_true", help="Exit with code 2 if CRITICAL/HIGH findings exist")

    # 3. manifest
    p_mf = sub.add_parser("manifest", help="Generate golden_manifest.json SHA-256 baseline from clean machine")
    p_mf.add_argument("--manifest", default="./golden_manifest.json", help="Output path for golden_manifest.json")
    p_mf.add_argument("--roots", nargs="*", help="Override Program Files search roots")
    p_mf.add_argument("--workers", type=int, default=None, help="Parallel hashing threads (default: auto)")
    p_mf.add_argument("--append", action="store_true", help="Merge new hashes into existing manifest allowed_sha256 list")

    # 4. storage
    p_st = sub.add_parser("storage", help="Scan central/local storage for non-commercial scenes & concurrency")
    p_st.add_argument("--roots", nargs="+", required=True, help="One or more production storage paths to scan")
    p_st.add_argument("--output-dir", default=default_out, help=f"Directory for JSON and CSV outputs (default: {default_out})")
    p_st.add_argument("--workers", type=int, default=8, help="Parallel worker threads")
    p_st.add_argument("--scan-exr", action="store_true", help="Also scan OpenEXR headers for Nuke NC attributes")
    p_st.add_argument("--seats", default="", help="Licensed floating seats map, e.g. 'Nuke=15,Maya=20,Houdini=10'")
    p_st.add_argument("--fail-on-findings", action="store_true", help="Exit with code 2 if violations are found")

    # 5. aggregate
    p_ag = sub.add_parser("aggregate", help="Generate executive HTML dashboard, CSV, and Prometheus .prom")
    p_ag.add_argument("--reports-dir", default=default_out, help=f"Directory containing JSON reports (default: {default_out})")
    p_ag.add_argument("--open-browser", action="store_true", help="Open generated HTML dashboard in default browser")

    # 6. full (single-command local audit + optional storage + HTML dashboard)
    p_full = sub.add_parser("full", help="Run endpoint audit, optional storage scan, and build HTML dashboard")
    p_full.add_argument("--output-dir", default=default_out, help=f"Output directory for all reports (default: {default_out})")
    p_full.add_argument("--manifest", default="./golden_manifest.json", help="Path to golden_manifest.json")
    p_full.add_argument("--no-deep-scan", action="store_true", help="Skip recursive local/removable drive sweep")
    p_full.add_argument("--skip-event-logs", action="store_true", help="Skip Windows Event Log queries")
    p_full.add_argument(
        "--priority-only",
        action=argparse.BooleanOptionalAction,
        default=default_priority,
        help=f"Report only Foundry, SideFX Houdini, Adobe, Autodesk & anti-forensic flags (default: {priority_state})",
    )
    p_full.add_argument(
        "--per-host-subdir",
        action=argparse.BooleanOptionalAction,
        default=default_per_host,
        help=f"Save this workstation's reports into <output-dir>\\<HOSTNAME>\\ (default: {per_host_state})",
    )
    p_full.add_argument("--reformat-days", type=int, default=7, help="Flag OS installs newer than N days")
    p_full.add_argument("--exclude", action="append", default=[], help="Additional folder path to exclude")
    p_full.add_argument("--storage-roots", nargs="*", default=[], help="Optional storage paths to scan")
    p_full.add_argument("--workers", type=int, default=8, help="Worker threads for storage scan")
    p_full.add_argument("--scan-exr", action="store_true", help="Also scan OpenEXR headers")
    p_full.add_argument("--seats", default="", help="Licensed seats map, e.g. 'Nuke=15,Maya=20'")
    p_full.add_argument("--open-browser", action="store_true", help="Open HTML dashboard after completion")
    p_full.add_argument("--fail-on-findings", action="store_true", help="Exit with code 2 if CRITICAL/HIGH findings exist")

    # 7. fleet (central IT network discovery + remote auto-cascade audit + master dashboard)
    p_fl = sub.add_parser("fleet", help="Discover and audit all Windows workstations across the studio network")
    p_fl.add_argument("--output-dir", default=default_out, help=f"Shared reports root directory (default: {default_out})")
    p_fl.add_argument("--ad", action=argparse.BooleanOptionalAction, default=True, help="Query Active Directory for Windows computers (default: ON)")
    p_fl.add_argument("--auto-subnet", action=argparse.BooleanOptionalAction, default=True, help="Auto-detect and sweep local LAN subnet(s) on SMB/WinRM ports (default: ON)")
    p_fl.add_argument("--subnet", action="append", default=[], help="Additional CIDR subnet(s) to scan, e.g. 192.168.10.0/24 (repeatable)")
    p_fl.add_argument("--hosts-file", default=None, help="Optional hosts.txt file with one hostname/IP per line")
    p_fl.add_argument("--hosts", nargs="*", default=[], help="Explicit target hostnames or IPs")
    p_fl.add_argument("--include", action="append", default=[], help="Hostname glob filter to include, e.g. 'WS-*' (repeatable)")
    p_fl.add_argument("--exclude-host", action="append", default=[], help="Hostname glob filter to exclude, e.g. 'DC-*' (repeatable)")
    p_fl.add_argument(
        "--mode",
        choices=("auto", "full", "agentless"),
        default="auto",
        help="Remote audit mode: auto (WinRM -> Remote Task -> Agentless SMB), full, or agentless (default: auto)",
    )
    p_fl.add_argument("--agent-exe", default=None, help="Path to StudioComplianceAudit.exe for remote staging (auto-detected by default)")
    p_fl.add_argument(
        "--priority-only",
        action=argparse.BooleanOptionalAction,
        default=default_priority,
        help=f"Report only Foundry, SideFX Houdini, Adobe, Autodesk & anti-forensic flags (default: {priority_state})",
    )
    p_fl.add_argument("--no-deep-scan", action="store_true", help="Skip recursive drive sweep on remote full scans")
    p_fl.add_argument("--skip-event-logs", action="store_true", help="Skip Windows Event Log queries")
    p_fl.add_argument("--reformat-days", type=int, default=7, help="Flag OS installs newer than N days")
    p_fl.add_argument("--fleet-workers", type=int, default=6, help="Number of workstations to audit concurrently (default: 6)")
    p_fl.add_argument("--host-timeout", type=int, default=240, help="Per-host timeout in seconds (default: 240)")
    p_fl.add_argument("--discover-only", action="store_true", help="Only discover and list reachable network hosts without scanning")
    p_fl.add_argument("--open-browser", action="store_true", help="Open Master Fleet HTML dashboard after completion")
    p_fl.add_argument("--fail-on-findings", action="store_true", help="Exit with code 2 if any host has CRITICAL/HIGH findings")

    return parser


def main(argv: list[str] | None = None) -> int:
    raw_args = sys.argv[1:] if argv is None else argv

    # Double-click (no arguments) -> launch lightweight desktop GUI
    if not raw_args:
        hide_console_if_standalone()
        from .gui import launch_gui

        launch_gui()
        return 0

    parser = build_parser()
    args = parser.parse_args(raw_args)

    if args.command == "gui":
        hide_console_if_standalone()
        from .gui import launch_gui

        launch_gui()
        return 0

    if args.command == "manifest":
        generate_golden_manifest(
            manifest_path=args.manifest,
            search_roots=args.roots or None,
            workers=args.workers,
            append=args.append,
        )
        return 0

    if args.command == "endpoint":
        auditor = EndpointAuditor(
            output_dir=args.output_dir,
            manifest_path=args.manifest,
            deep_drive_scan=not args.no_deep_scan,
            reformat_threshold_days=args.reformat_days,
            skip_event_logs=args.skip_event_logs,
            priority_only=args.priority_only,
            per_host_subdir=args.per_host_subdir,
            workers=args.workers,
            extra_excludes=args.exclude,
        )
        report, _ = auditor.run()
        if args.fail_on_findings and report["overall_status"] in ("CRITICAL_VIOLATION", "HIGH_RISK"):
            return 2
        return 0

    if args.command == "storage":
        seats = parse_licensed_seats(args.seats)
        report, _, _ = run_storage_audit(
            roots=args.roots,
            output_dir=args.output_dir,
            workers=args.workers,
            scan_exr=args.scan_exr,
            licensed_seats=seats,
        )
        if args.fail_on_findings and report.get("total_violations", 0) > 0:
            return 2
        return 0

    if args.command == "aggregate":
        html_path, _, _ = aggregate_reports(reports_dir=args.reports_dir)
        if args.open_browser and html_path.exists():
            webbrowser.open(html_path.resolve().as_uri())
        return 0

    if args.command == "full":
        auditor = EndpointAuditor(
            output_dir=args.output_dir,
            manifest_path=args.manifest,
            deep_drive_scan=not args.no_deep_scan,
            reformat_threshold_days=args.reformat_days,
            skip_event_logs=args.skip_event_logs,
            priority_only=args.priority_only,
            per_host_subdir=args.per_host_subdir,
            workers=args.workers,
            extra_excludes=args.exclude,
        )
        ep_report, _ = auditor.run()
        effective_out = auditor.output_dir
        st_violations = 0
        if args.storage_roots:
            seats = parse_licensed_seats(args.seats)
            st_report, _, _ = run_storage_audit(
                roots=args.storage_roots,
                output_dir=effective_out,
                workers=args.workers,
                scan_exr=args.scan_exr,
                licensed_seats=seats,
            )
            st_violations = st_report.get("total_violations", 0)

        html_path, _, _ = aggregate_reports(reports_dir=effective_out)
        if args.open_browser and html_path.exists():
            webbrowser.open(html_path.resolve().as_uri())

        if args.fail_on_findings and (
            ep_report["overall_status"] in ("CRITICAL_VIOLATION", "HIGH_RISK") or st_violations > 0
        ):
            return 2
        return 0

    if args.command == "fleet":
        summary, _ = run_fleet_audit(
            output_dir=args.output_dir,
            use_ad=args.ad,
            use_auto_subnet=args.auto_subnet,
            custom_cidrs=args.subnet or None,
            hosts_file=args.hosts_file,
            explicit_hosts=args.hosts or None,
            include_patterns=args.include or None,
            exclude_patterns=args.exclude_host or None,
            exec_mode=args.mode,
            agent_exe=args.agent_exe,
            priority_only=args.priority_only,
            deep_drive_scan=not args.no_deep_scan,
            skip_event_logs=args.skip_event_logs,
            reformat_days=args.reformat_days,
            fleet_workers=args.fleet_workers,
            host_timeout_sec=args.host_timeout,
            discover_only=args.discover_only,
        )
        if not args.discover_only and args.open_browser:
            m_html = Path(summary.get("master_dashboard", ""))
            if m_html.exists():
                webbrowser.open(m_html.resolve().as_uri())
        if args.fail_on_findings and (
            summary.get("critical_hosts", 0) > 0 or summary.get("high_risk_hosts", 0) > 0
        ):
            return 2
        return 0

    parser.print_help()
    return 1
