"""Lightweight Dark-Themed Tkinter GUI for StudioSAM v2.0."""

from __future__ import annotations

import os
import queue
import sys
import threading
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk

from . import __version__
from .config import get_default_output_dir, get_default_per_host_subdir, get_default_priority_only
from .endpoint_audit import EndpointAuditor
from .fleet_audit import run_fleet_audit
from .manifest import generate_golden_manifest
from .report_aggregator import aggregate_reports
from .storage_audit import parse_licensed_seats, run_storage_audit
from .win_utils import is_admin, relaunch_as_admin


class StudioAuditGUI:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(f"Studio Compliance Audit Agent — StudioSAM v{__version__} (READ-ONLY)")
        self.root.geometry("920x680")
        self.root.minsize(820, 600)

        self.bg = "#0f172a"
        self.panel = "#1e293b"
        self.fg = "#e2e8f0"
        self.muted = "#94a3b8"
        self.accent = "#3b82f6"
        self.root.configure(bg=self.bg)

        self.log_queue: queue.Queue[str] = queue.Queue()
        self.progress_queue: queue.Queue[tuple[int, str]] = queue.Queue()
        self.stop_event = threading.Event()
        self.worker_thread: threading.Thread | None = None

        default_base = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path.cwd()
        self.var_output_dir = tk.StringVar(value=get_default_output_dir(for_gui=True))
        self.var_manifest = tk.StringVar(value=str(default_base / "golden_manifest.json"))
        self.var_manifest_append = tk.BooleanVar(value=False)
        self.var_deep_scan = tk.BooleanVar(value=True)
        self.var_skip_evtx = tk.BooleanVar(value=False)
        self.var_priority_only = tk.BooleanVar(value=get_default_priority_only())
        self.var_per_host_subdir = tk.BooleanVar(value=get_default_per_host_subdir())
        self.var_reformat_days = tk.StringVar(value="7")
        self.var_ep_workers = tk.StringVar(value=str(min(32, max(16, (os.cpu_count() or 8) * 2))))

        self.var_storage_roots = tk.StringVar(value="")
        self.var_workers = tk.StringVar(value="8")
        self.var_scan_exr = tk.BooleanVar(value=False)
        self.var_seats = tk.StringVar(value="Nuke=15,Maya=20,Houdini=10")

        # Network Fleet Scan variables
        self.var_fleet_ad = tk.BooleanVar(value=True)
        self.var_fleet_autosub = tk.BooleanVar(value=True)
        self.var_fleet_cidrs = tk.StringVar(value="")
        self.var_fleet_hosts_file = tk.StringVar(value="")
        self.var_fleet_include = tk.StringVar(value="")
        self.var_fleet_mode = tk.StringVar(value="auto")
        self.var_fleet_workers = tk.StringVar(value="6")

        self._configure_styles()
        self._build_ui()
        self._poll_queues()

    def _configure_styles(self) -> None:
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("TFrame", background=self.bg)
        style.configure("Card.TFrame", background=self.panel)
        style.configure("TLabel", background=self.bg, foreground=self.fg, font=("Segoe UI", 10))
        style.configure("Card.TLabel", background=self.panel, foreground=self.fg, font=("Segoe UI", 10))
        style.configure("Muted.TLabel", background=self.panel, foreground=self.muted, font=("Segoe UI", 9))
        style.configure("TNotebook", background=self.bg, borderwidth=0)
        style.configure("TNotebook.Tab", background="#1e293b", foreground=self.fg, padding=(14, 7), font=("Segoe UI", 10, "bold"))
        style.map("TNotebook.Tab", background=[("selected", "#334155")], foreground=[("selected", "#ffffff")])
        style.configure("TCheckbutton", background=self.panel, foreground=self.fg, font=("Segoe UI", 10))
        style.map("TCheckbutton", background=[("active", self.panel)])
        style.configure("Accent.TButton", background=self.accent, foreground="#ffffff", font=("Segoe UI", 10, "bold"), padding=(14, 7))
        style.map("Accent.TButton", background=[("active", "#2563eb")])
        style.configure("TButton", background="#334155", foreground="#f8fafc", font=("Segoe UI", 9), padding=(10, 5))
        style.map("TButton", background=[("active", "#475569")])
        style.configure("Danger.TButton", background="#dc2626", foreground="#ffffff", font=("Segoe UI", 9, "bold"), padding=(10, 5))
        style.map("Danger.TButton", background=[("active", "#b91c1c")])

    def _build_ui(self) -> None:
        # Top Header Bar
        hdr = tk.Frame(self.root, bg="#020617", padx=16, pady=12)
        hdr.pack(fill=tk.X)

        left_hdr = tk.Frame(hdr, bg="#020617")
        left_hdr.pack(side=tk.LEFT, fill=tk.X, expand=True)
        tk.Label(
            left_hdr,
            text=f"Studio Compliance & Anti-Piracy Audit Tool (v{__version__})",
            bg="#020617",
            fg="#f8fafc",
            font=("Segoe UI", 14, "bold"),
        ).pack(anchor=tk.W)
        tk.Label(
            left_hdr,
            text="Strictly READ-ONLY forensic scanner — Safe under active audit-freeze governance",
            bg="#020617",
            fg="#94a3b8",
            font=("Segoe UI", 9),
        ).pack(anchor=tk.W)

        right_hdr = tk.Frame(hdr, bg="#020617")
        right_hdr.pack(side=tk.RIGHT)
        admin_ok = is_admin()
        badge_bg = "#166534" if admin_ok else "#9a3412"
        badge_txt = "ADMIN ELEVATED" if admin_ok else "STANDARD USER"
        tk.Label(
            right_hdr,
            text=badge_txt,
            bg=badge_bg,
            fg="#ffffff",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=4,
        ).pack(side=tk.LEFT, padx=(0, 8))
        if not admin_ok:
            ttk.Button(right_hdr, text="Relaunch as Admin", command=self._elevate).pack(side=tk.LEFT)

        # Shared Output Directory Bar
        out_bar = ttk.Frame(self.root, style="Card.TFrame", padding=(14, 10))
        out_bar.pack(fill=tk.X, padx=14, pady=(12, 8))
        ttk.Label(out_bar, text="Reports Directory:", style="Card.TLabel").pack(side=tk.LEFT)
        tk.Entry(
            out_bar, textvariable=self.var_output_dir, bg="#0f172a", fg="#f8fafc",
            insertbackground="#f8fafc", relief=tk.FLAT, font=("Consolas", 10)
        ).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=10, ipady=4)
        ttk.Button(out_bar, text="Browse...", command=self._browse_output).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(out_bar, text="Open Folder", command=self._open_reports_folder).pack(side=tk.LEFT)

        # Tabs
        nb = ttk.Notebook(self.root)
        nb.pack(fill=tk.X, padx=14, pady=(0, 8))

        self._build_endpoint_tab(nb)
        self._build_fleet_tab(nb)
        self._build_storage_tab(nb)
        self._build_manifest_tab(nb)
        self._build_dashboard_tab(nb)

        # Progress & Stop Bar
        prog_frame = ttk.Frame(self.root, padding=(14, 4))
        prog_frame.pack(fill=tk.X)
        self.lbl_status = ttk.Label(prog_frame, text="Ready.", font=("Segoe UI", 9))
        self.lbl_status.pack(side=tk.LEFT)
        self.btn_stop = ttk.Button(prog_frame, text="Stop Current Scan", style="Danger.TButton", command=self._stop_scan, state=tk.DISABLED)
        self.btn_stop.pack(side=tk.RIGHT)

        self.progress = ttk.Progressbar(self.root, mode="determinate", maximum=100)
        self.progress.pack(fill=tk.X, padx=14, pady=(2, 8))

        # Live Console Output
        log_frame = ttk.Frame(self.root, padding=(14, 0, 14, 12))
        log_frame.pack(fill=tk.BOTH, expand=True)
        self.txt_log = scrolledtext.ScrolledText(
            log_frame,
            bg="#020617",
            fg="#e2e8f0",
            insertbackground="#e2e8f0",
            font=("Consolas", 9),
            relief=tk.FLAT,
            state=tk.DISABLED,
        )
        self.txt_log.pack(fill=tk.BOTH, expand=True)

    def _build_endpoint_tab(self, nb: ttk.Notebook) -> None:
        tab = ttk.Frame(nb, style="Card.TFrame", padding=14)
        nb.add(tab, text="1. Endpoint & Anti-Forensic Audit")

        row1 = ttk.Frame(tab, style="Card.TFrame")
        row1.pack(fill=tk.X, pady=(0, 8))
        ttk.Label(row1, text="Golden Manifest JSON:", style="Card.TLabel").pack(side=tk.LEFT)
        tk.Entry(
            row1, textvariable=self.var_manifest, bg="#0f172a", fg="#f8fafc",
            insertbackground="#f8fafc", relief=tk.FLAT, font=("Consolas", 10)
        ).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=10, ipady=4)
        ttk.Button(row1, text="Browse...", command=self._browse_manifest).pack(side=tk.LEFT)

        row2 = ttk.Frame(tab, style="Card.TFrame")
        row2.pack(fill=tk.X, pady=(0, 6))
        ttk.Checkbutton(row2, text="Deep Drive Sweep (C:\\Users, Temp, ProgramData, D:\\/E:\\/USB)", variable=self.var_deep_scan).pack(side=tk.LEFT, padx=(0, 12))
        ttk.Checkbutton(row2, text="Skip Event Logs", variable=self.var_skip_evtx).pack(side=tk.LEFT, padx=(0, 12))
        ttk.Label(row2, text="Threads:", style="Card.TLabel").pack(side=tk.LEFT)
        tk.Entry(
            row2, textvariable=self.var_ep_workers, width=4, bg="#0f172a", fg="#f8fafc",
            relief=tk.FLAT, font=("Consolas", 10)
        ).pack(side=tk.LEFT, padx=(4, 12), ipady=3)
        ttk.Label(row2, text="Reformat < Days:", style="Card.TLabel").pack(side=tk.LEFT)
        tk.Entry(
            row2, textvariable=self.var_reformat_days, width=4, bg="#0f172a", fg="#f8fafc",
            relief=tk.FLAT, font=("Consolas", 10)
        ).pack(side=tk.LEFT, padx=4, ipady=3)

        row2b = ttk.Frame(tab, style="Card.TFrame")
        row2b.pack(fill=tk.X, pady=(0, 10))
        ttk.Checkbutton(
            row2b,
            text="Priority Vendors Only (Foundry / Houdini / Adobe / Autodesk)",
            variable=self.var_priority_only,
        ).pack(side=tk.LEFT, padx=(0, 14))
        ttk.Checkbutton(
            row2b,
            text="Save into <ReportsDir>\\<Hostname>\\ subfolder (multi-PC safe)",
            variable=self.var_per_host_subdir,
        ).pack(side=tk.LEFT)

        row3 = ttk.Frame(tab, style="Card.TFrame")
        row3.pack(fill=tk.X)
        self.btn_run_ep = ttk.Button(row3, text="Run Endpoint Audit + Build Dashboard", style="Accent.TButton", command=self._run_endpoint)
        self.btn_run_ep.pack(side=tk.LEFT)
        ttk.Label(
            row3,
            text="Checks hosts, firewall, rogue ports/services, hashes, live DLLs, portable apps, Prefetch/BAM/UserAssist/LNK, $UsnJrnl, Amcache, ShimCache & Event Logs.",
            style="Muted.TLabel",
            wraplength=520,
        ).pack(side=tk.LEFT, padx=14)

    def _build_fleet_tab(self, nb: ttk.Notebook) -> None:
        tab = ttk.Frame(nb, style="Card.TFrame", padding=14)
        nb.add(tab, text="2. Network Fleet Scan")

        row1 = ttk.Frame(tab, style="Card.TFrame")
        row1.pack(fill=tk.X, pady=(0, 6))
        ttk.Checkbutton(row1, text="Active Directory Computers", variable=self.var_fleet_ad).pack(side=tk.LEFT, padx=(0, 12))
        ttk.Checkbutton(row1, text="Auto-Detect Local Subnet", variable=self.var_fleet_autosub).pack(side=tk.LEFT, padx=(0, 12))
        ttk.Label(row1, text="Extra CIDR(s):", style="Card.TLabel").pack(side=tk.LEFT)
        tk.Entry(
            row1, textvariable=self.var_fleet_cidrs, width=20, bg="#0f172a", fg="#f8fafc",
            insertbackground="#f8fafc", relief=tk.FLAT, font=("Consolas", 10)
        ).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(6, 0), ipady=3)

        row2 = ttk.Frame(tab, style="Card.TFrame")
        row2.pack(fill=tk.X, pady=(0, 6))
        ttk.Label(row2, text="Hosts File (.txt):", style="Card.TLabel").pack(side=tk.LEFT)
        tk.Entry(
            row2, textvariable=self.var_fleet_hosts_file, bg="#0f172a", fg="#f8fafc",
            insertbackground="#f8fafc", relief=tk.FLAT, font=("Consolas", 10)
        ).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(6, 6), ipady=3)
        ttk.Button(row2, text="Browse...", command=self._browse_hosts_file).pack(side=tk.LEFT, padx=(0, 10))
        ttk.Label(row2, text="Include Filter:", style="Card.TLabel").pack(side=tk.LEFT)
        tk.Entry(
            row2, textvariable=self.var_fleet_include, width=14, bg="#0f172a", fg="#f8fafc",
            insertbackground="#f8fafc", relief=tk.FLAT, font=("Consolas", 10)
        ).pack(side=tk.LEFT, padx=(6, 0), ipady=3)

        row3 = ttk.Frame(tab, style="Card.TFrame")
        row3.pack(fill=tk.X, pady=(0, 10))
        ttk.Label(row3, text="Remote Mode:", style="Card.TLabel").pack(side=tk.LEFT)
        mode_cb = ttk.Combobox(
            row3,
            textvariable=self.var_fleet_mode,
            values=("auto", "full", "agentless"),
            state="readonly",
            width=11,
        )
        mode_cb.pack(side=tk.LEFT, padx=(6, 12))
        ttk.Label(row3, text="Parallel PCs:", style="Card.TLabel").pack(side=tk.LEFT)
        tk.Entry(
            row3, textvariable=self.var_fleet_workers, width=4, bg="#0f172a", fg="#f8fafc",
            relief=tk.FLAT, font=("Consolas", 10)
        ).pack(side=tk.LEFT, padx=(4, 12), ipady=3)
        ttk.Checkbutton(
            row3,
            text="Priority Vendors Only",
            variable=self.var_priority_only,
        ).pack(side=tk.LEFT, padx=(0, 10))
        ttk.Checkbutton(
            row3,
            text="Deep Drive Sweep",
            variable=self.var_deep_scan,
        ).pack(side=tk.LEFT)

        row4 = ttk.Frame(tab, style="Card.TFrame")
        row4.pack(fill=tk.X)
        self.btn_discover_fl = ttk.Button(row4, text="Discover Hosts Only", command=lambda: self._run_fleet(discover_only=True))
        self.btn_discover_fl.pack(side=tk.LEFT, padx=(0, 8))
        self.btn_run_fl = ttk.Button(row4, text="Audit Network Fleet + Master Dashboard", style="Accent.TButton", command=lambda: self._run_fleet(discover_only=False))
        self.btn_run_fl.pack(side=tk.LEFT)
        ttk.Label(
            row4,
            text="Auto-cascade: WinRM -> Remote Task (SYSTEM) -> Agentless SMB + Remote Registry. Requires Domain/Local Admin on targets.",
            style="Muted.TLabel",
            wraplength=390,
        ).pack(side=tk.LEFT, padx=12)

    def _build_storage_tab(self, nb: ttk.Notebook) -> None:
        tab = ttk.Frame(nb, style="Card.TFrame", padding=14)
        nb.add(tab, text="3. Storage Scene Scanner")

        row1 = ttk.Frame(tab, style="Card.TFrame")
        row1.pack(fill=tk.X, pady=(0, 8))
        ttk.Label(row1, text="Storage Root(s) (; separated):", style="Card.TLabel").pack(side=tk.LEFT)
        tk.Entry(
            row1, textvariable=self.var_storage_roots, bg="#0f172a", fg="#f8fafc",
            insertbackground="#f8fafc", relief=tk.FLAT, font=("Consolas", 10)
        ).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=10, ipady=4)
        ttk.Button(row1, text="Add Folder...", command=self._add_storage_root).pack(side=tk.LEFT)

        row2 = ttk.Frame(tab, style="Card.TFrame")
        row2.pack(fill=tk.X, pady=(0, 10))
        ttk.Label(row2, text="Licensed Seats:", style="Card.TLabel").pack(side=tk.LEFT)
        tk.Entry(
            row2, textvariable=self.var_seats, width=28, bg="#0f172a", fg="#f8fafc",
            relief=tk.FLAT, font=("Consolas", 10)
        ).pack(side=tk.LEFT, padx=(6, 16), ipady=3)
        ttk.Label(row2, text="Threads:", style="Card.TLabel").pack(side=tk.LEFT)
        tk.Entry(
            row2, textvariable=self.var_workers, width=5, bg="#0f172a", fg="#f8fafc",
            relief=tk.FLAT, font=("Consolas", 10)
        ).pack(side=tk.LEFT, padx=(6, 16), ipady=3)
        ttk.Checkbutton(row2, text="Also inspect OpenEXR (.exr) headers", variable=self.var_scan_exr).pack(side=tk.LEFT)

        row3 = ttk.Frame(tab, style="Card.TFrame")
        row3.pack(fill=tk.X)
        self.btn_run_st = ttk.Button(row3, text="Scan Storage & Update Dashboard", style="Accent.TButton", command=self._run_storage)
        self.btn_run_st.pack(side=tk.LEFT)
        ttk.Label(
            row3,
            text="Scans .nk, .nknc, .hip, .hiplc, .hipnc, .ma, .mb (+ optional .exr) for non-commercial headers & peak concurrency vs floating seats.",
            style="Muted.TLabel",
            wraplength=540,
        ).pack(side=tk.LEFT, padx=14)

    def _build_manifest_tab(self, nb: ttk.Notebook) -> None:
        tab = ttk.Frame(nb, style="Card.TFrame", padding=14)
        nb.add(tab, text="4. Golden Hash Baseline")

        ttk.Label(
            tab,
            text="Run this on ONE verified clean studio workstation to capture SHA-256 hashes of official DCC builds in C:\\Program Files.",
            style="Card.TLabel",
            wraplength=820,
        ).pack(anchor=tk.W, pady=(0, 10))

        row = ttk.Frame(tab, style="Card.TFrame")
        row.pack(fill=tk.X, pady=(0, 10))
        ttk.Label(row, text="Save Manifest To:", style="Card.TLabel").pack(side=tk.LEFT)
        tk.Entry(
            row, textvariable=self.var_manifest, bg="#0f172a", fg="#f8fafc",
            insertbackground="#f8fafc", relief=tk.FLAT, font=("Consolas", 10)
        ).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=10, ipady=4)
        ttk.Button(row, text="Browse...", command=self._browse_manifest_save).pack(side=tk.LEFT)

        ttk.Checkbutton(
            tab,
            text="Append / merge into existing golden_manifest.json (multi-version studio allowlist)",
            variable=self.var_manifest_append,
        ).pack(anchor=tk.W, pady=(0, 10))

        self.btn_gen_mf = ttk.Button(tab, text="Generate golden_manifest.json", style="Accent.TButton", command=self._run_manifest)
        self.btn_gen_mf.pack(anchor=tk.W)

    def _build_dashboard_tab(self, nb: ttk.Notebook) -> None:
        tab = ttk.Frame(nb, style="Card.TFrame", padding=14)
        nb.add(tab, text="5. Dashboard & Reports")

        ttk.Label(
            tab,
            text="Aggregates all *_audit_report.json files and storage_compliance_report.json from the Reports Directory into an offline executive HTML dashboard, CSV export, and Prometheus .prom metrics file.",
            style="Card.TLabel",
            wraplength=820,
        ).pack(anchor=tk.W, pady=(0, 12))

        btns = ttk.Frame(tab, style="Card.TFrame")
        btns.pack(anchor=tk.W)
        self.btn_agg = ttk.Button(btns, text="Rebuild Dashboard & Metrics", style="Accent.TButton", command=self._run_aggregate)
        self.btn_agg.pack(side=tk.LEFT, padx=(0, 10))
        ttk.Button(btns, text="Open compliance_dashboard.html", command=self._open_dashboard).pack(side=tk.LEFT, padx=(0, 10))
        ttk.Button(btns, text="Clear Log", command=self._clear_log).pack(side=tk.LEFT)

    # ------------------------------------------------------------------
    # Actions & Thread Management
    # ------------------------------------------------------------------
    def _elevate(self) -> None:
        if relaunch_as_admin(["gui"]):
            self.root.destroy()
        else:
            messagebox.showwarning("Elevation Cancelled", "Administrator elevation was cancelled or failed.")

    def _browse_output(self) -> None:
        d = filedialog.askdirectory(initialdir=self.var_output_dir.get())
        if d:
            self.var_output_dir.set(d)

    def _browse_manifest(self) -> None:
        f = filedialog.askopenfilename(filetypes=[("JSON Files", "*.json"), ("All Files", "*.*")])
        if f:
            self.var_manifest.set(f)

    def _browse_manifest_save(self) -> None:
        f = filedialog.asksaveasfilename(defaultextension=".json", initialfile="golden_manifest.json", filetypes=[("JSON Files", "*.json")])
        if f:
            self.var_manifest.set(f)

    def _browse_hosts_file(self) -> None:
        f = filedialog.askopenfilename(filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")])
        if f:
            self.var_fleet_hosts_file.set(f)

    def _add_storage_root(self) -> None:
        d = filedialog.askdirectory()
        if d:
            cur = self.var_storage_roots.get().strip()
            self.var_storage_roots.set(f"{cur};{d}" if cur else d)

    def _open_reports_folder(self) -> None:
        p = Path(self.var_output_dir.get())
        p.mkdir(parents=True, exist_ok=True)
        os.startfile(str(p))

    def _open_dashboard(self) -> None:
        base = Path(self.var_output_dir.get())
        candidates = [base / "compliance_dashboard.html"]
        if self.var_per_host_subdir.get() and not (base / "fleet_scan_summary.json").exists():
            host = os.environ.get("COMPUTERNAME", "")
            if host:
                candidates.insert(0, base / host / "compliance_dashboard.html")
        html_path = next((p for p in candidates if p.exists()), candidates[0])
        if not html_path.exists():
            messagebox.showinfo("Not Found", f"{html_path} does not exist yet. Run an audit or rebuild the dashboard first.")
            return
        webbrowser.open(html_path.resolve().as_uri())

    def _clear_log(self) -> None:
        self.txt_log.configure(state=tk.NORMAL)
        self.txt_log.delete("1.0", tk.END)
        self.txt_log.configure(state=tk.DISABLED)

    def _set_busy(self, busy: bool) -> None:
        st = tk.DISABLED if busy else tk.NORMAL
        for btn in (self.btn_run_ep, self.btn_discover_fl, self.btn_run_fl, self.btn_run_st, self.btn_gen_mf, self.btn_agg):
            btn.configure(state=st)
        self.btn_stop.configure(state=tk.NORMAL if busy else tk.DISABLED)

    def _start_worker(self, target) -> None:
        if self.worker_thread and self.worker_thread.is_alive():
            messagebox.showinfo("Busy", "A scan is already running. Please wait or stop it first.")
            return
        self.stop_event.clear()
        self._set_busy(True)
        self.progress["value"] = 0

        def _wrapped() -> None:
            try:
                target()
            except Exception as exc:
                self.log_queue.put(f"[!] ERROR: {exc}")
            finally:
                self.root.after(0, lambda: self._set_busy(False))

        self.worker_thread = threading.Thread(target=_wrapped, daemon=True)
        self.worker_thread.start()

    def _stop_scan(self) -> None:
        self.stop_event.set()
        self.log_queue.put("[!] Stop requested — finishing current operation...")

    def _run_endpoint(self) -> None:
        out_dir = self.var_output_dir.get().strip() or "./reports"
        manifest = self.var_manifest.get().strip() or None
        deep = self.var_deep_scan.get()
        skip_evtx = self.var_skip_evtx.get()
        prio_only = self.var_priority_only.get()
        per_host = self.var_per_host_subdir.get()
        try:
            ref_days = max(1, int(self.var_reformat_days.get().strip()))
        except ValueError:
            ref_days = 7
        try:
            ep_workers = max(1, int(self.var_ep_workers.get().strip()))
        except ValueError:
            ep_workers = 16

        def task() -> None:
            auditor = EndpointAuditor(
                output_dir=out_dir,
                manifest_path=manifest,
                deep_drive_scan=deep,
                reformat_threshold_days=ref_days,
                skip_event_logs=skip_evtx,
                priority_only=prio_only,
                per_host_subdir=per_host,
                workers=ep_workers,
                log_cb=self.log_queue.put,
                progress_cb=lambda p, lbl: self.progress_queue.put((p, lbl)),
                stop_event=self.stop_event,
            )
            auditor.run()
            # Aggregate into this workstation's own folder (zero SMB file-lock conflicts!)
            aggregate_reports(reports_dir=auditor.output_dir, log_cb=self.log_queue.put)

        self._start_worker(task)

    def _run_fleet(self, discover_only: bool = False) -> None:
        out_dir = self.var_output_dir.get().strip() or "./reports"
        use_ad = self.var_fleet_ad.get()
        use_auto = self.var_fleet_autosub.get()
        cidrs = [c.strip() for c in self.var_fleet_cidrs.get().replace(";", ",").split(",") if c.strip()]
        hfile = self.var_fleet_hosts_file.get().strip() or None
        inc = [p.strip() for p in self.var_fleet_include.get().replace(";", ",").split(",") if p.strip()]
        mode = self.var_fleet_mode.get().strip() or "auto"
        prio_only = self.var_priority_only.get()
        deep = self.var_deep_scan.get()
        skip_evtx = self.var_skip_evtx.get()
        try:
            ref_days = max(1, int(self.var_reformat_days.get().strip()))
        except ValueError:
            ref_days = 7
        try:
            fl_workers = max(1, min(32, int(self.var_fleet_workers.get().strip())))
        except ValueError:
            fl_workers = 6

        def task() -> None:
            run_fleet_audit(
                output_dir=out_dir,
                use_ad=use_ad,
                use_auto_subnet=use_auto,
                custom_cidrs=cidrs or None,
                hosts_file=hfile,
                include_patterns=inc or None,
                exec_mode=mode,
                priority_only=prio_only,
                deep_drive_scan=deep,
                skip_event_logs=skip_evtx,
                reformat_days=ref_days,
                fleet_workers=fl_workers,
                discover_only=discover_only,
                log_cb=self.log_queue.put,
                progress_cb=lambda p, lbl: self.progress_queue.put((p, lbl)),
                stop_event=self.stop_event,
            )

        self._start_worker(task)

    def _run_storage(self) -> None:
        raw_roots = self.var_storage_roots.get().strip()
        roots = [r.strip() for r in raw_roots.split(";") if r.strip()]
        if not roots:
            messagebox.showwarning("Missing Storage Path", "Please add at least one storage folder to scan.")
            return
        out_dir = self.var_output_dir.get().strip() or "./reports"
        try:
            workers = max(1, int(self.var_workers.get().strip()))
        except ValueError:
            workers = 8
        scan_exr = self.var_scan_exr.get()
        seats = parse_licensed_seats(self.var_seats.get())

        def task() -> None:
            run_storage_audit(
                roots=roots,
                output_dir=out_dir,
                workers=workers,
                scan_exr=scan_exr,
                licensed_seats=seats,
                log_cb=self.log_queue.put,
                progress_cb=lambda p, lbl: self.progress_queue.put((p, lbl)),
                stop_event=self.stop_event,
            )
            aggregate_reports(reports_dir=out_dir, log_cb=self.log_queue.put)

        self._start_worker(task)

    def _run_manifest(self) -> None:
        manifest = self.var_manifest.get().strip() or "./golden_manifest.json"
        append = self.var_manifest_append.get()

        def task() -> None:
            self.progress_queue.put((20, "Scanning C:\\Program Files for golden DCC binaries..."))
            generate_golden_manifest(manifest_path=manifest, append=append, log_cb=self.log_queue.put)
            self.progress_queue.put((100, "Golden manifest generated."))

        self._start_worker(task)

    def _run_aggregate(self) -> None:
        out_dir = self.var_output_dir.get().strip() or "./reports"

        def task() -> None:
            self.progress_queue.put((40, "Aggregating reports..."))
            aggregate_reports(reports_dir=out_dir, log_cb=self.log_queue.put)
            self.progress_queue.put((100, "Dashboard & Prometheus metrics updated."))

        self._start_worker(task)

    def _poll_queues(self) -> None:
        flushed = False
        while True:
            try:
                msg = self.log_queue.get_nowait()
            except queue.Empty:
                break
            if not flushed:
                self.txt_log.configure(state=tk.NORMAL)
                flushed = True
            self.txt_log.insert(tk.END, msg + "\n")
        if flushed:
            self.txt_log.see(tk.END)
            self.txt_log.configure(state=tk.DISABLED)

        while True:
            try:
                pct, lbl = self.progress_queue.get_nowait()
            except queue.Empty:
                break
            self.progress["value"] = pct
            self.lbl_status.configure(text=lbl)

        self.root.after(120, self._poll_queues)


def launch_gui() -> None:
    root = tk.Tk()
    StudioAuditGUI(root)
    root.mainloop()
