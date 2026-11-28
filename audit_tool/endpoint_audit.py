"""Module 1 & Module 4: Read-Only Windows Endpoint & Anti-Forensic Audit Scanner."""

from __future__ import annotations

import ctypes
import fnmatch
import json
import os
import queue
import re
import socket
import struct
import threading
import time
import winreg
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import psutil

from . import __version__
from .software_history import collect_priority_software_history
from .config import (
    ARCHIVE_EXTENSIONS,
    BENIGN_TOOL_EXES,
    COMMERCIAL_PE_VENDORS,
    GOLDEN_TARGET_PATTERNS,
    LICENSE_ENV_VARS,
    LICENSE_PORTS,
    LIVE_DCC_PROCESS_KEYWORDS,
    OFFICIAL_INSTALLER_TOKENS,
    OFFICIAL_VENDOR_HELPER_EXES,
    PORTABLE_DCC_EXE_PATTERNS,
    PRIORITY_VENDORS,
    PROXY_DLL_NAMES,
    PRUNE_DIR_NAMES,
    USERASSIST_OFFICIAL_GUIDS,
    VENDOR_APPDATA_FOLDERS,
    VENDOR_DOMAINS,
    VENDOR_KEYWORDS,
    VM_DISK_EXTENSIONS,
    classify_vendor,
    get_self_exclusion_paths,
    is_path_excluded,
    match_crack_pattern,
)
from .win_utils import (
    check_zeroed_subseconds,
    compute_sha256,
    extract_pe_metadata,
    fast_authenticode_check,
    filetime_to_datetime,
    get_os_info,
    get_pe_compile_timestamp,
    inspect_prefetch_header,
    is_admin,
    parse_jumplist_entries,
    parse_lnk_metadata,
    parse_shimcache_entries,
    read_amcache_all_vss_readonly,
    read_srum_exe_paths_readonly,
    read_vss_historical_shimcache_and_uninstall,
    read_zone_identifier,
    rot13_decode,
    run_readonly_cmd,
    verify_authenticode,
)

LogCallback = Callable[[str], None]
ProgressCallback = Callable[[int, str], None]

_LIC_CONTENT_KEYWORDS = (
    b"HOST", b"VENDOR", b"FEATURE", b"INCREMENT", b"LICENSE", b"ISV",
    b"SERVER", b"foundry", b"autodesk", b"sidefx", b"chaos", b"rlm", b"maxon",
)

_ANTI_FORENSIC_CMD_PATTERNS = (
    "deletejournal",
    "delete shadows",
    "clear-eventlog",
    "wevtutil cl",
    "amcache.hve",
    "appcompatcache",
)


def _match_keyword(text: str, keywords: tuple[str, ...] = VENDOR_KEYWORDS) -> str | None:
    low = text.lower()
    for kw in keywords:
        if kw in low:
            return kw
    return None


def _get_non_c_drives() -> list[tuple[str, str]]:
    """Return list of (root_path, drive_type_label) for non-C fixed and removable drives."""
    drives: list[tuple[str, str]] = []
    try:
        buf = ctypes.create_unicode_buffer(256)
        length = ctypes.windll.kernel32.GetLogicalDriveStringsW(255, buf)
        raw = buf.value if length == 0 else "".join(buf[:length])
        for drv in raw.split("\x00"):
            if not drv or drv.upper().startswith("C:"):
                continue
            dtype = ctypes.windll.kernel32.GetDriveTypeW(drv)
            if dtype == 2:
                drives.append((drv, "Removable"))
            elif dtype == 3:
                drives.append((drv, "Fixed"))
    except Exception:
        pass
    return drives


class EndpointAuditor:
    """Strictly Read-Only Windows Endpoint Compliance & Anti-Forensic Auditor."""

    def __init__(
        self,
        output_dir: str | Path = "./reports",
        manifest_path: str | Path | None = "./golden_manifest.json",
        deep_drive_scan: bool = True,
        reformat_threshold_days: int = 7,
        skip_event_logs: bool = False,
        priority_only: bool = False,
        per_host_subdir: bool = False,
        workers: int | None = None,
        extra_excludes: list[str] | None = None,
        log_cb: LogCallback | None = None,
        progress_cb: ProgressCallback | None = None,
        stop_event: threading.Event | None = None,
    ) -> None:
        self.hostname = os.environ.get("COMPUTERNAME") or socket.gethostname()
        base_out = Path(output_dir)
        # In shared-share / multi-machine fleet mode, isolate each workstation into <output_dir>\<HOSTNAME>\
        if per_host_subdir and base_out.name.lower() != self.hostname.lower():
            self.output_dir = base_out / self.hostname
        else:
            self.output_dir = base_out
        self.per_host_subdir = per_host_subdir
        self.manifest_path = Path(manifest_path) if manifest_path else None
        self.deep_drive_scan = deep_drive_scan
        self.reformat_threshold_days = reformat_threshold_days
        self.skip_event_logs = skip_event_logs
        self.priority_only = priority_only
        default_workers = min(32, max(16, (os.cpu_count() or 8) * 2))
        self.workers = max(1, workers if workers is not None else default_workers)
        self.extra_excludes = get_self_exclusion_paths() + (extra_excludes or [])
        self.log_cb = log_cb or (lambda msg: print(msg, flush=True))
        self.progress_cb = progress_cb or (lambda pct, label: None)
        self.stop_event = stop_event or threading.Event()

        self._lock = threading.Lock()
        self._log_lock = threading.Lock()
        self._vss_lock = threading.Lock()
        self._vss_data: dict[str, Any] | None = None
        self.findings: list[dict[str, Any]] = []
        self.anti_forensic_status: dict[str, Any] = {}
        self.software_history: list[dict[str, Any]] = []
        self.warnings: list[str] = []
        self.os_info: dict[str, Any] = {}
        self.admin_mode = is_admin()

    def _log(self, msg: str) -> None:
        with self._log_lock:
            self.log_cb(msg)

    def _progress(self, pct: int, label: str) -> None:
        self.progress_cb(pct, label)

    def _get_vss_artifacts(self) -> dict[str, Any]:
        """Load multi-VSS Amcache, historical SYSTEM/SOFTWARE hives, and SRUM once and share across modules."""
        with self._vss_lock:
            if self._vss_data is None:
                if self.admin_mode:
                    am_src, am_files, am_apps = read_amcache_all_vss_readonly()
                    vss_shim, vss_uninst = read_vss_historical_shimcache_and_uninstall()
                    srum_paths = read_srum_exe_paths_readonly()
                    self._vss_data = {
                        "am_src": am_src,
                        "am_files": am_files,
                        "am_apps": am_apps,
                        "vss_shim": vss_shim,
                        "vss_uninst": vss_uninst,
                        "srum_paths": srum_paths,
                    }
                else:
                    self._vss_data = {
                        "am_src": "REQUIRES_ADMIN",
                        "am_files": [],
                        "am_apps": [],
                        "vss_shim": [],
                        "vss_uninst": [],
                        "srum_paths": [],
                    }
            return self._vss_data

    def _set_af(self, key: str, value: Any) -> None:
        with self._lock:
            self.anti_forensic_status[key] = value

    _TAMPER_CATEGORIES = frozenset(
        {
            "ANTI_FORENSIC_TAMPERING",
            "EVENT_LOG_CLEARED",
            "CLOCK_ROLLBACK_INDICATOR",
            "SYSTEM_RESTORE_ROLLBACK",
            "RECENT_OS_REFORMAT",
            "VOLUME_SERIAL_MISMATCH",
            "TIMESTOMPING_SUSPECTED",
            "SYNTHETIC_PREFETCH_DETECTED",
        }
    )

    def _add_finding(
        self,
        severity: str,
        category: str,
        indicator: str,
        detail: str,
        evidence_path: str = "",
    ) -> None:
        vendor, is_prio = classify_vendor(f"{indicator} {detail} {evidence_path}")
        if self.priority_only and not is_prio and category not in self._TAMPER_CATEGORIES:
            return
        with self._lock:
            self.findings.append(
                {
                    "severity": severity,
                    "vendor": vendor,
                    "priority_vendor": is_prio,
                    "category": category,
                    "indicator": indicator,
                    "detail": detail,
                    "evidence_path": evidence_path,
                }
            )

    def run(self) -> tuple[dict[str, Any], Path]:
        self.output_dir.mkdir(parents=True, exist_ok=True)
        start_time = datetime.now(timezone.utc)
        self._log(
            f"[*] StudioSAM v{__version__} Read-Only Endpoint Audit starting on {self.hostname} "
            f"(threads={self.workers})"
        )
        if not self.admin_mode:
            warn = (
                "Running WITHOUT Administrator privileges. Prefetch, BAM, Event Logs, "
                "USN Journal, and Amcache checks may be incomplete."
            )
            self.warnings.append(warn)
            self._log(f"[!] WARNING: {warn}")

        self._progress(5, "Collecting OS baseline...")
        self.os_info = get_os_info()

        parallel_steps = [
            ("Hosts file check", self._check_hosts_file),
            ("Firewall rules check", self._check_firewall_rules),
            ("Rogue license ports, services & NICs", self._check_rogue_licenses_and_nics),
            ("Golden SHA-256 manifest & Program Files", self._check_golden_manifest_and_program_files),
            ("Live DCC process DLL modules", self._check_live_process_modules),
            ("Anti-forensic tampering & Event Logs", self._check_anti_forensic_integrity),
            ("OS execution artifacts (Prefetch/BAM/UserAssist/LNK)", self._check_os_execution_artifacts),
            ("Priority software install & uninstall history", self._check_priority_software_history),
        ]

        self._progress(12, f"Running {len(parallel_steps)} forensic modules in parallel...")
        completed = 0
        with ThreadPoolExecutor(max_workers=min(len(parallel_steps), self.workers)) as pool:
            future_map = {pool.submit(fn): label for label, fn in parallel_steps}
            for fut in as_completed(future_map):
                label = future_map[fut]
                completed += 1
                try:
                    fut.result()
                except Exception as exc:
                    self._log(f"[!] Module error ({label}): {exc}")
                pct = 12 + int((completed / len(parallel_steps)) * (53 if self.deep_drive_scan else 80))
                self._progress(pct, f"Finished {label} ({completed}/{len(parallel_steps)})")

        if self.deep_drive_scan and not self.stop_event.is_set():
            self._progress(68, f"Running multithreaded deep drive sweep ({self.workers} threads)...")
            try:
                self._check_deep_drive_sweep()
            except Exception as exc:
                self._log(f"[!] Deep drive sweep error: {exc}")

        self._progress(95, "Writing JSON audit report...")
        crit = sum(1 for f in self.findings if f["severity"] == "CRITICAL")
        high = sum(1 for f in self.findings if f["severity"] == "HIGH")
        med = sum(1 for f in self.findings if f["severity"] == "MEDIUM")
        tamper_count = sum(
            1
            for f in self.findings
            if f["category"]
            in (
                "ANTI_FORENSIC_TAMPERING",
                "EVENT_LOG_CLEARED",
                "CLOCK_ROLLBACK_INDICATOR",
                "SYSTEM_RESTORE_ROLLBACK",
                "RECENT_OS_REFORMAT",
                "VOLUME_SERIAL_MISMATCH",
                "TIMESTOMPING_SUSPECTED",
                "SYNTHETIC_PREFETCH_DETECTED",
            )
        )

        if crit > 0:
            status = "CRITICAL_VIOLATION"
        elif high > 0:
            status = "HIGH_RISK"
        elif med > 0:
            status = "REVIEW_REQUIRED"
        else:
            status = "COMPLIANT"

        vendor_counts = {v: 0 for v in (*PRIORITY_VENDORS, "Other")}
        for f in self.findings:
            v = f.get("vendor", "Other")
            vendor_counts[v] = vendor_counts.get(v, 0) + 1

        report = {
            "tool_version": __version__,
            "hostname": self.hostname,
            "os_version": self.os_info.get("caption", "Windows"),
            "os_install_date_utc": self.os_info.get("install_date_utc", ""),
            "os_install_age_days": self.os_info.get("install_age_days"),
            "volume_serial_c": self.os_info.get("volume_serial_c", ""),
            "logged_in_user": os.environ.get("USERNAME", ""),
            "is_admin": self.admin_mode,
            "scan_timestamp": start_time.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "duration_seconds": round((datetime.now(timezone.utc) - start_time).total_seconds(), 2),
            "audit_mode": "READ_ONLY",
            "deep_drive_scan": self.deep_drive_scan,
            "priority_only": self.priority_only,
            "overall_status": status,
            "warnings": self.warnings,
            "anti_forensic_checks": self.anti_forensic_status,
            "software_history": self.software_history,
            "summary": {
                "critical": crit,
                "high": high,
                "medium": med,
                "anti_forensic_flags": tamper_count,
                "uninstalled_priority_versions": sum(1 for s in self.software_history if s.get("status") == "UNINSTALLED"),
                "installed_priority_versions": sum(1 for s in self.software_history if s.get("status") == "INSTALLED"),
                "priority_vendor_total": sum(vendor_counts[v] for v in PRIORITY_VENDORS),
                "by_vendor": vendor_counts,
                "total": len(self.findings),
            },
            "findings": self.findings,
        }

        out_file = self.output_dir / f"{self.hostname}_audit_report.json"
        out_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
        self._progress(100, f"Completed: {status}")
        self._log(
            f"[+] Audit complete for {self.hostname} -> Status: {status} "
            f"(Critical: {crit}, High: {high}, Medium: {med}, Tamper: {tamper_count})"
        )
        self._log(f"[+] Report written to: {out_file}")
        return report, out_file

    # ------------------------------------------------------------------
    # 1. Hosts File Telemetry & Activation Sinkhole Check
    # ------------------------------------------------------------------
    def _check_hosts_file(self) -> None:
        sysroot = os.environ.get("SystemRoot", r"C:\Windows")
        hosts_path = Path(sysroot) / "System32" / "drivers" / "etc" / "hosts"
        if not hosts_path.exists():
            return
        try:
            for line_no, raw_line in enumerate(
                hosts_path.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1
            ):
                trimmed = raw_line.strip()
                if not trimmed or trimmed.startswith("#"):
                    continue
                low = trimmed.lower()
                for domain in VENDOR_DOMAINS:
                    if domain in low:
                        self._add_finding(
                            "CRITICAL",
                            "NETWORK_TAMPERING",
                            "Hosts File Activation/Telemetry Sinkhole",
                            f"Line {line_no}: Vendor domain '{domain}' redirected in hosts file: {trimmed}",
                            str(hosts_path),
                        )
                        break
        except OSError as exc:
            self._log(f"[!] Could not read hosts file: {exc}")

    # ------------------------------------------------------------------
    # 2. Outbound Windows Firewall Block Rules (Fast Registry Read)
    # ------------------------------------------------------------------
    def _check_firewall_rules(self) -> None:
        reg_path = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path) as key:
                idx = 0
                while True:
                    try:
                        _, val, _ = winreg.EnumValue(key, idx)
                        idx += 1
                    except OSError:
                        break
                    if not isinstance(val, str):
                        continue
                    # Format: v2.31|Action=Block|Active=TRUE|Dir=Out|App=...|Name=...|
                    if "Action=Block" not in val or "Dir=Out" not in val or "Active=TRUE" not in val:
                        continue
                    fields: dict[str, str] = {}
                    for part in val.split("|"):
                        if "=" in part:
                            k, v = part.split("=", 1)
                            fields[k] = v
                    name = fields.get("Name", "")
                    app = fields.get("App", "")
                    desc = fields.get("Desc", "")
                    combined = f"{name} {app} {desc}"
                    kw = _match_keyword(combined)
                    if kw:
                        self._add_finding(
                            "HIGH",
                            "FIREWALL_BLOCK",
                            "Outbound Vendor Telemetry/Activation Block",
                            f"Firewall rule '{name}' blocks outbound traffic matching '{kw}' (App={app or 'Any'})",
                            app,
                        )
        except OSError:
            pass

    # ------------------------------------------------------------------
    # 3. Rogue License Daemons, Services & Virtual HostID Adapters
    # ------------------------------------------------------------------
    def _check_rogue_licenses_and_nics(self) -> None:
        # 3a. Listening TCP License Ports (deduplicated by port+pid)
        seen_port_pid: set[tuple[int, int | None]] = set()
        try:
            for conn in psutil.net_connections(kind="tcp"):
                if conn.status != psutil.CONN_LISTEN or not conn.laddr:
                    continue
                port = conn.laddr.port
                if port in LICENSE_PORTS:
                    pid = conn.pid
                    if (port, pid) in seen_port_pid:
                        continue
                    seen_port_pid.add((port, pid))
                    proc_name, proc_path = "Unknown", ""
                    if pid:
                        try:
                            p = psutil.Process(pid)
                            proc_name = p.name()
                            proc_path = p.exe()
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            pass
                    sig_status = verify_authenticode(proc_path)["status"] if proc_path else "Unknown"
                    proc_low = proc_path.lower()
                    # SideFX Houdini local license daemon (sesinetd.exe) in official Program Files is standard
                    # for node-locked / Indie / SideFX login licenses (and SideFX often ships it unsigned).
                    # Only flag sesinetd if outside Program Files or HashMismatch!
                    if (
                        port == 1715
                        and "program files\\side effects software\\license server\\sesinetd.exe" in proc_low
                        and sig_status != "HashMismatch"
                    ):
                        continue
                    self._add_finding(
                        "CRITICAL",
                        "ROGUE_LICENSE_SERVER",
                        f"Unauthorized Local License Port ({port})",
                        f"{LICENSE_PORTS[port]} listening locally on port {port} via PID {pid} ({proc_name}, Sig={sig_status})",
                        proc_path,
                    )
        except Exception:
            self._set_af("tcp_ports_checked", False)

        # 3b. Rogue License / Crack Windows Services
        svc_root = r"SYSTEM\CurrentControlSet\Services"
        rogue_svc_kws = ("rlm", "flexnet", "flexlm", "adskflex", "lmgrd", "sesinetd", "kms", "crack", "keygen")
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, svc_root) as root_key:
                idx = 0
                while True:
                    try:
                        svc_name = winreg.EnumKey(root_key, idx)
                        idx += 1
                    except OSError:
                        break
                    try:
                        with winreg.OpenKey(root_key, svc_name) as sk:
                            try:
                                disp, _ = winreg.QueryValueEx(sk, "DisplayName")
                            except OSError:
                                disp = ""
                            try:
                                img, _ = winreg.QueryValueEx(sk, "ImagePath")
                            except OSError:
                                img = ""
                    except OSError:
                        continue
                    combined = f"{svc_name} {disp} {img}".lower()
                    for kw in rogue_svc_kws:
                        if kw in combined:
                            img_low = str(img).lower()
                            # Skip standard official vendor client/local license services installed in Program Files
                            if "program files" in img_low and (
                                "adsklicensingservice" in combined
                                or "fnplicensingservice" in img_low
                                or "side effects software\\license server\\sesinetd.exe" in img_low
                            ):
                                break
                            self._add_finding(
                                "HIGH",
                                "ROGUE_LICENSE_SERVICE",
                                f"Suspicious License/Emulator Service ({svc_name})",
                                f"Service '{disp or svc_name}' matched '{kw}' | ImagePath={img}",
                                str(img),
                            )
                            break
        except OSError:
            pass

        # 3c. Virtual / TAP / HostID-Spoof Network Adapters
        nic_class_key = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"
        suspicious_nic_re = re.compile(r"TAP-Windows|Loopback|Spoof|OpenVPN|ZeroTier|Hamachi|VirtualBox Host-Only", re.I)
        active_nics = {name for name, st in psutil.net_if_stats().items() if st.isup}
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, nic_class_key) as root_key:
                idx = 0
                while True:
                    try:
                        sub = winreg.EnumKey(root_key, idx)
                        idx += 1
                    except OSError:
                        break
                    if not sub.isdigit():
                        continue
                    try:
                        with winreg.OpenKey(root_key, sub) as nk:
                            desc, _ = winreg.QueryValueEx(nk, "DriverDesc")
                            if suspicious_nic_re.search(str(desc)):
                                try:
                                    custom_mac, _ = winreg.QueryValueEx(nk, "NetworkAddress")
                                except OSError:
                                    custom_mac = ""
                                sev = "HIGH" if custom_mac else "MEDIUM"
                                mac_note = f" | Registry Spoofed NetworkAddress={custom_mac}" if custom_mac else ""
                                self._add_finding(
                                    sev,
                                    "HOSTID_SPOOF_RISK",
                                    "Virtual / Spoofed Network Adapter Detected",
                                    f"Adapter '{desc}'{mac_note} (Active NICs: {len(active_nics)})",
                                    f"HKLM\\{nic_class_key}\\{sub}",
                                )
                            else:
                                # Even on a physical NIC, check if NetworkAddress (MAC spoofing) was manually set!
                                try:
                                    custom_mac, _ = winreg.QueryValueEx(nk, "NetworkAddress")
                                    if custom_mac and str(custom_mac).strip():
                                        self._add_finding(
                                            "HIGH",
                                            "HOSTID_SPOOF_RISK",
                                            "Manually Overridden MAC Address (HostID Spoofing)",
                                            f"Physical/NIC '{desc}' has registry NetworkAddress override='{custom_mac}'",
                                            f"HKLM\\{nic_class_key}\\{sub}",
                                        )
                                except OSError:
                                    pass
                    except OSError:
                        continue
        except OSError:
            pass

        # 3d. License Environment Variable Hijack Check (Foundry / Autodesk / RLM / FlexNet)
        env_targets = [
            (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", "HKLM\\Env"),
            (winreg.HKEY_CURRENT_USER, r"Environment", "HKCU\\Env"),
        ]
        lic_vars_low = {v.lower(): v for v in LICENSE_ENV_VARS}
        for hive, subkey, scope in env_targets:
            try:
                with winreg.OpenKey(hive, subkey) as ek:
                    idx = 0
                    while True:
                        try:
                            vname, vdata, _ = winreg.EnumValue(ek, idx)
                            idx += 1
                        except OSError:
                            break
                        if vname.lower() not in lic_vars_low or not isinstance(vdata, str):
                            continue
                        low_val = vdata.lower()
                        # Flag if license env var points to localhost/127.0.0.1 or a local crack/user .lic path
                        # (Ignore SESI_LMHOST=localhost since Houdini local licensing is allowed!)
                        if vname.lower() == "sesi_lmhost":
                            continue
                        is_loopback = any(t in low_val for t in ("127.0.0.1", "localhost", "0.0.0.0", "@::1"))
                        is_local_lic = ".lic" in low_val and any(
                            p in low_val for p in ("\\users\\", "\\downloads\\", "d:\\", "e:\\", "network license manager")
                        )
                        if is_loopback or is_local_lic:
                            self._add_finding(
                                "CRITICAL",
                                "LOCAL_LICENSE_OVERRIDE",
                                f"Hijacked License Environment Variable ({vname})",
                                f"{scope}\\{vname}='{vdata}' redirects floating licensing to localhost or local .lic file",
                                f"{scope}\\{vname}",
                            )
            except OSError:
                continue

        # 3e. Foundry Local RLM Crack License Check (C:\ProgramData\The Foundry\RLM & LicensingTools)
        foundry_rlm_dirs = [
            Path(r"C:\ProgramData\The Foundry\RLM"),
            Path(r"C:\ProgramData\Foundry\RLM"),
        ]
        for fdir in foundry_rlm_dirs:
            if not fdir.is_dir():
                continue
            try:
                for lic in fdir.glob("*.lic"):
                    txt = lic.read_text(encoding="utf-8", errors="ignore")
                    low_t = txt.lower()
                    if ("host localhost" in low_t or "127.0.0.1" in low_t or "host any" in low_t) and (
                        "isv foundry" in low_t or "license foundry" in low_t
                    ):
                        self._add_finding(
                            "CRITICAL",
                            "ROGUE_LICENSE_FILE",
                            "Local Cracked Foundry RLM License File Detected",
                            f"Foundry RLM license '{lic.name}' binds Foundry ISV licensing to localhost/ANY on workstation",
                            str(lic),
                        )
            except OSError:
                continue

    # ------------------------------------------------------------------
    # 4. Golden Build SHA-256 Hash Verification & Program Files Integrity
    # ------------------------------------------------------------------
    def _check_golden_manifest_and_program_files(self) -> None:
        verified_paths: set[str] = set()

        # Verify Golden Manifest hashes in parallel (supports single sha256 AND multi-version allowed_sha256 lists)
        if self.manifest_path and self.manifest_path.exists():
            try:
                manifest = json.loads(self.manifest_path.read_text(encoding="utf-8-sig"))
                # Group all allowed hashes by normalized full_path so multi-build studios work cleanly
                allowed_by_path: dict[str, tuple[Path, set[str], str]] = {}
                for entry in manifest.get("binaries", []):
                    full_path = str(entry.get("full_path", "")).strip()
                    if not full_path:
                        continue
                    hashes: set[str] = set()
                    single_h = str(entry.get("sha256", "")).strip().upper()
                    if single_h and not single_h.startswith("REPLACE_WITH"):
                        hashes.add(single_h)
                    for alt_h in entry.get("allowed_sha256", []) or []:
                        ah = str(alt_h).strip().upper()
                        if ah and not ah.startswith("REPLACE_WITH"):
                            hashes.add(ah)
                    if not hashes:
                        continue
                    p = Path(full_path)
                    if not p.exists():
                        continue
                    key = str(p).lower()
                    verified_paths.add(key)
                    if key in allowed_by_path:
                        allowed_by_path[key][1].update(hashes)
                    else:
                        allowed_by_path[key] = (p, hashes, str(entry.get("product", "")))

                manifest_tasks = list(allowed_by_path.values())

                def _verify_hash(item: tuple[Path, set[str], str]) -> None:
                    p, allowed_hashes, prod = item
                    try:
                        actual = compute_sha256(p)
                        if actual not in allowed_hashes:
                            expected_preview = ", ".join(h[:16] + "..." for h in sorted(allowed_hashes)[:3])
                            self._add_finding(
                                "CRITICAL",
                                "BINARY_TAMPERING",
                                "SHA-256 Golden Hash Mismatch",
                                f"Expected one of [{expected_preview}], found {actual[:16]}... ({prod})",
                                str(p),
                            )
                    except OSError:
                        pass

                if manifest_tasks:
                    with ThreadPoolExecutor(max_workers=min(self.workers, len(manifest_tasks))) as pool:
                        list(pool.map(_verify_hash, manifest_tasks))
            except Exception as exc:
                self._log(f"[!] Could not parse manifest {self.manifest_path}: {exc}")

        # Run dedicated SideFX Houdini sesinetd.exe sibling integrity & C:\Windows\keys\licenses keygen check
        self._check_sidefx_houdini_integrity()

        # Always verify Authenticode signatures of installed core DCC binaries in Program Files
        # using a PARALLEL top-level directory walk + parallel Authenticode checks.
        lower_patterns = [p.lower() for p in GOLDEN_TARGET_PATTERNS]
        exact_names = {p for p in lower_patterns if "*" not in p and "?" not in p}
        wildcard_patterns = [p for p in lower_patterns if "*" in p or "?" in p]
        skip_pf_dirs = {
            "windowsapps", "windows defender", "microsoft visual studio",
            "dotnet", "nodejs", "git", "reference assemblies", "windows nt",
        }
        top_pf_dirs: list[Path] = []
        for root in (Path(r"C:\Program Files"), Path(r"C:\Program Files (x86)")):
            if not root.exists():
                continue
            try:
                for e in os.scandir(root):
                    if e.is_dir(follow_symlinks=False) and e.name.lower() not in skip_pf_dirs:
                        top_pf_dirs.append(Path(e.path))
            except OSError:
                continue

        def _walk_pf_unit(start_dir: Path) -> list[tuple[str, str]]:
            found: list[tuple[str, str]] = []
            base_depth = str(start_dir).count(os.sep)
            for dirpath, dirnames, filenames in os.walk(start_dir):
                if self.stop_event.is_set():
                    break
                if dirpath.count(os.sep) - base_depth >= 5:
                    dirnames[:] = []
                else:
                    dirnames[:] = [
                        d for d in dirnames
                        if d.lower() not in ("docs", "doc", "help", "samples", "presets", "locales", "icons", "fonts", "textures", "site-packages", "__pycache__")
                    ]
                for fname in filenames:
                    low_fn = fname.lower()
                    if not (low_fn.endswith(".exe") or low_fn.endswith(".dll")):
                        continue
                    if low_fn not in exact_names and not any(fnmatch.fnmatch(low_fn, pat) for pat in wildcard_patterns):
                        continue
                    full_p = os.path.join(dirpath, fname)
                    if full_p.lower() not in verified_paths:
                        found.append((full_p, fname))
            return found

        candidates: list[tuple[str, str]] = []
        if top_pf_dirs and not self.stop_event.is_set():
            with ThreadPoolExecutor(max_workers=self.workers) as pool:
                for batch in pool.map(_walk_pf_unit, top_pf_dirs):
                    candidates.extend(batch)

        def _check_pf_sig(item: tuple[str, str]) -> None:
            full_p, fname = item
            sig = verify_authenticode(full_p)
            if sig["status"] in ("HashMismatch", "Revoked", "ExplicitDistrust"):
                self._add_finding(
                    "CRITICAL",
                    "BINARY_TAMPERING",
                    f"Tampered Commercial Binary ({sig['status']})",
                    f"Installed DCC binary failed Authenticode digest check ({sig['status']})",
                    full_p,
                )
            elif (
                sig["status"] == "NotSigned"
                and fname.lower().endswith(".exe")
                and fname.lower() not in ("sesinetd.exe", "hython.exe", "hbatch.exe")
            ):
                # Only flag unsigned main .exe binaries in Program Files; plugin DLLs and SideFX CLI helpers (sesinetd/hython/hbatch) are legitimately shipped unsigned
                self._add_finding(
                    "HIGH",
                    "BINARY_TAMPERING",
                    "Unsigned Commercial DCC Binary in Program Files",
                    f"Binary '{fname}' in Program Files lacks a valid Authenticode signature",
                    full_p,
                )

        if candidates and not self.stop_event.is_set():
            with ThreadPoolExecutor(max_workers=min(self.workers, len(candidates))) as pool:
                list(pool.map(_check_pf_sig, candidates))

    def _check_sidefx_houdini_integrity(self) -> None:
        """
        Dedicated SideFX Houdini anti-crack checks (since SideFX ships sesinetd.exe unsigned):
          1. Compare sesinetd.exe vs sibling sesictrl.exe PE compile timestamps & file mtime
             (SideFX builds and ships them together; swapping/patching sesinetd.exe causes divergence).
          2. Flag leftover backup/patch files (*.bak, *.orig, *keygen*) in License Server folder.
          3. Inspect C:\\Windows\\keys\\licenses & licenses.local for Houdini keygen signatures
             (far-future expiry > +5 years, absurd seat counts >= 25, spoofed localhost/00000000 SERVER).
        """
        lic_dir = Path(r"C:\Program Files\Side Effects Software\License Server")
        if lic_dir.is_dir():
            sesinetd = lic_dir / "sesinetd.exe"
            sesictrl = lic_dir / "sesictrl.exe"

            # 1. Check for crack backup / leftover patcher files inside License Server directory
            try:
                for item in lic_dir.iterdir():
                    if not item.is_file():
                        continue
                    low_n = item.name.lower()
                    if (
                        low_n.endswith((".bak", ".orig", ".old"))
                        or any(tok in low_n for tok in ("_orig", "_backup", "keygen", "crack", "patch"))
                    ):
                        self._add_finding(
                            "CRITICAL",
                            "SIDEFX_SESINETD_TAMPERING",
                            f"Suspicious Backup/Crack File in SideFX License Server ({item.name})",
                            f"Found '{item.name}' alongside sesinetd.exe — common leftover from replacing sesinetd.exe with a cracked daemon.",
                            str(item),
                        )
            except OSError:
                pass

            # 2. Sibling PE Compile Timestamp & File Modified Time comparison (sesinetd.exe vs sesictrl.exe)
            if sesinetd.is_file() and sesictrl.is_file():
                try:
                    ts_netd = get_pe_compile_timestamp(sesinetd)
                    ts_ctrl = get_pe_compile_timestamp(sesictrl)
                    if ts_netd and ts_ctrl:
                        pe_diff_days = abs(ts_netd - ts_ctrl) / 86400.0
                        if pe_diff_days > 7.0:
                            d_netd = datetime.fromtimestamp(ts_netd, tz=timezone.utc).strftime("%Y-%m-%d")
                            d_ctrl = datetime.fromtimestamp(ts_ctrl, tz=timezone.utc).strftime("%Y-%m-%d")
                            self._add_finding(
                                "CRITICAL",
                                "SIDEFX_SESINETD_TAMPERING",
                                "SideFX sesinetd.exe Build Timestamp Mismatch vs sesictrl.exe",
                                f"sesinetd.exe PE compile date ({d_netd}) differs by {pe_diff_days:.0f} days from sibling sesictrl.exe ({d_ctrl}) — strong indicator of swapped/cracked sesinetd.exe.",
                                str(sesinetd),
                            )

                    mt_netd = sesinetd.stat().st_mtime
                    mt_ctrl = sesictrl.stat().st_mtime
                    mt_diff_days = abs(mt_netd - mt_ctrl) / 86400.0
                    if mt_diff_days > 2.0:
                        dm_netd = datetime.fromtimestamp(mt_netd, tz=timezone.utc).strftime("%Y-%m-%d")
                        dm_ctrl = datetime.fromtimestamp(mt_ctrl, tz=timezone.utc).strftime("%Y-%m-%d")
                        self._add_finding(
                            "HIGH",
                            "SIDEFX_SESINETD_TAMPERING",
                            "SideFX sesinetd.exe Modified After Installation",
                            f"sesinetd.exe mtime ({dm_netd}) differs by {mt_diff_days:.1f} days from sibling sesictrl.exe ({dm_ctrl}) — verify binary SHA-256 against golden manifest.",
                            str(sesinetd),
                        )
                except OSError:
                    pass

        # 3. Inspect C:\Windows\keys\licenses & licenses.local for Houdini keygen signatures
        sysroot = Path(os.environ.get("SystemRoot", r"C:\Windows"))
        cur_year = datetime.now(timezone.utc).year
        expiry_re = re.compile(r"\b\d{1,2}-[a-z]{3}-(\d{4})\b", re.IGNORECASE)

        for key_file in (sysroot / "keys" / "licenses", sysroot / "keys" / "licenses.local"):
            if not key_file.is_file():
                continue
            try:
                content = key_file.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            # Explicit keygen/crack comments inside license file
            ckw = match_crack_pattern(content)
            if ckw:
                self._add_finding(
                    "CRITICAL",
                    "SIDEFX_KEYGEN_LICENSE",
                    f"Houdini License File Contains Crack/Keygen Signature ({ckw})",
                    f"Matched '{ckw}' inside SideFX license file.",
                    str(key_file),
                )

            far_future_hits = 0
            high_seat_hits = 0
            for raw_line in content.splitlines():
                ln = raw_line.strip()
                if not ln or ln.startswith("#"):
                    continue
                parts = ln.split()
                if not parts:
                    continue

                if parts[0].upper() == "SERVER" and len(parts) >= 3:
                    srv_host = parts[1].lower()
                    srv_id = parts[2].lower()
                    if srv_host in ("localhost", "127.0.0.1", "any") or srv_id in ("00000000", "ffffffff", "any"):
                        self._add_finding(
                            "CRITICAL",
                            "SIDEFX_KEYGEN_LICENSE",
                            "Spoofed/Wildcard Houdini SERVER Entry",
                            f"Suspicious SERVER line in SideFX license file: '{parts[0]} {parts[1]} {parts[2]}'",
                            str(key_file),
                        )

                elif parts[0].upper() == "LICENSE" and len(parts) >= 6:
                    # Format: LICENSE <vendor> <product> <version> <count> <expiry> ...
                    product = parts[2]
                    count_str = parts[4]
                    expiry_str = parts[5]

                    # Check far-future keygen expiry (> current year + 5, e.g. 2035, 2050, 2099)
                    m_exp = expiry_re.search(expiry_str)
                    if m_exp:
                        exp_year = int(m_exp.group(1))
                        if exp_year > cur_year + 5 and far_future_hits < 3:
                            far_future_hits += 1
                            self._add_finding(
                                "CRITICAL",
                                "SIDEFX_KEYGEN_LICENSE",
                                f"Houdini Keygen Far-Future Expiry ({expiry_str})",
                                f"Product '{product}' has keygen-style expiry '{expiry_str}' (>{cur_year + 5}) on local workstation.",
                                str(key_file),
                            )

                    # Check absurd workstation seat count (>= 25 seats on a single workstation)
                    try:
                        seat_cnt = int(count_str)
                        if seat_cnt >= 25 and high_seat_hits < 3:
                            high_seat_hits += 1
                            self._add_finding(
                                "HIGH",
                                "SIDEFX_KEYGEN_LICENSE",
                                f"Houdini Keygen Excessive Local Seat Count ({seat_cnt} seats)",
                                f"Product '{product}' grants {seat_cnt} seats locally — typical of Houdini keygen licenses.",
                                str(key_file),
                            )
                    except ValueError:
                        pass

    # ------------------------------------------------------------------
    # 5. Live Process Loaded Module Inspection (Memory / DLL Injection)
    # ------------------------------------------------------------------
    def _check_live_process_modules(self) -> None:
        sysroot = os.environ.get("SystemRoot", r"C:\Windows").lower()
        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                pname = (proc.info.get("name") or "").lower()
                if not any(kw in pname for kw in LIVE_DCC_PROCESS_KEYWORDS):
                    continue
                pexe = proc.info.get("exe") or ""
                if pexe:
                    sig_exe = verify_authenticode(pexe)
                    pexe_low = pexe.lower()
                    # SideFX legitimately ships sesinetd.exe / hython.exe / hbatch.exe unsigned inside Program Files;
                    # only flag them on HashMismatch (tampered) or if executed from outside Program Files!
                    is_legit_unsigned_sidefx = (
                        sig_exe["status"] == "NotSigned"
                        and "program files\\side effects software\\" in pexe_low
                        and pname in ("sesinetd.exe", "hython.exe", "hbatch.exe")
                    )
                    if sig_exe["status"] in ("HashMismatch", "NotSigned") and not is_legit_unsigned_sidefx:
                        self._add_finding(
                            "CRITICAL",
                            "LIVE_PROCESS_TAMPERING",
                            f"Running DCC Process Invalid Signature ({sig_exe['status']})",
                            f"Live process '{proc.info['name']}' (PID {proc.pid}) has signature status {sig_exe['status']}",
                            pexe,
                        )

                seen_dlls: set[str] = set()
                for mmap in proc.memory_maps():
                    mpath = mmap.path
                    if not mpath or not mpath.lower().endswith(".dll"):
                        continue
                    low_m = mpath.lower()
                    if low_m in seen_dlls or low_m.startswith(sysroot):
                        continue
                    seen_dlls.add(low_m)

                    dll_name = os.path.basename(low_m)
                    is_proxy = dll_name in PROXY_DLL_NAMES
                    is_user_path = "\\users\\" in low_m or "\\temp\\" in low_m

                    if is_proxy or is_user_path:
                        sig = verify_authenticode(mpath)
                        signer = sig.get("signer", "").lower()
                        if is_proxy and sig["status"] == "Valid" and "microsoft" in signer:
                            continue
                        if sig["status"] != "Valid" or is_proxy:
                            self._add_finding(
                                "CRITICAL",
                                "MEMORY_DLL_INJECTION",
                                f"Suspicious DLL Loaded in Live DCC Process ({dll_name})",
                                f"Process '{proc.info['name']}' (PID {proc.pid}) loaded '{dll_name}' (Sig={sig['status']}, Signer='{sig.get('signer', '')}')",
                                mpath,
                            )
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                continue

    # ------------------------------------------------------------------
    # 6. Module 4: Anti-Forensic Tampering, Spoofing & Reformat Checks
    # ------------------------------------------------------------------
    def _check_anti_forensic_integrity(self) -> None:
        install_age = self.os_info.get("install_age_days")
        install_dt: datetime | None = None
        if self.os_info.get("install_date_utc"):
            try:
                install_dt = datetime.fromisoformat(self.os_info["install_date_utc"])
            except ValueError:
                pass

        # 6a. Recent OS Reformat / Fresh Install Check
        if install_age is not None and install_age < self.reformat_threshold_days:
            self._add_finding(
                "HIGH",
                "RECENT_OS_REFORMAT",
                "Workstation Recently Formatted / Re-Imaged",
                f"OS InstallDate is {self.os_info['install_date_utc']} ({install_age} days ago, threshold < {self.reformat_threshold_days} days). Verify against approved IT PXE/MDT ticket.",
                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\InstallDate",
            )
            self.anti_forensic_status["os_reformat_flag"] = True
        else:
            self.anti_forensic_status["os_reformat_flag"] = False

        # 6b. NTFS $UsnJrnl Integrity Check (fsutil usn queryjournal C:)
        rc, out, err = run_readonly_cmd(["fsutil", "usn", "queryjournal", "C:"])
        combined_usn = f"{out}\n{err}".strip()
        if rc != 0:
            if "not active" in combined_usn.lower():
                self._add_finding(
                    "CRITICAL",
                    "ANTI_FORENSIC_TAMPERING",
                    "NTFS $UsnJrnl Change Journal Disabled/Deleted",
                    "fsutil reports the C: volume change journal is not active — strong evidence of anti-forensic wiping.",
                    "C:\\$Extend\\$UsnJrnl",
                )
                self.anti_forensic_status["usn_journal"] = "DISABLED_OR_DELETED"
            else:
                self.anti_forensic_status["usn_journal"] = "UNREADABLE_REQUIRES_ADMIN"
        else:
            first_usn_m = re.search(r"First Usn\s*:\s*0x([0-9a-fA-F]+)", out)
            next_usn_m = re.search(r"Next Usn\s*:\s*0x([0-9a-fA-F]+)", out)
            jid_m = re.search(r"Usn Journal ID\s*:\s*0x([0-9a-fA-F]+)", out)
            first_usn = int(first_usn_m.group(1), 16) if first_usn_m else -1
            next_usn = int(next_usn_m.group(1), 16) if next_usn_m else -1
            self.anti_forensic_status["usn_journal"] = {
                "journal_id": f"0x{jid_m.group(1)}" if jid_m else "",
                "first_usn": f"0x{first_usn:016x}" if first_usn >= 0 else "",
                "next_usn": f"0x{next_usn:016x}" if next_usn >= 0 else "",
            }
            # On a machine older than 14 days, FirstUsn == 0 with small NextUsn (< 32 MB) indicates recent journal deletion & recreation
            if (
                first_usn == 0
                and 0 <= next_usn < 0x2000000
                and install_age is not None
                and install_age > 14
            ):
                self._add_finding(
                    "CRITICAL",
                    "ANTI_FORENSIC_TAMPERING",
                    "NTFS $UsnJrnl Recently Deleted & Recreated",
                    f"C: USN Journal has FirstUsn=0x0 and low NextUsn=0x{next_usn:x} despite OS age of {install_age} days.",
                    "C:\\$Extend\\$UsnJrnl",
                )

        # 6c. Amcache.hve Integrity & Read-Only Entry Parsing (via existing VSS shadow copy)
        amcache_path = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "AppCompat" / "Programs" / "Amcache.hve"
        try:
            amcache_exists = amcache_path.exists()
        except OSError:
            amcache_exists = None  # Access denied (requires Admin)

        if amcache_exists is None:
            self._set_af("amcache", "ACCESS_DENIED_REQUIRES_ADMIN")
        elif not amcache_exists:
            if self.admin_mode:
                self._add_finding(
                    "CRITICAL",
                    "ANTI_FORENSIC_TAMPERING",
                    "Amcache.hve Missing",
                    "C:\\Windows\\AppCompat\\Programs\\Amcache.hve is missing — possible manual wiping.",
                    str(amcache_path),
                )
            self._set_af("amcache", "MISSING")
        else:
            try:
                st = amcache_path.stat()
                c_dt = datetime.fromtimestamp(st.st_ctime, tz=timezone.utc)
                self._set_af(
                    "amcache",
                    {
                        "size_bytes": st.st_size,
                        "created_utc": c_dt.isoformat(),
                    },
                )
                if install_dt and (c_dt - install_dt).days > 14:
                    self._add_finding(
                        "HIGH",
                        "ANTI_FORENSIC_TAMPERING",
                        "Amcache.hve Recreated Long After OS Installation",
                        f"Amcache.hve creation date ({c_dt.strftime('%Y-%m-%d')}) is {(c_dt - install_dt).days} days newer than OS InstallDate ({install_dt.strftime('%Y-%m-%d')}).",
                        str(amcache_path),
                    )
            except OSError:
                self._set_af("amcache", "ACCESS_DENIED_REQUIRES_ADMIN")

        # Parse Amcache InventoryApplicationFile + InventoryApplication across multiple VSS snapshots
        if self.admin_mode:
            vss_art = self._get_vss_artifacts()
            am_src = vss_art["am_src"]
            am_entries = vss_art["am_files"]
            self._set_af("amcache_parsed", am_src)
            seen_am: set[str] = set()
            for rec in am_entries:
                apath = rec.get("path", "")
                low_ap = apath.lower()
                if not low_ap or "\\program files" in low_ap or "\\windows\\" in low_ap:
                    continue
                if is_path_excluded(apath, self.extra_excludes) or low_ap in seen_am:
                    continue
                base_am = os.path.basename(low_ap)
                if base_am in BENIGN_TOOL_EXES or base_am in OFFICIAL_VENDOR_HELPER_EXES:
                    continue
                pub = rec.get("publisher", "")
                ckw = match_crack_pattern(f"{apath} {pub}")
                is_dcc_am = any(fnmatch.fnmatch(base_am, pat) for pat in PORTABLE_DCC_EXE_PATTERNS)
                if not ckw and any(tok in low_ap for tok in OFFICIAL_INSTALLER_TOKENS):
                    continue
                if ckw or is_dcc_am:
                    seen_am.add(low_ap)
                    sha1_note = f" | SHA1={rec['sha1']}" if rec.get("sha1") else ""
                    pub_note = f" | Publisher='{pub}'" if pub else ""
                    self._add_finding(
                        "CRITICAL" if ckw else "HIGH",
                        "AMCACHE_EXECUTION_HISTORY",
                        "Historical Binary Recorded in Amcache (Survives Deletion/USB Unplug)",
                        f"Amcache matched '{ckw or base_am}'{pub_note}{sha1_note}",
                        apath,
                    )

            # Deep VSS Historical ShimCache + SRUM crack execution sweep (defeats live 1,024-entry rollover!)
            vss_shim = vss_art["vss_shim"]
            self._set_af("vss_historical_shimcache_entries", len(vss_shim))
            seen_vss_cracks: set[str] = set()
            for entry in vss_shim:
                spath = entry["path"]
                low_sp = spath.lower()
                if "\\program files" in low_sp or "\\windows\\" in low_sp or low_sp in seen_vss_cracks:
                    continue
                if is_path_excluded(spath, self.extra_excludes):
                    continue
                base_sp = os.path.basename(low_sp)
                if base_sp in BENIGN_TOOL_EXES or base_sp in OFFICIAL_VENDOR_HELPER_EXES:
                    continue
                ckw = match_crack_pattern(spath)
                if ckw:
                    seen_vss_cracks.add(low_sp)
                    self._add_finding(
                        "CRITICAL",
                        "VSS_SHIMCACHE_EXECUTION_HISTORY",
                        f"Deleted Crack Binary Found in Older VSS ShimCache ({entry.get('snapshot', 'VSS')})",
                        f"Historical ShimCache matched '{ckw}' | FileModified={entry.get('last_modified_utc', '')}",
                        spath,
                    )

            srum_paths = vss_art["srum_paths"]
            self._set_af("srum_exe_paths_extracted", len(srum_paths))
            seen_srum: set[str] = set()
            for sp in srum_paths:
                low_sp = sp.lower()
                if "\\program files" in low_sp or "\\windows\\" in low_sp or low_sp in seen_srum:
                    continue
                if is_path_excluded(sp, self.extra_excludes):
                    continue
                base_sp = os.path.basename(low_sp)
                if base_sp in BENIGN_TOOL_EXES or base_sp in OFFICIAL_VENDOR_HELPER_EXES:
                    continue
                ckw = match_crack_pattern(sp)
                if ckw:
                    seen_srum.add(low_sp)
                    self._add_finding(
                        "CRITICAL",
                        "SRUM_EXECUTION_HISTORY",
                        "Deleted/Portable Crack Execution Recorded in SRUM (SRUDB.dat)",
                        f"SRUM resource monitor database matched '{ckw}'",
                        sp,
                    )
        else:
            self._set_af("amcache_parsed", "REQUIRES_ADMIN")

        # 6d. ShimCache (AppCompatCache) Integrity & Full Entry Parsing ('10ts')
        shim_key_path = r"SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, shim_key_path) as sk:
                blob, _ = winreg.QueryValueEx(sk, "AppCompatCache")
                blob_len = len(blob) if isinstance(blob, (bytes, bytearray)) else 0
                self._set_af("shimcache_bytes", blob_len)
                shim_entries = parse_shimcache_entries(bytes(blob)) if blob_len > 0 else []
                self._set_af("shimcache_entries", len(shim_entries))

                if (blob_len < 1024 or (0 < len(shim_entries) < 20)) and install_age is not None and install_age > 14:
                    self._add_finding(
                        "CRITICAL",
                        "ANTI_FORENSIC_TAMPERING",
                        "ShimCache (AppCompatCache) Empty or Truncated",
                        f"AppCompatCache blob is {blob_len} bytes ({len(shim_entries)} entries) on a workstation aged {install_age} days — indicates manual registry clearing.",
                        f"HKLM\\{shim_key_path}\\AppCompatCache",
                    )

                seen_shim: set[str] = set()
                for entry in shim_entries:
                    spath = entry["path"]
                    low_sp = spath.lower()
                    if "\\program files" in low_sp or "\\windows\\" in low_sp:
                        continue
                    if is_path_excluded(spath, self.extra_excludes) or low_sp in seen_shim:
                        continue
                    base_sp = os.path.basename(low_sp)
                    if base_sp in BENIGN_TOOL_EXES or base_sp in OFFICIAL_VENDOR_HELPER_EXES:
                        continue
                    ckw = match_crack_pattern(spath)
                    is_dcc_sp = any(fnmatch.fnmatch(base_sp, pat) for pat in PORTABLE_DCC_EXE_PATTERNS)
                    if not ckw and any(tok in low_sp for tok in OFFICIAL_INSTALLER_TOKENS):
                        continue
                    if ckw or is_dcc_sp:
                        seen_shim.add(low_sp)
                        mod_note = f" | FileModified={entry['last_modified_utc']}" if entry.get("last_modified_utc") else ""
                        self._add_finding(
                            "CRITICAL" if ckw else "HIGH",
                            "SHIMCACHE_EXECUTION_HISTORY",
                            "Deleted/Portable Binary Recorded in ShimCache (AppCompatCache)",
                            f"ShimCache entry matched '{ckw or base_sp}'{mod_note}",
                            spath,
                        )
        except FileNotFoundError:
            self._set_af("shimcache_bytes", 0)
            self._set_af("shimcache_entries", 0)
            if install_age is not None and install_age > 7:
                self._add_finding(
                    "CRITICAL",
                    "ANTI_FORENSIC_TAMPERING",
                    "ShimCache (AppCompatCache) Key Deleted",
                    "HKLM AppCompatCache value does not exist on an active workstation.",
                    f"HKLM\\{shim_key_path}",
                )
        except OSError:
            self._set_af("shimcache_bytes", -1)

        # 6e. SRUM (SRUDB.dat) Integrity Check
        srum_path = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "sru" / "SRUDB.dat"
        try:
            if srum_path.exists():
                st = srum_path.stat()
                s_dt = datetime.fromtimestamp(st.st_ctime, tz=timezone.utc)
                self.anti_forensic_status["srum"] = {
                    "size_bytes": st.st_size,
                    "created_utc": s_dt.isoformat(),
                }
            else:
                self.anti_forensic_status["srum"] = "MISSING"
        except OSError:
            self.anti_forensic_status["srum"] = "ACCESS_DENIED_REQUIRES_ADMIN"

        # 6f. Windows Event Logs (Cleared logs 1102/104, Clock Rollback 4616, System Restore, Anti-Forensic PS commands)
        if not self.skip_event_logs:
            self._check_event_logs()

    def _check_event_logs(self) -> None:
        """Run all 5 read-only Event Log queries in parallel."""
        def q_sec_1102() -> None:
            rc, out, _ = run_readonly_cmd(
                ["wevtutil", "qe", "Security", "/q:*[System[(EventID=1102)]]", "/c:5", "/rd:true", "/f:text"],
                timeout=15,
            )
            if rc == 0 and "Event[" in out:
                dates = re.findall(r"Date:\s*([^\r\n]+)", out)
                self._add_finding(
                    "CRITICAL",
                    "EVENT_LOG_CLEARED",
                    "Windows Security Audit Log Was Cleared (Event ID 1102)",
                    f"Found {len(dates)} Security log clear event(s). Most recent: {dates[0] if dates else 'unknown'}",
                    "EventLog://Security/1102",
                )

        def q_sys_104() -> None:
            rc, out, _ = run_readonly_cmd(
                ["wevtutil", "qe", "System", "/q:*[System[(EventID=104)]]", "/c:5", "/rd:true", "/f:text"],
                timeout=15,
            )
            if rc == 0 and "Event[" in out:
                dates = re.findall(r"Date:\s*([^\r\n]+)", out)
                self._add_finding(
                    "HIGH",
                    "EVENT_LOG_CLEARED",
                    "Windows System Event Log Was Cleared (Event ID 104)",
                    f"Found {len(dates)} log clear event(s). Most recent: {dates[0] if dates else 'unknown'}",
                    "EventLog://System/104",
                )

        def q_sysrestore() -> None:
            rc, out, _ = run_readonly_cmd(
                [
                    "wevtutil", "qe", "Application",
                    "/q:*[System[Provider[@Name='SystemRestore'] and (EventID=8210 or EventID=8193)]]",
                    "/c:5", "/rd:true", "/f:text",
                ],
                timeout=15,
            )
            if rc == 0 and "Event[" in out:
                dates = re.findall(r"Date:\s*([^\r\n]+)", out)
                self._add_finding(
                    "HIGH",
                    "SYSTEM_RESTORE_ROLLBACK",
                    "Windows System Restore Rollback Detected (Event ID 8210/8193)",
                    f"System Restore checkpoint/rollback recorded ({len(dates)} event(s), latest: {dates[0] if dates else 'unknown'})",
                    "EventLog://Application/SystemRestore",
                )

        def q_clock_4616() -> None:
            rc, out, _ = run_readonly_cmd(
                ["wevtutil", "qe", "Security", "/q:*[System[(EventID=4616)]]", "/c:15", "/rd:true", "/f:text"],
                timeout=15,
            )
            if rc == 0 and "Event[" in out:
                for block in out.split("Event[")[1:]:
                    low_b = block.lower()
                    if "svchost.exe" in low_b or "w32tm" in low_b or "vmtoolsd" in low_b:
                        continue
                    date_m = re.search(r"Date:\s*([^\r\n]+)", block)
                    proc_m = re.search(r"Process Name:\s*([^\r\n]+)", block)
                    self._add_finding(
                        "HIGH",
                        "CLOCK_ROLLBACK_INDICATOR",
                        "Manual System Clock Modification (Event ID 4616)",
                        f"Non-NTP system time change at {date_m.group(1) if date_m else 'unknown'} by {proc_m.group(1).strip() if proc_m else 'unknown'}",
                        "EventLog://Security/4616",
                    )
                    break

        def q_ps_4104() -> None:
            rc, out, _ = run_readonly_cmd(
                [
                    "wevtutil", "qe", "Microsoft-Windows-PowerShell/Operational",
                    "/q:*[System[(EventID=4104)]]", "/c:40", "/rd:true", "/f:text",
                ],
                timeout=15,
            )
            if rc == 0 and out:
                low_ps = out.lower()
                for pat in _ANTI_FORENSIC_CMD_PATTERNS:
                    if pat in low_ps:
                        self._add_finding(
                            "CRITICAL",
                            "ANTI_FORENSIC_TAMPERING",
                            f"Anti-Forensic Command Logged in PowerShell ({pat})",
                            f"PowerShell Operational Event 4104 contains anti-forensic command pattern '{pat}'",
                            "EventLog://Microsoft-Windows-PowerShell/Operational/4104",
                        )
                        break

        def q_sec_4688() -> None:
            rc, out, _ = run_readonly_cmd(
                ["wevtutil", "qe", "Security", "/q:*[System[(EventID=4688)]]", "/c:40", "/rd:true", "/f:text"],
                timeout=15,
            )
            if rc == 0 and out:
                low_ev = out.lower()
                for pat in _ANTI_FORENSIC_CMD_PATTERNS:
                    if pat in low_ev:
                        self._add_finding(
                            "CRITICAL",
                            "ANTI_FORENSIC_TAMPERING",
                            f"Anti-Forensic Process Command Logged (Event ID 4688: {pat})",
                            f"Security Process Creation log (Event 4688) contains anti-forensic command pattern '{pat}'",
                            "EventLog://Security/4688",
                        )
                        break

        def q_evtx_monotonic() -> None:
            # Check recent System Event Log records for backward timestamp jump while EventRecordID increases (clock rollback)
            rc, out, _ = run_readonly_cmd(
                ["wevtutil", "qe", "System", "/c:30", "/rd:true", "/f:xml"],
                timeout=15,
            )
            if rc != 0 or not out:
                return
            pairs: list[tuple[int, datetime]] = []
            for m in re.finditer(
                r"SystemTime='([^']+)'.*?<EventRecordID>(\d+)</EventRecordID>", out, re.S
            ):
                try:
                    ts_str = m.group(1).replace("Z", "+00:00")
                    # Trim sub-microsecond 7th digit if present
                    ts_str = re.sub(r"(\.\d{6})\d+", r"\1", ts_str)
                    dt = datetime.fromisoformat(ts_str)
                    rid = int(m.group(2))
                    pairs.append((rid, dt))
                except ValueError:
                    continue
            pairs.sort(key=lambda x: x[0])
            for i in range(1, len(pairs)):
                prev_rid, prev_dt = pairs[i - 1]
                cur_rid, cur_dt = pairs[i]
                delta_min = (cur_dt - prev_dt).total_seconds() / 60.0
                if delta_min < -15.0:
                    self._add_finding(
                        "HIGH",
                        "CLOCK_ROLLBACK_INDICATOR",
                        "Event Log Monotonic Timestamp Rollback Detected",
                        f"System EventRecordID {cur_rid} ({cur_dt.isoformat()}) jumped {abs(delta_min):.1f} min backward vs earlier RecordID {prev_rid} ({prev_dt.isoformat()}).",
                        "EventLog://System/MonotonicCheck",
                    )
                    break

        queries = [q_sec_1102, q_sys_104, q_sysrestore, q_clock_4616, q_ps_4104, q_sec_4688, q_evtx_monotonic]
        with ThreadPoolExecutor(max_workers=len(queries)) as pool:
            futs = [pool.submit(fn) for fn in queries]
            for f in as_completed(futs):
                try:
                    f.result()
                except Exception:
                    pass

    # ------------------------------------------------------------------
    # 7. Deep OS Execution Artifacts (Prefetch, BAM/DAM, UserAssist, Uninstall, LNK, AppData)
    # ------------------------------------------------------------------
    def _check_os_execution_artifacts(self) -> None:
        sysroot = Path(os.environ.get("SystemRoot", r"C:\Windows"))

        # Collect top-level installed Program Files folder names once for Prefetch & Orphaned AppData checks
        installed_pf_names: set[str] = set()
        for pf_root in (Path(r"C:\Program Files"), Path(r"C:\Program Files (x86)")):
            if pf_root.exists():
                try:
                    for item in pf_root.iterdir():
                        installed_pf_names.add(item.name.lower())
                except OSError:
                    pass
        installed_pf_blob = " ".join(installed_pf_names)

        # 7a. Windows Prefetch (*.pf)
        # Flag crack / rogue-license daemon executions ALWAYS; flag DCC .pf only if NOT installed in Program Files
        prefetch_dir = sysroot / "Prefetch"
        prefetch_daemon_kws = ("adskflex", "adsknlm", "rlm", "lmgrd", "lmtools")
        dcc_pf_to_pf_vendor = {
            "maya": "autodesk",
            "3dsmax": "autodesk",
            "houdini": "side effects",
            "hython": "side effects",
            "nuke": "nuke",
            "fusion": "blackmagic",
            "resolve": "blackmagic",
            "zbrush": "maxon",
            "cinema": "maxon",
            "photoshop": "adobe",
            "afterfx": "adobe",
            "substance": "adobe",
        }
        c_serial = self.os_info.get("volume_serial_c", "")
        try:
            pf_names = [n for n in os.listdir(prefetch_dir) if n.lower().endswith(".pf")]
            self._set_af("prefetch_count", len(pf_names))
            install_age = self.os_info.get("install_age_days")
            if self.admin_mode and len(pf_names) < 10 and install_age is not None and install_age > 14:
                self._add_finding(
                    "HIGH",
                    "ANTI_FORENSIC_TAMPERING",
                    "Windows Prefetch Directory Suspiciously Sparse/Cleared",
                    f"Only {len(pf_names)} .pf files present on workstation aged {install_age} days.",
                    str(prefetch_dir),
                )

            # Validate MAM/SCCA structure & Volume Serial Number on up to 30 newest .pf files (catches synthetic/transplanted .pf)
            pf_paths_sorted = sorted(
                (prefetch_dir / n for n in pf_names),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
            synthetic_flagged = 0
            vol_mismatch_flagged = 0
            for pf in pf_paths_sorted[:30]:
                hdr = inspect_prefetch_header(pf)
                if not hdr["valid"] and synthetic_flagged < 3:
                    synthetic_flagged += 1
                    self._add_finding(
                        "HIGH",
                        "SYNTHETIC_PREFETCH_DETECTED",
                        "Corrupt or Synthetic Prefetch File Header",
                        f"Prefetch '{pf.name}' failed MAM/SCCA structural validation ({hdr['error']})",
                        str(pf),
                    )
                elif (
                    hdr["valid"]
                    and c_serial
                    and hdr["volume_serial"]
                    and hdr["volume_serial"] != c_serial
                    and vol_mismatch_flagged < 3
                ):
                    # Only flag if the executable itself isn't from a secondary drive (D:/E:) — check if most C: system binaries mismatch
                    if pf.name.upper().startswith(("CMD.EXE", "EXPLORER.EXE", "SVCHOST.EXE", "POWERSHELL.EXE", "CONHOST.EXE")):
                        vol_mismatch_flagged += 1
                        self._add_finding(
                            "CRITICAL",
                            "VOLUME_SERIAL_MISMATCH",
                            "Prefetch Volume Serial Mismatch (Transplanted OS Artifact)",
                            f"System Prefetch '{pf.name}' embeds Volume Serial {hdr['volume_serial']} != current C: serial {c_serial}",
                            str(pf),
                        )

            for pf_name in pf_names:
                low_pf = pf_name.lower()
                ckw = match_crack_pattern(pf_name)
                dkw = next((d for d in prefetch_daemon_kws if d in low_pf), None)
                if ckw or dkw:
                    pf = prefetch_dir / pf_name
                    mtime = datetime.fromtimestamp(pf.stat().st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                    self._add_finding(
                        "HIGH",
                        "PREFETCH_ARTIFACT",
                        "Crack or Local License Daemon Execution in Prefetch",
                        f"Prefetch record '{pf_name}' (matched '{ckw or dkw}') last modified {mtime}",
                        str(pf),
                    )
                    continue
                for dcc_tok, vendor_dir_tok in dcc_pf_to_pf_vendor.items():
                    if low_pf.startswith(dcc_tok) and vendor_dir_tok not in installed_pf_blob:
                        pf = prefetch_dir / pf_name
                        mtime = datetime.fromtimestamp(pf.stat().st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                        self._add_finding(
                            "MEDIUM",
                            "PREFETCH_ARTIFACT",
                            "Uninstalled/Portable DCC Execution Trace in Prefetch",
                            f"Prefetch record '{pf_name}' executed (last {mtime}) without matching '{vendor_dir_tok}' install in Program Files",
                            str(pf),
                        )
                        break
        except OSError:
            self._set_af("prefetch_count", "ACCESS_DENIED_REQUIRES_ADMIN")

        # 7b. BAM / DAM Registry Keys (survives file/folder deletion & unplugged USBs)
        bam_roots = [
            r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings",
            r"SYSTEM\CurrentControlSet\Services\bam\UserSettings",
            r"SYSTEM\CurrentControlSet\Services\dam\State\UserSettings",
        ]
        seen_bam: set[str] = set()
        for bam_root in bam_roots:
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, bam_root) as root_k:
                    s_idx = 0
                    while True:
                        try:
                            sid = winreg.EnumKey(root_k, s_idx)
                            s_idx += 1
                        except OSError:
                            break
                        try:
                            with winreg.OpenKey(root_k, sid) as sid_k:
                                v_idx = 0
                                while True:
                                    try:
                                        exec_path, val, _ = winreg.EnumValue(sid_k, v_idx)
                                        v_idx += 1
                                    except OSError:
                                        break
                                    if not exec_path.startswith("\\Device\\HarddiskVolume"):
                                        continue
                                    low_ep = exec_path.lower()
                                    if "\\program files" in low_ep or "\\windows\\" in low_ep:
                                        continue
                                    if is_path_excluded(exec_path, self.extra_excludes):
                                        continue
                                    if low_ep in seen_bam:
                                        continue
                                    base_exe = os.path.basename(low_ep)
                                    if base_exe in BENIGN_TOOL_EXES or base_exe in OFFICIAL_VENDOR_HELPER_EXES:
                                        continue
                                    ckw = match_crack_pattern(exec_path)
                                    is_dcc_exe = any(fnmatch.fnmatch(base_exe, pat) for pat in PORTABLE_DCC_EXE_PATTERNS)
                                    if ckw or is_dcc_exe:
                                        seen_bam.add(low_ep)
                                        ts_str = ""
                                        if isinstance(val, (bytes, bytearray)) and len(val) >= 8:
                                            ft = struct.unpack_from("<Q", val, 0)[0]
                                            dt = filetime_to_datetime(ft)
                                            if dt:
                                                ts_str = f" | Executed: {dt.strftime('%Y-%m-%d %H:%M:%S UTC')}"
                                        self._add_finding(
                                            "CRITICAL" if ckw else "HIGH",
                                            "BAM_EXECUTION_HISTORY",
                                            "Deleted/Portable Binary Execution Recorded in BAM/DAM",
                                            f"Non-standard path matched '{ckw or base_exe}' under SID {sid}{ts_str}",
                                            exec_path,
                                        )
                        except OSError:
                            continue
            except OSError:
                continue

        # 7c. UserAssist Registry Keys (ROT13-decoded GUI execution history)
        ua_root = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, ua_root) as root_k:
                g_idx = 0
                while True:
                    try:
                        guid_sub = winreg.EnumKey(root_k, g_idx)
                        g_idx += 1
                    except OSError:
                        break
                    try:
                        with winreg.OpenKey(root_k, f"{guid_sub}\\Count") as cnt_k:
                            v_idx = 0
                            while True:
                                try:
                                    raw_name, _, _ = winreg.EnumValue(cnt_k, v_idx)
                                    v_idx += 1
                                except OSError:
                                    break
                                decoded = rot13_decode(raw_name)
                                low_d = decoded.lower()
                                # Only inspect actual executable/installer/shortcut launches
                                if not any(low_d.endswith(ext) for ext in (".exe", ".msi", ".lnk", ".bat", ".cmd", ".ps1")):
                                    continue
                                # Skip Program Files, Windows, Public Desktop shortcuts, and KnownFolder GUIDs for Program Files
                                if (
                                    "\\program files" in low_d
                                    or "\\windows\\" in low_d
                                    or "\\users\\public\\desktop\\" in low_d
                                    or any(low_d.startswith(g) for g in USERASSIST_OFFICIAL_GUIDS)
                                ):
                                    continue
                                if is_path_excluded(decoded, self.extra_excludes):
                                    continue
                                base_ua = os.path.basename(low_d)
                                if base_ua in BENIGN_TOOL_EXES or base_ua in OFFICIAL_VENDOR_HELPER_EXES:
                                    continue
                                ckw = match_crack_pattern(decoded)
                                is_dcc_ua = any(fnmatch.fnmatch(base_ua, pat) for pat in PORTABLE_DCC_EXE_PATTERNS)
                                if ckw or is_dcc_ua:
                                    self._add_finding(
                                        "CRITICAL" if ckw else "MEDIUM",
                                        "USERASSIST_HISTORY",
                                        "GUI Execution History (UserAssist ROT13)",
                                        f"UserAssist entry matched '{ckw or base_ua}' outside Program Files",
                                        decoded,
                                    )
                    except OSError:
                        continue
        except OSError:
            pass

        # 7d. HKCU & HKLM Uninstall Registry Keys
        uninstall_targets = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall", "HKCU"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM_WOW64"),
        ]
        for hive, subkey, scope in uninstall_targets:
            try:
                with winreg.OpenKey(hive, subkey) as uk:
                    idx = 0
                    while True:
                        try:
                            app_key = winreg.EnumKey(uk, idx)
                            idx += 1
                        except OSError:
                            break
                        try:
                            with winreg.OpenKey(uk, app_key) as ak:
                                def _qv(name: str) -> str:
                                    try:
                                        return str(winreg.QueryValueEx(ak, name)[0])
                                    except OSError:
                                        return ""
                                disp = _qv("DisplayName")
                                pub = _qv("Publisher")
                                loc = _qv("InstallLocation")
                                combined = f"{disp} {pub} {loc}"
                                if scope == "HKCU":
                                    # Skip official Autodesk MtoA (Arnold for Maya) & Chaos Cloud user-context plugins
                                    if any(b in disp.lower() for b in ("mtoa for maya", "chaos cloud client")):
                                        continue
                                    kw = _match_keyword(combined)
                                    if kw:
                                        self._add_finding(
                                            "MEDIUM",
                                            "USER_SCOPE_INSTALL",
                                            "User-Context Software Registration (HKCU)",
                                            f"DisplayName='{disp}' | Publisher='{pub}' | Matched='{kw}'",
                                            loc,
                                        )
                                else:
                                    # For HKLM, flag only explicit crack/repack/piracy entries
                                    ckw = match_crack_pattern(combined)
                                    if ckw:
                                        self._add_finding(
                                            "CRITICAL",
                                            "UNAUTHORIZED_INSTALL",
                                            "Crack/Repack Software Installed (HKLM)",
                                            f"DisplayName='{disp}' | Publisher='{pub}' | Matched='{ckw}'",
                                            loc,
                                        )
                        except OSError:
                            continue
            except OSError:
                continue

        # 7d2. Startup Run / RunOnce Registry Keys (rogue RLM/FlexNet/crack auto-starters)
        run_targets = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU\\Run"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU\\RunOnce"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM\\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM\\RunOnce"),
        ]
        for hive, subkey, scope in run_targets:
            try:
                with winreg.OpenKey(hive, subkey) as rk:
                    idx = 0
                    while True:
                        try:
                            vname, vdata, _ = winreg.EnumValue(rk, idx)
                            idx += 1
                        except OSError:
                            break
                        if not isinstance(vdata, str):
                            continue
                        low_v = f"{vname} {vdata}".lower()
                        ckw = match_crack_pattern(low_v)
                        is_rogue_lic = any(t in low_v for t in ("rlm.exe", "adskflex", "lmgrd", "adsknlm"))
                        if ckw or is_rogue_lic:
                            self._add_finding(
                                "CRITICAL",
                                "ROGUE_STARTUP_ENTRY",
                                f"Suspicious Crack/License Auto-Start ({scope}\\{vname})",
                                f"Startup entry '{vname}' matched '{ckw or 'local license daemon'}': {vdata}",
                                f"{scope}\\{vname}",
                            )
            except OSError:
                continue

        # 7e. Recent .lnk Shortcuts, Jump Lists & Volume Serial Verification
        users_dir = Path(r"C:\Users")
        if users_dir.exists():
            try:
                user_homes = list(users_dir.iterdir())
            except OSError:
                user_homes = []
            seen_jl_targets: set[str] = set()
            for user_home in user_homes:
                try:
                    recent_dir = user_home / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Recent"
                    if not recent_dir.is_dir():
                        continue
                    for lnk in recent_dir.glob("*.lnk"):
                        meta = parse_lnk_metadata(lnk)
                        target = meta.get("target_path", "")
                        vol_ser = meta.get("volume_serial", "")
                        if not target:
                            continue
                        low_t = target.lower()
                        if c_serial and vol_ser and low_t.startswith("c:\\") and vol_ser != c_serial:
                            self._add_finding(
                                "CRITICAL",
                                "VOLUME_SERIAL_MISMATCH",
                                "Shortcut Volume Serial Mismatch (Transplanted Artifact)",
                                f".lnk target '{target}' embeds Volume Serial {vol_ser}, but current C: is {c_serial}",
                                str(lnk),
                            )
                        if "\\program files" not in low_t and "\\windows\\" not in low_t:
                            if is_path_excluded(target, self.extra_excludes):
                                continue
                            ckw = match_crack_pattern(f"{lnk.name} {target}")
                            is_lic_or_nlm = "network license manager" in low_t or low_t.endswith(".lic") or "rlm" in low_t
                            if ckw or is_lic_or_nlm:
                                self._add_finding(
                                    "HIGH" if ckw else "MEDIUM",
                                    "RECENT_LNK_ARTIFACT",
                                    "Recent Shortcut to Crack or Local License Path",
                                    f"Shortcut '{lnk.name}' points to '{target}' (matched '{ckw or 'local license'}')",
                                    str(lnk),
                                )

                    # Jump Lists (AutomaticDestinations & CustomDestinations — survive .lnk & file deletion)
                    for jl_sub in ("AutomaticDestinations", "CustomDestinations"):
                        jl_dir = recent_dir / jl_sub
                        if not jl_dir.is_dir():
                            continue
                        for jl_file in jl_dir.iterdir():
                            if not jl_file.is_file():
                                continue
                            for entry in parse_jumplist_entries(jl_file):
                                target = entry.get("target_path", "")
                                low_t = target.lower()
                                if not low_t or low_t in seen_jl_targets:
                                    continue
                                if "\\program files" in low_t or "\\windows\\" in low_t:
                                    continue
                                if is_path_excluded(target, self.extra_excludes):
                                    continue
                                ckw = match_crack_pattern(target)
                                is_lic_or_nlm = "network license manager" in low_t or low_t.endswith(".lic")
                                if ckw or is_lic_or_nlm:
                                    seen_jl_targets.add(low_t)
                                    self._add_finding(
                                        "HIGH" if ckw else "MEDIUM",
                                        "JUMPLIST_ARTIFACT",
                                        "Jump List Record Pointing to Crack or Local License Path",
                                        f"Jump List '{jl_file.name}' references '{target}' (matched '{ckw or 'local license'}')",
                                        str(jl_file),
                                    )
                except OSError:
                    continue

        # 7f. Orphaned AppData / ProgramData Vendor Folders
        candidate_dirs: list[Path] = [Path(r"C:\ProgramData")]
        if users_dir.exists():
            try:
                user_homes = list(users_dir.iterdir())
            except OSError:
                user_homes = []
            for user_home in user_homes:
                for sub in ("AppData\\Local", "AppData\\Roaming"):
                    try:
                        p = user_home / sub
                        if p.is_dir():
                            candidate_dirs.append(p)
                    except OSError:
                        continue

        for parent in candidate_dirs:
            try:
                for child in parent.iterdir():
                    if not child.is_dir():
                        continue
                    cname = child.name.lower()
                    if cname in VENDOR_APPDATA_FOLDERS:
                        expected_pf_tokens = VENDOR_APPDATA_FOLDERS[cname]
                        has_official = any(
                            any(tok in pf for tok in expected_pf_tokens)
                            for pf in installed_pf_names
                        )
                        if not has_official:
                            self._add_finding(
                                "MEDIUM",
                                "ORPHANED_VENDOR_FOLDER",
                                f"Orphaned Vendor Config/Log Folder ({child.name})",
                                f"Directory '{child}' exists without a matching official vendor installation in Program Files.",
                                str(child),
                            )
            except OSError:
                continue

    # ------------------------------------------------------------------
    # 7g. Priority Software Install & Uninstall Version History (9 Forensic Sources)
    # ------------------------------------------------------------------
    def _check_priority_software_history(self) -> None:
        vss_art = self._get_vss_artifacts()
        records = collect_priority_software_history(
            admin_mode=self.admin_mode,
            skip_event_logs=self.skip_event_logs,
            amcache_entries=vss_art["am_files"],
            amcache_apps=vss_art["am_apps"],
            vss_hist_shim=vss_art["vss_shim"],
            vss_hist_uninst=vss_art["vss_uninst"],
            srum_paths=vss_art["srum_paths"],
        )
        with self._lock:
            self.software_history = records

        for rec in records:
            if rec["status"] != "UNINSTALLED":
                continue
            srcs = ", ".join(rec["sources"])
            ev_path = rec["evidence_paths"][0] if rec["evidence_paths"] else ""
            ts_note = f" | LastSeen={rec['last_seen_utc']}" if rec.get("last_seen_utc") else ""
            # Execution-proven uninstalled priority software (ShimCache/Prefetch/BAM/Amcache/UserAssist/MSI) -> HIGH
            # Folder/registry residue only -> MEDIUM
            sev = "HIGH" if rec.get("execution_proven") else "MEDIUM"
            self._add_finding(
                sev,
                "UNINSTALLED_PRIORITY_SOFTWARE",
                f"Previously Installed {rec['vendor']} {rec['product']} {rec['version']} (Now Uninstalled)",
                f"Historical traces found in [{srcs}]{ts_note}. Verify prior license coverage or re-image if unauthorized.",
                ev_path,
            )

    # ------------------------------------------------------------------
    # 8. High-Speed Work-Stealing Multithreaded Deep Drive Sweep
    # ------------------------------------------------------------------
    def _check_deep_drive_sweep(self) -> None:
        scan_roots: list[str] = []
        for base in (r"C:\Users", r"C:\Temp", r"C:\ProgramData"):
            if os.path.exists(base):
                scan_roots.append(base)

        for drv, drv_type in _get_non_c_drives():
            self._log(f"[*] Adding {drv_type} drive to deep sweep: {drv}")
            scan_roots.append(drv)

        # Flag installed local virtualization/sandbox tools (Docker, VMware, VirtualBox, Sandboxie)
        vm_tool_paths = [
            Path(r"C:\Program Files\Docker\Docker\Docker Desktop.exe"),
            Path(r"C:\Program Files\Oracle\VirtualBox\VirtualBox.exe"),
            Path(r"C:\Program Files (x86)\VMware\VMware Workstation\vmware.exe"),
            Path(r"C:\Program Files\Sandboxie-Plus\SandMan.exe"),
        ]
        for vmp in vm_tool_paths:
            if vmp.exists():
                self._add_finding(
                    "MEDIUM",
                    "VM_CONTAINER_RISK",
                    f"Virtualization / Sandbox Environment Installed ({vmp.stem})",
                    "Hypervisor/container runtime present; unauthorized DCC tools inside VMs/containers bypass host Prefetch/Amcache.",
                    str(vmp),
                )

        # Dynamic work-stealing directory queue: EVERY subdirectory is shared across ALL worker threads
        # so even one gigantic folder (e.g. C:\Users\<user> or D:\projects) keeps all cores saturated!
        dir_q: queue.Queue[str] = queue.Queue()
        for r in scan_roots:
            dir_q.put(r)

        # Dedicated inspection pool for heavier Win32 calls (PE VersionInfo, WinVerifyTrust, .lic read)
        # Pre-filtered inline in the walkers so 95%+ of irrelevant DLLs/ZIPs never even enter the pool!
        inspect_q: queue.Queue[tuple[str, str, str, str, list[str]] | None] = queue.Queue(maxsize=4096)

        num_walkers = min(32, max(16, self.workers))
        num_inspectors = min(24, max(8, self.workers))
        self._log(
            f"[*] High-speed work-stealing deep sweep started "
            f"({num_walkers} scandir walkers + {num_inspectors} Win32 inspectors)..."
        )

        # Track active directory count cleanly so walkers exit immediately when tree traversal finishes
        active_dirs = len(scan_roots)
        active_lock = threading.Lock()
        all_walked = threading.Event()
        if active_dirs == 0:
            all_walked.set()

        counter_lock = threading.Lock()
        total_files_seen = 0
        candidates_inspected = 0
        last_log_time = [time.monotonic()]
        t0 = time.monotonic()

        def _inspect_one(item: tuple[str, str, str, str, list[str]]) -> None:
            nonlocal candidates_inspected
            kind, full_path, fname, dirpath, siblings = item
            if kind == "vm":
                low_name = fname.lower()
                if low_name == "swap.vhdx" and "\\temp\\" in full_path.lower():
                    return
                label = "WSL2 Virtual Disk (ext4.vhdx)" if low_name == "ext4.vhdx" else f"Virtual Machine Disk ({os.path.splitext(low_name)[1]})"
                self._add_finding(
                    "MEDIUM",
                    "VM_CONTAINER_RISK",
                    label,
                    "Virtual disk image detected on workstation; verify no unlicensed DCC tools run inside VM/WSL2.",
                    full_path,
                )
            elif kind == "lic":
                self._inspect_lic_file(full_path, dirpath)
            elif kind == "arc":
                self._inspect_archive_file(full_path, fname)
            elif kind == "dll":
                self._inspect_proxy_dll(full_path, fname, dirpath, siblings)
            elif kind == "exe":
                self._inspect_portable_exe(full_path, fname)

            with counter_lock:
                candidates_inspected += 1

        def _inspector_worker() -> None:
            while True:
                item = inspect_q.get()
                if item is None:
                    inspect_q.task_done()
                    break
                try:
                    if not self.stop_event.is_set():
                        _inspect_one(item)
                except Exception:
                    pass
                finally:
                    inspect_q.task_done()

        def _enqueue_inspect(item: tuple[str, str, str, str, list[str]]) -> None:
            while not self.stop_event.is_set():
                try:
                    inspect_q.put(item, timeout=0.2)
                    return
                except queue.Full:
                    continue

        extra_ex = self.extra_excludes

        def _walker_worker() -> None:
            nonlocal active_dirs, total_files_seen
            local_seen = 0
            while not self.stop_event.is_set():
                try:
                    cur_dir = dir_q.get(timeout=0.1)
                except queue.Empty:
                    if all_walked.is_set():
                        break
                    continue

                subdirs_added = 0
                try:
                    parent_name = os.path.basename(cur_dir)
                    parent_has_crack = match_crack_pattern(parent_name) is not None
                    dir_filenames: list[str] | None = None
                    proxy_dll_candidates: list[tuple[str, str]] = []

                    with os.scandir(cur_dir) as it:
                        for entry in it:
                            if self.stop_event.is_set():
                                break
                            try:
                                if entry.is_dir(follow_symlinks=False):
                                    dlow = entry.name.lower()
                                    if dlow in PRUNE_DIR_NAMES:
                                        continue
                                    dpath = entry.path
                                    if is_path_excluded(dpath + "\\", extra_ex):
                                        continue
                                    dir_q.put(dpath)
                                    subdirs_added += 1
                                else:
                                    local_seen += 1
                                    fname = entry.name
                                    dot = fname.rfind(".")
                                    if dot == -1:
                                        continue
                                    ext = fname[dot:].lower()
                                    # Fast inline filter — skip 99.5% of files without touching disk or queues!
                                    if ext == ".exe":
                                        low_fn = fname.lower()
                                        if low_fn in BENIGN_TOOL_EXES and low_fn != "flame.exe":
                                            continue
                                        fpath = entry.path
                                        if not is_path_excluded(fpath, extra_ex):
                                            _enqueue_inspect(("exe", fpath, fname, cur_dir, []))
                                    elif ext == ".dll":
                                        low_fn = fname.lower()
                                        if low_fn in PROXY_DLL_NAMES or match_crack_pattern(fname):
                                            fpath = entry.path
                                            if not is_path_excluded(fpath, extra_ex):
                                                proxy_dll_candidates.append((fpath, fname))
                                    elif ext == ".lic":
                                        fpath = entry.path
                                        if not is_path_excluded(fpath, extra_ex):
                                            _enqueue_inspect(("lic", fpath, fname, cur_dir, []))
                                    elif ext in ARCHIVE_EXTENSIONS:
                                        # Inline piracy check avoids queuing 99% of benign .zip/.rar files!
                                        if parent_has_crack or match_crack_pattern(fname):
                                            fpath = entry.path
                                            if not is_path_excluded(fpath, extra_ex):
                                                _enqueue_inspect(("arc", fpath, fname, cur_dir, []))
                                    elif ext in VM_DISK_EXTENSIONS:
                                        fpath = entry.path
                                        if not is_path_excluded(fpath, extra_ex):
                                            _enqueue_inspect(("vm", fpath, fname, cur_dir, []))
                            except OSError:
                                continue

                    # Only gather sibling filenames if a proxy/crack DLL was actually found in this directory
                    if proxy_dll_candidates:
                        try:
                            dir_filenames = os.listdir(cur_dir)
                        except OSError:
                            dir_filenames = []
                        for fpath, fname in proxy_dll_candidates:
                            _enqueue_inspect(("dll", fpath, fname, cur_dir, dir_filenames))
                except OSError:
                    pass
                finally:
                    dir_q.task_done()
                    with active_lock:
                        active_dirs += subdirs_added - 1
                        if active_dirs <= 0:
                            all_walked.set()

                if local_seen >= 5000:
                    with counter_lock:
                        total_files_seen += local_seen
                        now = time.monotonic()
                        if now - last_log_time[0] >= 2.5:
                            last_log_time[0] = now
                            el = max(0.1, now - t0)
                            self._log(
                                f"    ...walked {total_files_seen:,} files ({int(total_files_seen / el):,}/sec) | "
                                f"inspected {candidates_inspected:,} executables/suspects"
                            )
                    local_seen = 0

            if local_seen:
                with counter_lock:
                    total_files_seen += local_seen

        inspectors = [threading.Thread(target=_inspector_worker, daemon=True) for _ in range(num_inspectors)]
        walkers = [threading.Thread(target=_walker_worker, daemon=True) for _ in range(num_walkers)]
        for t in inspectors:
            t.start()
        for t in walkers:
            t.start()

        for t in walkers:
            t.join()
        for _ in inspectors:
            inspect_q.put(None)
        for t in inspectors:
            t.join()

        elapsed = max(0.01, time.monotonic() - t0)
        self._log(
            f"[*] Deep drive sweep walked {total_files_seen:,} files & inspected {candidates_inspected:,} "
            f"executables/suspects in {elapsed:.2f}s ({int(total_files_seen / elapsed):,} files/sec)."
        )

    def _inspect_lic_file(self, full_path: str, dirpath: str) -> None:
        try:
            st = os.stat(full_path)
            if st.st_size > 2 * 1024 * 1024:
                return
            with open(full_path, "rb") as f:
                sample = f.read(4096)
            # Skip benign remote floating-license client pointer files (e.g. foundry_client.lic pointing to studio server, not localhost)
            sample_txt = sample.decode("utf-8", errors="ignore").strip()
            lines = [ln.strip() for ln in sample_txt.splitlines() if ln.strip() and not ln.strip().startswith("#")]
            if (
                len(lines) <= 2
                and all(ln.upper().startswith(("HOST ", "SERVER ")) for ln in lines)
                and not any(loc in sample_txt.lower() for loc in ("localhost", "127.0.0.1", "0.0.0.0"))
            ):
                return
            has_lic_kw = any(k in sample for k in _LIC_CONTENT_KEYWORDS)
            has_vendor_path = _match_keyword(full_path) is not None
            if has_lic_kw or has_vendor_path:
                self._add_finding(
                    "HIGH",
                    "PORTABLE_LICENSE_FILE",
                    "Standalone License File (.lic) in Non-Standard Path",
                    f"Found .lic file ({st.st_size} bytes) with floating/vendor license syntax outside approved deployment paths",
                    full_path,
                )
        except OSError:
            pass

    def _inspect_archive_file(self, full_path: str, fname: str) -> None:
        low_fn = fname.lower()
        # Skip studio pipeline packages (AYON), Blender addons, and texture/3D asset zips
        if low_fn.startswith("ayon_") or any(
            tok in low_fn for tok in ("_addon", "blender", "megascans", "maxtree", "cracksmask", "cracked_shale", "damage_maker")
        ):
            return

        # Require an explicit piracy/crack/release-group pattern in filename or parent folder
        # (eliminates false positives on artist project zips, pipeline zips, and asset packs!)
        parent_name = os.path.basename(os.path.dirname(full_path))
        c_kw = match_crack_pattern(fname) or match_crack_pattern(parent_name)
        if not c_kw:
            return

        # For generic "crack" word, ensure it's paired with a vendor/DCC/software context (not rock/damage textures)
        if c_kw.lower() == "crack":
            combined_ctx = f"{parent_name} {fname}".lower()
            if not _match_keyword(combined_ctx) and not any(t in combined_ctx for t in ("win64", "x64", "multilingual", "setup", "install", "portable", "patch", "license")):
                return

        zi = read_zone_identifier(full_path)
        zone_note = ""
        if zi.get("ZoneId") == "3":
            host_url = zi.get("HostUrl") or zi.get("ReferrerUrl") or "Internet"
            zone_note = f" | ZoneId=3 (Downloaded from {host_url})"
        self._add_finding(
            "CRITICAL",
            "STAGED_DOWNLOAD_ARCHIVE",
            f"Pirated/Crack Archive Detected ({os.path.splitext(fname)[1]})",
            f"Matched piracy/crack indicator '{c_kw}'{zone_note}",
            full_path,
        )

    def _inspect_proxy_dll(self, full_path: str, fname: str, dirpath: str, siblings: list[str]) -> None:
        low_name = fname.lower()
        sig = verify_authenticode(full_path)
        signer = sig.get("signer", "").lower()

        # Skip legitimately signed Microsoft / system dbghelp DLL copies bundled by normal apps
        if sig["status"] == "Valid" and low_name not in ("amtlib.dll", "rlm.dll"):
            if "microsoft" in signer or low_name == "dbghelp.dll":
                return

        sibling_str = " ".join(siblings).lower()
        near_dcc = _match_keyword(f"{dirpath} {sibling_str}") is not None
        crack_hit = match_crack_pattern(fname)
        is_explicit_crack_dll = low_name in ("amtlib.dll", "rlm.dll") or crack_hit is not None

        if is_explicit_crack_dll or near_dcc or sig["status"] == "HashMismatch":
            self._add_finding(
                "CRITICAL",
                "PROXY_DLL_SHIM",
                f"Crack Proxy-DLL / License Shim ({fname})",
                f"Non-Microsoft/tampered '{fname}' found in application/user folder (Sig={sig['status']}, Signer='{sig.get('signer', '')}')",
                full_path,
            )
        elif sig["status"] == "NotSigned":
            self._add_finding(
                "MEDIUM",
                "PROXY_DLL_SHIM",
                f"Unsigned System-Named DLL Outside System32 ({fname})",
                f"Unsigned '{fname}' found outside Windows system directories; verify not a DLL hijack shim.",
                full_path,
            )

    def _inspect_portable_exe(self, full_path: str, fname: str) -> None:
        low_fn = fname.lower()
        meta = extract_pe_metadata(full_path)
        company_low = meta["company"].lower()
        product_low = meta["product"].lower()

        # 1. Skip known benign dev/open-source tools (ssh-keygen, pyrsa-keygen, flamenco, GIMP flame plugin)
        if low_fn in BENIGN_TOOL_EXES:
            if low_fn != "flame.exe" or "autodesk" not in company_low:
                return

        # 2. Check explicit piracy/crack signals in filename, PE metadata, or immediate parent folder
        parent_name = os.path.basename(os.path.dirname(full_path))
        pe_text = f"{fname} {meta['company']} {meta['product']} {meta['original_filename']} {meta['description']}"
        c_kw = match_crack_pattern(pe_text) or match_crack_pattern(parent_name)

        # 3. Check if this is an actual commercial DCC / license-daemon binary (either by exact DCC filename OR commercial PE vendor)
        is_dcc_filename = any(fnmatch.fnmatch(low_fn, pat) for pat in PORTABLE_DCC_EXE_PATTERNS)
        is_commercial_pe = any(v in company_low or v in product_low for v in COMMERCIAL_PE_VENDORS)

        if not c_kw and not is_dcc_filename and not is_commercial_pe:
            return

        # 4. Fast-path check before cryptographic hashing:
        #    - Uses fast_authenticode_check (0.05ms for unsigned files, skips multi-GB installer hashing,
        #      full WinVerifyTrust cryptographic HashMismatch verification for all binaries <= 150 MB).
        sig = fast_authenticode_check(full_path)
        sig_status = sig["status"]

        # Skip validly signed (or naturally expired-cert / signed multi-GB) official vendor installers,
        # downloaders, updaters, and extracted setup helpers when there is NO crack indicator.
        if not c_kw and sig_status in ("Valid", "ExpiredCert", "SignedLargeBundle"):
            if low_fn in OFFICIAL_VENDOR_HELPER_EXES:
                return
            combined_inst = f"{low_fn} {product_low} {full_path.lower()}"
            if any(tok in combined_inst for tok in OFFICIAL_INSTALLER_TOKENS):
                return
            if "\\odis\\" in full_path.lower() or "\\x64\\maya\\" in full_path.lower() or "\\x64\\adpsdk\\" in full_path.lower():
                return

        zi = read_zone_identifier(full_path)
        zone_note = f" | ZoneId={zi['ZoneId']}" if zi.get("ZoneId") else ""
        matched_label = c_kw or (meta["product"] or meta["company"] or fname)

        if c_kw or sig_status in ("HashMismatch", "Revoked", "ExplicitDistrust", "InvalidLargeBundle"):
            sev = "CRITICAL"
        elif sig_status not in ("Valid", "SignedLargeBundle"):
            sev = "CRITICAL"
        else:
            sev = "HIGH"

        self._add_finding(
            sev,
            "PORTABLE_APP_DETECTED",
            f"Non-Installed/Portable DCC or Crack Binary ({sig_status})",
            f"Matched '{matched_label}' | Product='{meta['product']}' | Company='{meta['company']}' | OrigName='{meta['original_filename']}' | Sig={sig_status}{zone_note}",
            full_path,
        )

        # Timestomping heuristic on flagged binary (zeroed NTFS sub-seconds .0000000)
        ts_check = check_zeroed_subseconds(full_path)
        if ts_check.get("suspicious"):
            self._add_finding(
                "HIGH",
                "TIMESTOMPING_SUSPECTED",
                "Zeroed Sub-Second NTFS Timestamps (Timestomping Heuristic)",
                f"Flagged binary has exact .0000000 sub-second Creation ({ts_check['creation_utc']}) and Write ({ts_check['write_utc']}) timestamps.",
                full_path,
            )
