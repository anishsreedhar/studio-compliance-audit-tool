"""Enterprise Network Fleet Discovery & Remote Compliance Orchestrator (StudioSAM v2.8.0).

Strictly uses standard, sanctioned Windows administration protocols:
  - Discovery : Active Directory LDAP (ADSI), local/custom CIDR TCP probes (445/5985), hosts.txt
  - Execution : Auto-cascade per workstation:
      1. WinRM / PowerShell Remoting (zero Kerberos double-hop: local stage + pull back)
      2. SMB ADMIN$ + one-shot Remote Scheduled Task (SYSTEM, zero double-hop)
      3. Agentless Read-Only Remote SMB (\\<HOST>\C$) + Remote Registry (ShimCache/Uninstall/BAM/Env/Firewall) + Remote Event Logs
  - Never bypasses authentication or access controls; reports ACCESS_DENIED / OFFLINE cleanly.
"""

from __future__ import annotations

import concurrent.futures
import fnmatch
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import winreg
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import psutil

from . import __version__
from .config import (
    BENIGN_TOOL_EXES,
    LICENSE_ENV_VARS,
    OFFICIAL_INSTALLER_TOKENS,
    PRIORITY_VENDORS,
    VENDOR_DOMAINS,
    VENDOR_KEYWORDS,
    classify_vendor,
    match_crack_pattern,
)
from .endpoint_audit import EndpointAuditor
from .report_aggregator import aggregate_reports
from .software_history import _major_version, _normalize_adobe_version, extract_priority_version
from .win_utils import (
    fast_authenticode_check,
    filetime_to_datetime,
    parse_shimcache_entries,
    run_readonly_cmd,
)

LogCallback = Callable[[str], None]
ProgressCallback = Callable[[int, str], None]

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


@dataclass
class HostTarget:
    hostname: str
    ip: str = ""
    source: str = ""
    smb_open: bool = False
    winrm_open: bool = False
    online: bool = False


# ==============================================================================
# 1. Network Host Discovery (AD + Subnet/CIDR + hosts.txt)
# ==============================================================================

def _tcp_port_open(host: str, port: int, timeout: float = 0.45) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        return sock.connect_ex((host, port)) == 0
    except OSError:
        return False
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _resolve_hostname(ip: str) -> str:
    try:
        name, _, _ = socket.gethostbyaddr(ip)
        short = name.split(".")[0].strip()
        return short.upper() if short else ip
    except OSError:
        return ip


def _resolve_ip(host: str) -> str:
    try:
        return socket.gethostbyname(host)
    except OSError:
        return ""


def _local_identities() -> set[str]:
    ids: set[str] = {"LOCALHOST", "127.0.0.1"}
    try:
        h = socket.gethostname().upper()
        ids.add(h)
        ids.add(socket.getfqdn().upper())
    except OSError:
        pass
    try:
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if a.family == socket.AF_INET and a.address:
                    ids.add(a.address)
    except Exception:
        pass
    return ids


def detect_local_cidrs() -> list[str]:
    """Auto-detect active IPv4 local network CIDRs (capped to /22 max per NIC for safety)."""
    cidrs: list[str] = []
    seen: set[str] = set()
    try:
        stats = psutil.net_if_stats()
        for nic, addrs in psutil.net_if_addrs().items():
            st = stats.get(nic)
            if st and not st.isup:
                continue
            low_nic = nic.lower()
            if any(skip in low_nic for skip in ("loopback", "wsl", "vethernet", "docker", "virtualbox", "vmware", "tailscale", "zerotier")):
                continue
            for a in addrs:
                if a.family != socket.AF_INET or not a.address or not a.netmask:
                    continue
                ip_str = a.address
                if ip_str.startswith("127.") or ip_str.startswith("169.254."):
                    continue
                try:
                    net = ipaddress.IPv4Network(f"{ip_str}/{a.netmask}", strict=False)
                    # Cap large corporate /16 or /8 masks to /24 around this host so auto-scan stays fast
                    if net.prefixlen < 22:
                        net = ipaddress.IPv4Network(f"{ip_str}/24", strict=False)
                    c = str(net)
                    if c not in seen:
                        seen.add(c)
                        cidrs.append(c)
                except ValueError:
                    continue
    except Exception:
        pass
    return cidrs


def discover_ad_computers(log: LogCallback) -> list[HostTarget]:
    """Query Active Directory via built-in Windows ADSI (no RSAT module required)."""
    ps_script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "try {"
        "  $s = New-Object System.DirectoryServices.DirectorySearcher;"
        "  $s.Filter = '(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))';"
        "  $s.PageSize = 500;"
        "  [void]$s.PropertiesToLoad.Add('name');"
        "  [void]$s.PropertiesToLoad.Add('dnshostname');"
        "  [void]$s.PropertiesToLoad.Add('operatingsystem');"
        "  foreach ($r in $s.FindAll()) {"
        "    $n = [string]$r.Properties['name'][0];"
        "    $os = [string]$r.Properties['operatingsystem'][0];"
        "    if ($os -and ($os -notmatch 'Windows')) { continue }"
        "    if ($n) { Write-Output $n }"
        "  }"
        "} catch { Write-Output ('__AD_ERR__:' + $_.Exception.Message) }"
    )
    rc, out, _ = run_readonly_cmd(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
        timeout=30,
    )
    targets: list[HostTarget] = []
    if rc != 0 and not out.strip():
        log("[*] Active Directory discovery unavailable (machine may not be domain-joined).")
        return targets
    for line in out.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("__AD_ERR__:"):
            log(f"[*] Active Directory query skipped: {s.replace('__AD_ERR__:', '').strip()}")
            return []
        targets.append(HostTarget(hostname=s.upper(), source="ActiveDirectory"))
    log(f"[+] Active Directory discovered {len(targets)} enabled Windows computer accounts.")
    return targets


def discover_subnet_hosts(
    cidrs: list[str],
    log: LogCallback,
    stop_event: threading.Event | None = None,
    timeout: float = 0.45,
) -> list[HostTarget]:
    """Multithreaded TCP 445 (SMB) + 5985 (WinRM) sweep across one or more IPv4 CIDRs."""
    ips: list[str] = []
    for raw in cidrs:
        for token in re.split(r"[,;\s]+", raw.strip()):
            if not token:
                continue
            try:
                net = ipaddress.IPv4Network(token, strict=False)
                if net.num_addresses > 4096:
                    log(f"[!] Skipping oversized subnet {token} ({net.num_addresses} IPs); specify /22 or smaller.")
                    continue
                if net.num_addresses == 1:
                    ips.append(str(net.network_address))
                else:
                    ips.extend(str(ip) for ip in net.hosts())
            except ValueError:
                log(f"[!] Invalid CIDR/IP skipped: {token}")

    if not ips:
        return []

    log(f"[*] Sweeping {len(ips)} IP(s) across {', '.join(cidrs)} for Windows SMB (445) / WinRM (5985)...")
    found: list[HostTarget] = []
    lock = threading.Lock()

    def _probe(ip: str) -> None:
        if stop_event and stop_event.is_set():
            return
        smb = _tcp_port_open(ip, 445, timeout)
        winrm = _tcp_port_open(ip, 5985, timeout) if smb or timeout <= 0.5 else False
        if not smb and not winrm:
            winrm = _tcp_port_open(ip, 5985, timeout)
        if smb or winrm:
            hname = _resolve_hostname(ip)
            with lock:
                found.append(
                    HostTarget(
                        hostname=hname.upper(),
                        ip=ip,
                        source="SubnetSweep",
                        smb_open=smb,
                        winrm_open=winrm,
                        online=True,
                    )
                )

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(64, max(8, len(ips)))) as ex:
        list(ex.map(_probe, ips))

    log(f"[+] Subnet sweep found {len(found)} live Windows host(s).")
    return found


def load_hosts_file(path: str | Path, log: LogCallback) -> list[HostTarget]:
    p = Path(path)
    if not p.is_file():
        log(f"[!] Hosts file not found: {p}")
        return []
    targets: list[HostTarget] = []
    for raw in p.read_text(encoding="utf-8-sig", errors="ignore").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        targets.append(HostTarget(hostname=line.upper(), source=f"File:{p.name}"))
    log(f"[+] Loaded {len(targets)} target(s) from {p.name}.")
    return targets


def discover_network_hosts(
    use_ad: bool = True,
    use_auto_subnet: bool = True,
    custom_cidrs: list[str] | None = None,
    hosts_file: str | None = None,
    explicit_hosts: list[str] | None = None,
    include_patterns: list[str] | None = None,
    exclude_patterns: list[str] | None = None,
    log_cb: LogCallback | None = None,
    stop_event: threading.Event | None = None,
) -> list[HostTarget]:
    """Combined multi-source discovery with deduplication, glob filtering, and live port probing."""
    log = log_cb or print
    by_key: dict[str, HostTarget] = {}

    def _merge(item: HostTarget) -> None:
        key = item.hostname.upper()
        prev = by_key.get(key)
        if prev is None:
            by_key[key] = item
        else:
            if not prev.ip and item.ip:
                prev.ip = item.ip
            prev.smb_open = prev.smb_open or item.smb_open
            prev.winrm_open = prev.winrm_open or item.winrm_open
            prev.online = prev.online or item.online
            if item.source and item.source not in prev.source:
                prev.source = f"{prev.source},{item.source}"

    if use_ad and not (stop_event and stop_event.is_set()):
        for t in discover_ad_computers(log):
            _merge(t)

    cidrs_to_scan: list[str] = []
    if custom_cidrs:
        cidrs_to_scan.extend(c for c in custom_cidrs if c.strip())
    elif use_auto_subnet:
        auto = detect_local_cidrs()
        if auto:
            log(f"[*] Auto-detected local subnet(s): {', '.join(auto)}")
            cidrs_to_scan.extend(auto)

    if cidrs_to_scan and not (stop_event and stop_event.is_set()):
        for t in discover_subnet_hosts(cidrs_to_scan, log, stop_event=stop_event):
            _merge(t)

    if hosts_file and not (stop_event and stop_event.is_set()):
        for t in load_hosts_file(hosts_file, log):
            _merge(t)

    if explicit_hosts:
        for h in explicit_hosts:
            for tok in re.split(r"[,;\s]+", h.strip()):
                if tok:
                    _merge(HostTarget(hostname=tok.upper(), source="CLI"))

    # Apply include/exclude hostname glob filters
    inc = [p.strip().upper() for p in (include_patterns or []) if p.strip()]
    exc = [p.strip().upper() for p in (exclude_patterns or []) if p.strip()]
    filtered: list[HostTarget] = []
    for t in by_key.values():
        hn = t.hostname.upper()
        if inc and not any(fnmatch.fnmatch(hn, pat) for pat in inc):
            continue
        if exc and any(fnmatch.fnmatch(hn, pat) for pat in exc):
            continue
        filtered.append(t)

    # Probe any unprobed targets (AD / hosts.txt / CLI) for IP + SMB(445) + WinRM(5985)
    local_ids = _local_identities()
    need_probe = [t for t in filtered if not t.online]
    if need_probe and not (stop_event and stop_event.is_set()):
        log(f"[*] Probing reachability (SMB 445 / WinRM 5985) on {len(need_probe)} host(s)...")

        def _probe_target(t: HostTarget) -> None:
            if stop_event and stop_event.is_set():
                return
            ip = t.ip or _resolve_ip(t.hostname)
            t.ip = ip
            addr = ip or t.hostname
            t.smb_open = _tcp_port_open(addr, 445, 0.6)
            t.winrm_open = _tcp_port_open(addr, 5985, 0.6)
            is_local = t.hostname.upper() in local_ids or (ip and ip in local_ids)
            t.online = bool(t.smb_open or t.winrm_open or is_local)

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(48, max(8, len(need_probe)))) as ex:
            list(ex.map(_probe_target, need_probe))

    # Deduplicate entries where one is IP and another resolved to hostname with same IP
    dedup_by_ip: dict[str, HostTarget] = {}
    final_hosts: list[HostTarget] = []
    for t in sorted(filtered, key=lambda x: (not x.online, x.hostname)):
        if t.ip:
            prev = dedup_by_ip.get(t.ip)
            if prev is not None:
                # Prefer real hostname over bare IP string
                if prev.hostname == prev.ip and t.hostname != t.ip:
                    prev.hostname = t.hostname
                prev.smb_open = prev.smb_open or t.smb_open
                prev.winrm_open = prev.winrm_open or t.winrm_open
                prev.online = prev.online or t.online
                if t.source not in prev.source:
                    prev.source = f"{prev.source},{t.source}"
                continue
            dedup_by_ip[t.ip] = t
        final_hosts.append(t)

    online_cnt = sum(1 for h in final_hosts if h.online)
    log(f"[+] Discovery complete: {len(final_hosts)} total target(s), {online_cnt} online (SMB/WinRM reachable).")
    return final_hosts


# ==============================================================================
# 2. Remote Execution Engines (Stage 1: WinRM | Stage 2: SMB+Schtasks | Stage 3: Agentless SMB)
# ==============================================================================

def resolve_agent_exe(explicit_path: str | None = None) -> Path | None:
    """Locate standalone StudioComplianceAudit.exe for staging onto remote hosts."""
    if explicit_path:
        p = Path(explicit_path)
        return p if p.is_file() else None
    if getattr(sys, "frozen", False):
        p = Path(sys.executable).resolve()
        return p if p.is_file() else None
    root = Path(__file__).resolve().parent.parent
    for cand in (
        root / "dist_mom" / "StudioComplianceAudit.exe",
        root / "dist" / "StudioComplianceAudit.exe",
    ):
        if cand.is_file():
            return cand
    return None


def _build_remote_cli_args(
    priority_only: bool,
    deep_drive_scan: bool,
    skip_event_logs: bool,
    reformat_days: int,
) -> str:
    parts = [
        "full",
        "--no-per-host-subdir",
        "--output-dir",
        r"C:\Windows\Temp\StudioSAM_Out",
        "--reformat-days",
        str(reformat_days),
    ]
    parts.append("--priority-only" if priority_only else "--no-priority-only")
    if not deep_drive_scan:
        parts.append("--no-deep-scan")
    if skip_event_logs:
        parts.append("--skip-event-logs")
    return " ".join(parts)


def run_remote_winrm(
    target: HostTarget,
    agent_exe: Path,
    host_out_dir: Path,
    priority_only: bool,
    deep_drive_scan: bool,
    skip_event_logs: bool,
    reformat_days: int,
    timeout_sec: int,
    log: LogCallback,
) -> tuple[bool, str, dict[str, Any] | None]:
    """Stage & execute StudioComplianceAudit.exe over WinRM (zero Kerberos double-hop)."""
    host = target.hostname
    host_out_dir.mkdir(parents=True, exist_ok=True)
    cli_args = _build_remote_cli_args(priority_only, deep_drive_scan, skip_event_logs, reformat_days)
    exe_esc = str(agent_exe).replace("'", "''")
    out_esc = str(host_out_dir).replace("'", "''")
    host_esc = host.replace("'", "''")

    ps = (
        "$ErrorActionPreference='Stop';"
        f"$s = New-PSSession -ComputerName '{host_esc}' -ErrorAction Stop;"
        "try {"
        "  Invoke-Command -Session $s -ScriptBlock {"
        "    New-Item -ItemType Directory -Force 'C:\\Windows\\Temp\\StudioSAM_Stage','C:\\Windows\\Temp\\StudioSAM_Out' | Out-Null"
        "  };"
        f"  Copy-Item -Path '{exe_esc}' -Destination 'C:\\Windows\\Temp\\StudioSAM_Stage\\StudioComplianceAudit.exe' -ToSession $s -Force;"
        "  Invoke-Command -Session $s -ScriptBlock {"
        f"    & 'C:\\Windows\\Temp\\StudioSAM_Stage\\StudioComplianceAudit.exe' {cli_args} | Out-Null;"
        "  };"
        f"  Copy-Item -Path 'C:\\Windows\\Temp\\StudioSAM_Out\\*' -Destination '{out_esc}' -FromSession $s -Force;"
        "  Write-Output '__WINRM_OK__';"
        "} finally {"
        "  try { Invoke-Command -Session $s -ScriptBlock { Remove-Item -Recurse -Force 'C:\\Windows\\Temp\\StudioSAM_Stage','C:\\Windows\\Temp\\StudioSAM_Out' -ErrorAction SilentlyContinue } } catch {};"
        "  Remove-PSSession $s -ErrorAction SilentlyContinue;"
        "}"
    )

    rc, out, err = run_readonly_cmd(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
        timeout=timeout_sec,
    )
    if rc == 0 and "__WINRM_OK__" in out:
        report = _load_host_json(host_out_dir)
        if report is not None:
            return True, "WINRM_FULL", report
    reason = (err or out or f"WinRM exit {rc}").strip().splitlines()[-1][:180] if (err or out) else f"WinRM exit {rc}"
    return False, f"WINRM_FAILED:{reason}", None


def run_remote_schtasks(
    target: HostTarget,
    agent_exe: Path,
    host_out_dir: Path,
    priority_only: bool,
    deep_drive_scan: bool,
    skip_event_logs: bool,
    reformat_days: int,
    timeout_sec: int,
    log: LogCallback,
    stop_event: threading.Event | None = None,
) -> tuple[bool, str, dict[str, Any] | None]:
    """Stage via SMB ADMIN$ + run one-shot SYSTEM Scheduled Task (works when WinRM is off)."""
    host = target.hostname
    unc_stage = Path(f"\\\\{host}\\ADMIN$\\Temp\\StudioSAM_Stage")
    unc_out = Path(f"\\\\{host}\\ADMIN$\\Temp\\StudioSAM_Out")
    task_name = "StudioSAM_Audit_Once"
    cli_args = _build_remote_cli_args(priority_only, deep_drive_scan, skip_event_logs, reformat_days)

    try:
        unc_stage.mkdir(parents=True, exist_ok=True)
        unc_out.mkdir(parents=True, exist_ok=True)
    except PermissionError:
        return False, "ACCESS_DENIED", None
    except OSError as exc:
        return False, f"SMB_STAGE_ERR:{exc}", None

    try:
        shutil.copy2(agent_exe, unc_stage / "StudioComplianceAudit.exe")
        runner_bat = (
            "@echo off\r\n"
            f"\"C:\\Windows\\Temp\\StudioSAM_Stage\\StudioComplianceAudit.exe\" {cli_args}\r\n"
            "echo %ERRORLEVEL% > \"C:\\Windows\\Temp\\StudioSAM_Out\\_done.flag\"\r\n"
        )
        (unc_stage / "run_once.bat").write_bytes(runner_bat.encode("ascii"))
        done_flag = unc_out / "_done.flag"
        if done_flag.exists():
            done_flag.unlink()

        rc_create, out_c, err_c = run_readonly_cmd(
            [
                "schtasks", "/Create",
                "/S", host,
                "/TN", task_name,
                "/TR", r"cmd.exe /c C:\Windows\Temp\StudioSAM_Stage\run_once.bat",
                "/SC", "ONCE",
                "/ST", "00:00",
                "/RU", "SYSTEM",
                "/RL", "HIGHEST",
                "/F",
            ],
            timeout=25,
        )
        if rc_create != 0:
            msg = (err_c or out_c or "").strip().replace("\n", " ")[:160]
            if "access is denied" in msg.lower():
                return False, "ACCESS_DENIED", None
            return False, f"SCHTASKS_CREATE_ERR:{msg}", None

        rc_run, out_r, err_r = run_readonly_cmd(
            ["schtasks", "/Run", "/S", host, "/TN", task_name],
            timeout=20,
        )
        if rc_run != 0:
            msg = (err_r or out_r or "").strip().replace("\n", " ")[:160]
            return False, f"SCHTASKS_RUN_ERR:{msg}", None

        deadline = time.monotonic() + timeout_sec
        while time.monotonic() < deadline:
            if stop_event and stop_event.is_set():
                return False, "CANCELLED", None
            if done_flag.exists():
                break
            time.sleep(2.0)

        if not done_flag.exists():
            return False, "TIMEOUT", None

        host_out_dir.mkdir(parents=True, exist_ok=True)
        for f in unc_out.iterdir():
            if f.is_file() and f.name != "_done.flag":
                try:
                    shutil.copy2(f, host_out_dir / f.name)
                except OSError:
                    pass

        report = _load_host_json(host_out_dir)
        if report is not None:
            return True, "SCHTASKS_FULL", report
        return False, "NO_REPORT_GENERATED", None
    except PermissionError:
        return False, "ACCESS_DENIED", None
    except OSError as exc:
        return False, f"SCHTASKS_IO_ERR:{exc}", None
    finally:
        run_readonly_cmd(["schtasks", "/Delete", "/S", host, "/TN", task_name, "/F"], timeout=15)
        for d in (unc_stage, unc_out):
            try:
                if d.exists():
                    shutil.rmtree(d, ignore_errors=True)
            except OSError:
                pass


def _load_host_json(host_out_dir: Path) -> dict[str, Any] | None:
    for jp in sorted(host_out_dir.glob("*_audit_report.json")):
        try:
            return json.loads(jp.read_text(encoding="utf-8-sig"))
        except Exception:
            continue
    return None


# ==============================================================================
# 3. Stage 3: Strictly Read-Only Agentless Remote Scan (SMB C$ + Remote Registry + Remote Evtx)
# ==============================================================================

def run_remote_agentless_smb(
    target: HostTarget,
    host_out_dir: Path,
    priority_only: bool = True,
    skip_event_logs: bool = False,
    reformat_days: int = 7,
    log: LogCallback | None = None,
) -> tuple[bool, str, dict[str, Any] | None]:
    """
    100% Read-Only agentless scan over \\<HOST>\C$ + Remote Registry + Remote wevtutil.
    Drops NOTHING and executes NOTHING on the target workstation.
    """
    log = log or (lambda _: None)
    host = target.hostname
    start = datetime.now(timezone.utc)
    c_root = Path(f"\\\\{host}\\C$")

    # Verify SMB C$ administrative share readability first
    try:
        if not (c_root / "Windows").exists():
            return False, "SMB_CSHARE_UNAVAILABLE", None
    except PermissionError:
        return False, "ACCESS_DENIED", None
    except OSError as exc:
        if getattr(exc, "winerror", 0) in (5, 1326, 86):
            return False, "ACCESS_DENIED", None
        return False, f"SMB_UNREACHABLE:{exc}", None

    findings: list[dict[str, Any]] = []
    warnings: list[str] = [
        "Agentless Remote SMB + Remote Registry scan (no code executed on target). "
        "Live process memory and VSS shadow copies require full WinRM/Remote Task execution."
    ]
    af_status: dict[str, Any] = {}
    os_caption = ""
    os_install_iso = ""
    os_age_days: int | None = None

    def add_finding(sev: str, cat: str, ind: str, det: str, ev: str = "") -> None:
        vendor, is_prio = classify_vendor(f"{ind} {det} {ev}")
        if priority_only and not is_prio and cat not in _TAMPER_CATEGORIES:
            return
        findings.append(
            {
                "severity": sev,
                "vendor": vendor,
                "priority_vendor": is_prio,
                "category": cat,
                "indicator": ind,
                "detail": det,
                "evidence_path": ev,
            }
        )

    # Software history tracking (Installed vs Historical/Uninstalled)
    installed_keys: set[tuple[str, str, str]] = set()
    sw_records: dict[tuple[str, str, str], dict[str, Any]] = {}

    def record_sw(vendor: str, product: str, raw_ver: str, source: str, ev_path: str, is_installed: bool = False, last_seen: str = "") -> None:
        ver = _normalize_adobe_version(product, raw_ver) if vendor == "Adobe" else raw_ver
        maj = _major_version(ver)
        k = (vendor, product, maj)
        if is_installed:
            installed_keys.add(k)
        rec = sw_records.get(k)
        if rec is None:
            rec = {
                "vendor": vendor,
                "product": product,
                "version": ver,
                "major_version": maj,
                "status": "INSTALLED" if is_installed else "UNINSTALLED",
                "sources": [],
                "evidence_paths": [],
                "last_seen": last_seen,
            }
            sw_records[k] = rec
        if is_installed:
            rec["status"] = "INSTALLED"
        if source not in rec["sources"]:
            rec["sources"].append(source)
        if ev_path and ev_path not in rec["evidence_paths"] and len(rec["evidence_paths"]) < 5:
            rec["evidence_paths"].append(ev_path)
        if last_seen and (not rec["last_seen"] or last_seen > rec["last_seen"]):
            rec["last_seen"] = last_seen

    # --- A. Hosts File Sinkhole Check ---
    hosts_file = c_root / "Windows" / "System32" / "drivers" / "etc" / "hosts"
    try:
        if hosts_file.is_file():
            for ln, line in enumerate(hosts_file.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                tr = line.strip()
                if not tr or tr.startswith("#"):
                    continue
                low = tr.lower()
                for dom in VENDOR_DOMAINS:
                    if dom in low:
                        add_finding(
                            "CRITICAL",
                            "NETWORK_TAMPERING",
                            "Hosts File Activation/Telemetry Sinkhole",
                            f"Line {ln}: Vendor domain '{dom}' redirected in hosts file: {tr}",
                            str(hosts_file),
                        )
                        break
    except OSError:
        pass

    # --- B. SideFX Keygen License File Check ---
    sidefx_keys = c_root / "Windows" / "keys" / "licenses"
    try:
        if sidefx_keys.is_file():
            txt = sidefx_keys.read_text(encoding="utf-8", errors="ignore")
            if re.search(r"(?:X-FORCE|XF-SIDEFX|MAGNITUDE|AMPED|CGPERSIA|TEAM\s+VR|CRACK|KEYGEN|00000000)", txt, re.I):
                add_finding(
                    "CRITICAL",
                    "ROGUE_LICENSE_FILE",
                    "SideFX Houdini Keygen License File Detected",
                    "Suspicious keygen/release-group signature found inside C:\\Windows\\keys\\licenses.",
                    str(sidefx_keys),
                )
    except OSError:
        pass

    # --- C. Remote Registry (Uninstall, OS InstallDate, Firewall, License Env, ShimCache, BAM) ---
    reg_connected = False
    try:
        hklm = winreg.ConnectRegistry(f"\\\\{host}", winreg.HKEY_LOCAL_MACHINE)
        reg_connected = True
        try:
            # 1. OS Info & InstallDate
            try:
                with winreg.OpenKey(hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
                    os_caption = str(winreg.QueryValueEx(k, "ProductName")[0])
                    inst_epoch = int(winreg.QueryValueEx(k, "InstallDate")[0])
                    dt = datetime.fromtimestamp(inst_epoch, tz=timezone.utc)
                    os_install_iso = dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                    os_age_days = max(0, int((datetime.now(timezone.utc) - dt).total_seconds() // 86400))
                    af_status["os_install_age_days"] = os_age_days
                    if os_age_days <= reformat_days:
                        add_finding(
                            "HIGH",
                            "RECENT_OS_REFORMAT",
                            f"Recent OS Reinstall/Reformat Detected ({os_age_days} days ago)",
                            f"Remote OS InstallDate is {os_install_iso} (within {reformat_days}-day threshold).",
                            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\InstallDate",
                        )
            except OSError:
                pass

            # 2. Installed Software Baseline (Uninstall)
            for uninst_sub in (
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            ):
                try:
                    with winreg.OpenKey(hklm, uninst_sub) as uk:
                        i = 0
                        while True:
                            try:
                                subname = winreg.EnumKey(uk, i)
                                i += 1
                            except OSError:
                                break
                            try:
                                with winreg.OpenKey(uk, subname) as sk:
                                    dn = str(winreg.QueryValueEx(sk, "DisplayName")[0])
                                    dv = ""
                                    try:
                                        dv = str(winreg.QueryValueEx(sk, "DisplayVersion")[0])
                                    except OSError:
                                        pass
                                    ext = extract_priority_version(f"{dn} {dv}")
                                    if ext:
                                        record_sw(ext[0], ext[1], ext[2], "Remote Registry Uninstall", f"{uninst_sub}\\{subname}", is_installed=True)
                                    ck = match_crack_pattern(dn)
                                    if ck:
                                        add_finding(
                                            "CRITICAL",
                                            "CRACK_INSTALLED_APP",
                                            f"Piracy/Crack Entry in Installed Programs ({ck})",
                                            f"DisplayName='{dn}'",
                                            f"HKLM\\{uninst_sub}\\{subname}",
                                        )
                            except OSError:
                                pass
                except OSError:
                    pass

            # 3. License Environment Variable Hijacks
            try:
                with winreg.OpenKey(hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment") as ek:
                    i = 0
                    while True:
                        try:
                            ename, eval_, _ = winreg.EnumValue(ek, i)
                            i += 1
                        except OSError:
                            break
                        if ename.upper() in LICENSE_ENV_VARS:
                            val_s = str(eval_)
                            if re.search(r"(?:127\.0\.0\.1|localhost|0\.0\.0\.0|\.lic\b)", val_s, re.I) and "sesi" not in ename.lower():
                                add_finding(
                                    "HIGH",
                                    "LICENSE_ENV_HIJACK",
                                    f"Local/Loopback License Env Override ({ename})",
                                    f"{ename}={val_s}",
                                    r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
                                )
            except OSError:
                pass

            # 4. Outbound Firewall Block Rules
            try:
                with winreg.OpenKey(hklm, r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules") as fk:
                    i = 0
                    while True:
                        try:
                            _, fval, _ = winreg.EnumValue(fk, i)
                            i += 1
                        except OSError:
                            break
                        if not isinstance(fval, str) or "Action=Block" not in fval or "Dir=Out" not in fval or "Active=TRUE" not in fval:
                            continue
                        low_f = fval.lower()
                        if any(k in low_f for k in VENDOR_KEYWORDS) or match_crack_pattern(fval):
                            add_finding(
                                "HIGH",
                                "FIREWALL_BLOCK_RULE",
                                "Outbound Firewall Block Rule for Commercial DCC",
                                fval[:260],
                                r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules",
                            )
            except OSError:
                pass

            # 5. Remote ShimCache (AppCompatCache) -> Cracks + Uninstalled Historical Priority Software!
            try:
                with winreg.OpenKey(hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache") as sck:
                    raw_sc, _ = winreg.QueryValueEx(sck, "AppCompatCache")
                    if isinstance(raw_sc, bytes):
                        entries = parse_shimcache_entries(raw_sc)
                        af_status["shimcache_entries"] = len(entries)
                        if len(entries) < 5:
                            add_finding(
                                "HIGH",
                                "ANTI_FORENSIC_TAMPERING",
                                f"Suspiciously Sparse/Cleared ShimCache ({len(entries)} entries)",
                                "Remote AppCompatCache contains abnormally few entries.",
                                r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache",
                            )
                        for epath, mtime_iso in entries:
                            ck = match_crack_pattern(epath)
                            if ck and not any(b in epath.lower() for b in BENIGN_TOOL_EXES):
                                add_finding(
                                    "CRITICAL",
                                    "SHIMCACHE_CRACK_TRACE",
                                    f"Crack/Keygen Binary Recorded in Remote ShimCache ({ck})",
                                    f"Executed/staged binary: {epath} (mtime={mtime_iso})",
                                    epath,
                                )
                            ext = extract_priority_version(epath)
                            if ext:
                                record_sw(ext[0], ext[1], ext[2], "Remote ShimCache", epath, is_installed=False, last_seen=mtime_iso)
            except OSError:
                pass

            # 6. Remote BAM/DAM Execution Traces
            try:
                with winreg.OpenKey(hklm, r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings") as bk:
                    i = 0
                    while True:
                        try:
                            sid = winreg.EnumKey(bk, i)
                            i += 1
                        except OSError:
                            break
                        try:
                            with winreg.OpenKey(bk, sid) as sk:
                                j = 0
                                while True:
                                    try:
                                        bpath, bval, _ = winreg.EnumValue(sk, j)
                                        j += 1
                                    except OSError:
                                        break
                                    if not isinstance(bpath, str) or "\\" not in bpath:
                                        continue
                                    ts_iso = ""
                                    if isinstance(bval, bytes) and len(bval) >= 8:
                                        dt = filetime_to_datetime(int.from_bytes(bval[:8], "little"))
                                        if dt:
                                            ts_iso = dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                                    ck = match_crack_pattern(bpath)
                                    if ck and not any(b in bpath.lower() for b in BENIGN_TOOL_EXES):
                                        add_finding(
                                            "CRITICAL",
                                            "BAM_CRACK_EXECUTION",
                                            f"Crack/Keygen Execution in Remote BAM ({ck})",
                                            f"Path: {bpath} | LastRun={ts_iso}",
                                            bpath,
                                        )
                                    ext = extract_priority_version(bpath)
                                    if ext:
                                        record_sw(ext[0], ext[1], ext[2], "Remote BAM", bpath, is_installed=False, last_seen=ts_iso)
                        except OSError:
                            pass
            except OSError:
                pass
        finally:
            try:
                winreg.CloseKey(hklm)
            except OSError:
                pass
    except OSError as exc:
        warnings.append(f"Remote Registry service unavailable on {host} ({exc}); SMB-only checks used.")

    af_status["remote_registry_connected"] = reg_connected

    # --- D. Remote Program Files Baseline + Targeted Priority Crack/Unsigned DLL Checks ---
    for pf_name in ("Program Files", "Program Files (x86)"):
        pf_dir = c_root / pf_name
        try:
            if not pf_dir.is_dir():
                continue
            for entry in os.scandir(pf_dir):
                if not entry.is_dir(follow_symlinks=False):
                    continue
                low_d = entry.name.lower()
                if not any(v in low_d for v in ("adobe", "autodesk", "foundry", "nuke", "side effects", "houdini", "mari", "katana")):
                    continue
                ext = extract_priority_version(entry.path)
                if ext:
                    record_sw(ext[0], ext[1], ext[2], "Remote Program Files", entry.path, is_installed=True)
                # Inspect up to 2 levels deep inside priority vendor folders
                try:
                    for sub in os.scandir(entry.path):
                        ext2 = extract_priority_version(sub.path)
                        if ext2 and sub.is_dir(follow_symlinks=False):
                            record_sw(ext2[0], ext2[1], ext2[2], "Remote Program Files", sub.path, is_installed=True)
                        # Check Adobe patched targets & crack filenames inside vendor folder
                        scan_targets = [sub.path] if sub.is_dir(follow_symlinks=False) else []
                        if sub.is_file(follow_symlinks=False):
                            _check_remote_file_quick(sub.path, sub.name, add_finding)
                        for sd in scan_targets:
                            try:
                                for f in os.scandir(sd):
                                    if f.is_file(follow_symlinks=False):
                                        _check_remote_file_quick(f.path, f.name, add_finding)
                            except OSError:
                                pass
                except OSError:
                    pass
        except OSError:
            pass

    # --- E. Remote Prefetch Inspection ---
    pf_win = c_root / "Windows" / "Prefetch"
    try:
        if pf_win.is_dir():
            pf_files = [e for e in os.scandir(pf_win) if e.name.lower().endswith(".pf")]
            af_status["prefetch_file_count"] = len(pf_files)
            if len(pf_files) < 10:
                add_finding(
                    "HIGH",
                    "ANTI_FORENSIC_TAMPERING",
                    f"Suspiciously Sparse Remote Prefetch Folder ({len(pf_files)} files)",
                    f"Only {len(pf_files)} .pf files present in \\\\{host}\\C$\\Windows\\Prefetch.",
                    str(pf_win),
                )
            for pf in pf_files:
                ck = match_crack_pattern(pf.name)
                if ck and not any(b in pf.name.lower() for b in BENIGN_TOOL_EXES):
                    add_finding(
                        "CRITICAL",
                        "PREFETCH_CRACK_EXECUTION",
                        f"Crack/Keygen Tool Executed (Remote Prefetch: {ck})",
                        f"Prefetch file: {pf.name}",
                        pf.path,
                    )
                ext = extract_priority_version(pf.name)
                if ext:
                    record_sw(ext[0], ext[1], ext[2], "Remote Prefetch", pf.path, is_installed=False)
    except OSError:
        af_status["prefetch_file_count"] = "ACCESS_DENIED"

    # --- F. Remote Users AppData / Desktop / Downloads Residue & Crack Sweep ---
    users_dir = c_root / "Users"
    try:
        if users_dir.is_dir():
            for u in os.scandir(users_dir):
                if not u.is_dir(follow_symlinks=False) or u.name.lower() in ("public", "default", "default user", "all users"):
                    continue
                # Check Desktop & Downloads for crack tools/archives (top 2 levels)
                for sub_name in ("Desktop", "Downloads"):
                    udir = Path(u.path) / sub_name
                    try:
                        if not udir.is_dir():
                            continue
                        for item in os.scandir(udir):
                            low_n = item.name.lower()
                            ck = match_crack_pattern(item.name)
                            if ck and low_n not in BENIGN_TOOL_EXES:
                                if not any(tok in low_n for tok in OFFICIAL_INSTALLER_TOKENS):
                                    add_finding(
                                        "CRITICAL" if item.is_file(follow_symlinks=False) else "HIGH",
                                        "STAGED_CRACK_ARTIFACT",
                                        f"Crack/Keygen Artifact in User {sub_name} ({ck})",
                                        f"Found '{item.name}' under user '{u.name}'",
                                        item.path,
                                    )
                    except OSError:
                        pass
                # Check AppData\Roaming priority vendor folders for uninstalled version residue
                for rel in (
                    r"AppData\Roaming\Adobe",
                    r"AppData\Roaming\Autodesk",
                    r"AppData\Roaming\Foundry",
                    r"AppData\Local\Foundry",
                    r"Documents",
                ):
                    rdir = Path(u.path) / rel
                    try:
                        if not rdir.is_dir():
                            continue
                        for sub in os.scandir(rdir):
                            if not sub.is_dir(follow_symlinks=False):
                                continue
                            ext = extract_priority_version(sub.path)
                            if ext:
                                record_sw(ext[0], ext[1], ext[2], "Remote AppData/Docs Residue", sub.path, is_installed=False)
                            elif sub.name.lower() in ("after effects", "premiere pro", "photoshop", "illustrator", "maya", "nuke"):
                                try:
                                    for vsub in os.scandir(sub.path):
                                        if vsub.is_dir(follow_symlinks=False):
                                            ext_v = extract_priority_version(f"{sub.name} {vsub.name}")
                                            if ext_v:
                                                record_sw(ext_v[0], ext_v[1], ext_v[2], "Remote AppData/Docs Residue", vsub.path, is_installed=False)
                                except OSError:
                                    pass
                    except OSError:
                        pass
    except OSError:
        pass

    # --- G. Remote Event Logs (Security 1102/4616, System 104) ---
    if not skip_event_logs:
        for ch, ev_id, cat, title in (
            ("Security", 1102, "EVENT_LOG_CLEARED", "Security Audit Log Cleared (Event 1102)"),
            ("System", 104, "EVENT_LOG_CLEARED", "Windows Event Log Cleared (Event 104)"),
        ):
            rc, out, _ = run_readonly_cmd(
                ["wevtutil", "qe", ch, f"/r:{host}", f"/q:*[System[(EventID={ev_id})]]", "/c:3", "/rd:true", "/f:text"],
                timeout=15,
            )
            if rc == 0 and out.strip():
                add_finding(
                    "HIGH",
                    cat,
                    title,
                    f"Remote Event Log {ch} contains EventID {ev_id} on {host}.",
                    f"\\\\{host}\\EventLog\\{ch}",
                )

    # Finalize software history + raise MEDIUM finding for uninstalled historical priority versions
    sw_history = sorted(sw_records.values(), key=lambda x: (x["status"] != "UNINSTALLED", x["vendor"], x["product"], x["version"]))
    for s in sw_history:
        if s["status"] == "UNINSTALLED":
            add_finding(
                "MEDIUM",
                "HISTORICAL_SOFTWARE_UNINSTALLED",
                f"Previously Installed / Uninstalled Priority Software: {s['product']} {s['version']}",
                f"Historical traces found in [{', '.join(s['sources'])}]. Verify prior license coverage or re-image if unauthorized.",
                s["evidence_paths"][0] if s["evidence_paths"] else "",
            )

    # Build standard StudioSAM report schema
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    med = sum(1 for f in findings if f["severity"] == "MEDIUM")
    tamper_cnt = sum(1 for f in findings if f["category"] in _TAMPER_CATEGORIES)
    vendor_counts = {v: sum(1 for f in findings if f["vendor"] == v) for v in (*PRIORITY_VENDORS, "Other")}

    if crit > 0:
        status = "CRITICAL_VIOLATION"
    elif high > 0 or tamper_cnt > 0:
        status = "HIGH_RISK"
    elif med > 0:
        status = "REVIEW_REQUIRED"
    else:
        status = "COMPLIANT"

    report: dict[str, Any] = {
        "tool": "StudioSAM",
        "tool_version": __version__,
        "hostname": host,
        "ip_address": target.ip,
        "os_caption": os_caption or "Windows (Remote Agentless)",
        "os_install_date": os_install_iso,
        "os_install_age_days": os_age_days,
        "volume_serial_c": "",
        "logged_in_user": "",
        "is_admin": True,
        "scan_timestamp": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "duration_seconds": round((datetime.now(timezone.utc) - start).total_seconds(), 2),
        "audit_mode": "REMOTE_AGENTLESS_SMB",
        "deep_drive_scan": False,
        "priority_only": priority_only,
        "overall_status": status,
        "warnings": warnings,
        "anti_forensic_checks": af_status,
        "software_history": sw_history,
        "summary": {
            "critical": crit,
            "high": high,
            "medium": med,
            "anti_forensic_flags": tamper_cnt,
            "uninstalled_priority_versions": sum(1 for s in sw_history if s["status"] == "UNINSTALLED"),
            "installed_priority_versions": sum(1 for s in sw_history if s["status"] == "INSTALLED"),
            "priority_vendor_total": sum(vendor_counts[v] for v in PRIORITY_VENDORS),
            "by_vendor": vendor_counts,
            "total": len(findings),
        },
        "findings": findings,
    }

    host_out_dir.mkdir(parents=True, exist_ok=True)
    out_json = host_out_dir / f"{host}_audit_report.json"
    out_json.write_text(json.dumps(report, indent=2), encoding="utf-8")
    aggregate_reports(reports_dir=host_out_dir, log_cb=lambda _: None)
    return True, "AGENTLESS_SMB", report


_REMOTE_TAMPER_DLLS = frozenset(
    {
        "appspanelbl.dll",
        "afterfxlib.dll",
        "registration.dll",
        "amtlib.dll",
        "adlmint.dll",
        "adsknlm.dll",
        "rlm.dll",
    }
)


def _check_remote_file_quick(full_path: str, fname: str, add_finding: Callable[..., None]) -> None:
    low = fname.lower()
    if low in BENIGN_TOOL_EXES:
        return
    ck = match_crack_pattern(fname)
    if ck:
        add_finding(
            "CRITICAL",
            "CRACK_BINARY_IN_PROGRAM_FILES",
            f"Crack/Patcher File Inside Vendor Directory ({ck})",
            f"Suspicious file '{fname}' found in commercial software directory.",
            full_path,
        )
        return
    if low in _REMOTE_TAMPER_DLLS:
        sig = fast_authenticode_check(full_path)
        if sig["status"] not in ("Valid", "ExpiredCert", "SignedLargeBundle"):
            add_finding(
                "CRITICAL",
                "TAMPERED_VENDOR_DLL",
                f"Unsigned/Tampered Priority Vendor DLL ({fname} - {sig['status']})",
                f"Signature check returned '{sig['status']}' (signer='{sig.get('signer', '')}'). Possible GenP/patcher crack.",
                full_path,
            )


# ==============================================================================
# 4. Fleet Orchestrator (Auto-Cascade + Parallel Execution + Master Dashboard)
# ==============================================================================

def run_fleet_audit(
    output_dir: str | Path = "./reports",
    use_ad: bool = True,
    use_auto_subnet: bool = True,
    custom_cidrs: list[str] | None = None,
    hosts_file: str | None = None,
    explicit_hosts: list[str] | None = None,
    include_patterns: list[str] | None = None,
    exclude_patterns: list[str] | None = None,
    exec_mode: str = "auto",  # "auto" | "full" | "agentless"
    agent_exe: str | None = None,
    priority_only: bool = True,
    deep_drive_scan: bool = True,
    skip_event_logs: bool = False,
    reformat_days: int = 7,
    fleet_workers: int = 6,
    host_timeout_sec: int = 240,
    discover_only: bool = False,
    log_cb: LogCallback | None = None,
    progress_cb: ProgressCallback | None = None,
    stop_event: threading.Event | None = None,
) -> tuple[dict[str, Any], Path]:
    """
    Discover workstations across the studio network, audit them in parallel using
    auto-cascade (WinRM -> Remote Scheduled Task -> Agentless SMB + Remote Registry),
    and build one combined Master Fleet Dashboard in output_dir.
    """
    log = log_cb or print
    progress = progress_cb or (lambda _p, _l: None)
    out_root = Path(output_dir)
    out_root.mkdir(parents=True, exist_ok=True)
    start_ts = datetime.now(timezone.utc)

    progress(5, "Discovering studio workstations on network...")
    targets = discover_network_hosts(
        use_ad=use_ad,
        use_auto_subnet=use_auto_subnet,
        custom_cidrs=custom_cidrs,
        hosts_file=hosts_file,
        explicit_hosts=explicit_hosts,
        include_patterns=include_patterns,
        exclude_patterns=exclude_patterns,
        log_cb=log,
        stop_event=stop_event,
    )

    if discover_only:
        progress(100, f"Discovery complete ({len(targets)} host(s) found).")
        for t in targets:
            ports = []
            if t.smb_open:
                ports.append("SMB:445")
            if t.winrm_open:
                ports.append("WinRM:5985")
            st = "ONLINE" if t.online else "OFFLINE"
            log(f"  [{st:7s}] {t.hostname:<20s} IP={t.ip or '-':<15s} Ports={','.join(ports) or '-':<18s} Source={t.source}")
        summary = {
            "tool_version": __version__,
            "scan_timestamp": start_ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "mode": "DISCOVER_ONLY",
            "total_discovered": len(targets),
            "online_count": sum(1 for t in targets if t.online),
            "hosts": [asdict(t) for t in targets],
        }
        s_path = out_root / "fleet_discovery.json"
        s_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        return summary, s_path

    exe_path = resolve_agent_exe(agent_exe)
    if exec_mode in ("auto", "full") and exe_path is None:
        log("[!] Standalone StudioComplianceAudit.exe not found for remote staging; using Agentless SMB mode.")
    elif exe_path is not None and exec_mode in ("auto", "full"):
        log(f"[*] Remote staging agent binary: {exe_path}")

    local_ids = _local_identities()
    online_targets = [t for t in targets if t.online]
    offline_targets = [t for t in targets if not t.online]

    log(
        f"[*] Starting Network Fleet Audit: {len(online_targets)} online host(s) "
        f"({len(offline_targets)} offline skipped), mode={exec_mode.upper()}, "
        f"priority_only={priority_only}, parallel_hosts={fleet_workers}"
    )

    results: list[dict[str, Any]] = [
        {
            "hostname": t.hostname,
            "ip": t.ip,
            "source": t.source,
            "method": "SKIPPED",
            "state": "OFFLINE",
            "overall_status": "OFFLINE",
            "critical": 0,
            "high": 0,
            "medium": 0,
            "detail": "Ports 445 (SMB) and 5985 (WinRM) unreachable",
        }
        for t in offline_targets
    ]
    res_lock = threading.Lock()
    done_cnt = 0
    total_online = max(1, len(online_targets))

    def _audit_one(t: HostTarget) -> None:
        nonlocal done_cnt
        if stop_event and stop_event.is_set():
            return
        host = t.hostname
        host_dir = out_root / host
        t0 = time.monotonic()

        # 0. Localhost direct execution
        if host.upper() in local_ids or (t.ip and t.ip in local_ids):
            log(f"[*] [{host}] Local workstation detected — running full local audit...")
            auditor = EndpointAuditor(
                output_dir=out_root,
                deep_drive_scan=deep_drive_scan,
                reformat_threshold_days=reformat_days,
                skip_event_logs=skip_event_logs,
                priority_only=priority_only,
                per_host_subdir=True,
                log_cb=lambda m: log(f"    [{host}] {m}"),
                stop_event=stop_event,
            )
            rep, _ = auditor.run()
            aggregate_reports(reports_dir=auditor.output_dir, log_cb=lambda _: None)
            _record_result(t, "LOCAL_FULL", "SCANNED", rep, "", time.monotonic() - t0)
            return

        ok = False
        method = ""
        rep: dict[str, Any] | None = None
        last_err = ""

        # Stage 1: WinRM Full Remote Agent
        if exec_mode in ("auto", "full") and t.winrm_open and exe_path is not None:
            log(f"[*] [{host}] Stage 1: Attempting full remote audit via WinRM...")
            ok, method, rep = run_remote_winrm(
                t, exe_path, host_dir, priority_only, deep_drive_scan, skip_event_logs, reformat_days, host_timeout_sec, log
            )
            if not ok:
                last_err = method

        # Stage 2: SMB ADMIN$ + Remote Scheduled Task (SYSTEM)
        if not ok and exec_mode in ("auto", "full") and t.smb_open and exe_path is not None:
            if stop_event and stop_event.is_set():
                return
            log(f"[*] [{host}] Stage 2: Attempting full remote audit via SMB + Remote Task...")
            ok, method, rep = run_remote_schtasks(
                t, exe_path, host_dir, priority_only, deep_drive_scan, skip_event_logs, reformat_days, host_timeout_sec, log, stop_event
            )
            if not ok:
                last_err = method

        # Stage 3: Agentless Read-Only SMB C$ + Remote Registry + Remote Event Logs
        if not ok and exec_mode in ("auto", "agentless") and t.smb_open:
            if stop_event and stop_event.is_set():
                return
            log(f"[*] [{host}] Stage 3: Running Agentless Read-Only SMB + Remote Registry scan...")
            ok, method, rep = run_remote_agentless_smb(
                t, host_dir, priority_only=priority_only, skip_event_logs=skip_event_logs, reformat_days=reformat_days, log=log
            )
            if not ok:
                last_err = method

        dur = time.monotonic() - t0
        if ok and rep is not None:
            _record_result(t, method, "SCANNED", rep, "", dur)
        else:
            state = "ACCESS_DENIED" if "ACCESS_DENIED" in last_err else "FAILED"
            _record_result(t, "NONE", state, None, last_err or "No supported remote admin transport reachable", dur)

    def _record_result(
        t: HostTarget,
        method: str,
        state: str,
        rep: dict[str, Any] | None,
        detail: str,
        dur: float,
    ) -> None:
        nonlocal done_cnt
        summ = (rep or {}).get("summary", {})
        entry = {
            "hostname": t.hostname,
            "ip": t.ip,
            "source": t.source,
            "method": method,
            "state": state,
            "overall_status": (rep or {}).get("overall_status", state),
            "critical": int(summ.get("critical", 0)),
            "high": int(summ.get("high", 0)),
            "medium": int(summ.get("medium", 0)),
            "duration_seconds": round(dur, 1),
            "detail": detail,
        }
        with res_lock:
            results.append(entry)
            done_cnt += 1
            pct = 15 + int((done_cnt / total_online) * 75)
        if state == "SCANNED":
            log(
                f"[+] [{t.hostname}] {method} -> {entry['overall_status']} "
                f"(Crit:{entry['critical']} High:{entry['high']} Med:{entry['medium']}) in {dur:.1f}s"
            )
        else:
            log(f"[!] [{t.hostname}] {state}: {detail}")
        progress(pct, f"Audited {done_cnt}/{len(online_targets)} online host(s)...")

    if online_targets:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(fleet_workers, len(online_targets)))) as ex:
            list(ex.map(_audit_one, online_targets))

    # Build combined Master Fleet Dashboard in out_root across all <HOSTNAME>\ subfolders
    progress(94, "Building Master Studio-Wide Compliance Dashboard...")
    html_path, prom_path, csv_path = aggregate_reports(reports_dir=out_root, log_cb=log)

    scanned_cnt = sum(1 for r in results if r["state"] == "SCANNED")
    denied_cnt = sum(1 for r in results if r["state"] == "ACCESS_DENIED")
    crit_hosts = sum(1 for r in results if r["overall_status"] == "CRITICAL_VIOLATION")
    high_hosts = sum(1 for r in results if r["overall_status"] == "HIGH_RISK")

    fleet_summary = {
        "tool": "StudioSAM",
        "tool_version": __version__,
        "scan_timestamp": start_ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "duration_seconds": round((datetime.now(timezone.utc) - start_ts).total_seconds(), 2),
        "exec_mode": exec_mode,
        "priority_only": priority_only,
        "total_discovered": len(targets),
        "online_targets": len(online_targets),
        "scanned_successfully": scanned_cnt,
        "access_denied": denied_cnt,
        "offline": len(offline_targets),
        "critical_hosts": crit_hosts,
        "high_risk_hosts": high_hosts,
        "master_dashboard": str(html_path),
        "master_csv": str(csv_path),
        "master_prom": str(prom_path),
        "hosts": sorted(results, key=lambda r: (r["state"] != "SCANNED", -r["critical"], -r["high"], r["hostname"])),
    }

    summary_path = out_root / "fleet_scan_summary.json"
    summary_path.write_text(json.dumps(fleet_summary, indent=2), encoding="utf-8")
    progress(100, f"Fleet audit complete: {scanned_cnt}/{len(online_targets)} online host(s) scanned.")
    log(
        f"[+] Fleet Audit Summary: Scanned={scanned_cnt}, AccessDenied={denied_cnt}, "
        f"Offline={len(offline_targets)}, CriticalHosts={crit_hosts}, HighRiskHosts={high_hosts}"
    )
    log(f"[+] Fleet Summary JSON : {summary_path}")
    return fleet_summary, summary_path
