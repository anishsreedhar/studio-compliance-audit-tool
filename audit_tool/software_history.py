"""Priority Software Version & Uninstall History Forensics (Foundry, SideFX, Adobe, Autodesk)."""

from __future__ import annotations

import os
import re
import struct
import winreg
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .win_utils import (
    filetime_to_datetime,
    get_device_to_drive_map,
    inspect_prefetch_header,
    nt_device_to_dos_path,
    parse_shimcache_entries,
    read_amcache_all_vss_readonly,
    read_srum_exe_paths_readonly,
    read_vss_historical_shimcache_and_uninstall,
    rot13_decode,
    run_readonly_cmd,
)

# Product + version extractors specifically tuned for the 4 priority vendors
_PRODUCT_VERSION_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    # Foundry
    ("Foundry", "Nuke", re.compile(r"\bNuke(?:X|Studio|Indie|NC)?[\s_\-]?(\d{1,2}\.\d+(?:v\d+)?)\b", re.I)),
    ("Foundry", "Mari", re.compile(r"\bMari[\s_\-]?(\d+\.\d+(?:v\d+)?)\b", re.I)),
    ("Foundry", "Katana", re.compile(r"\bKatana[\s_\-]?(\d+\.\d+(?:v\d+)?)\b", re.I)),
    ("Foundry", "Modo", re.compile(r"\bModo[\s_\-]?(\d+\.\d+(?:v\d+)?)\b", re.I)),
    ("Foundry", "Hiero", re.compile(r"\bHiero(?:Player)?[\s_\-]?(\d+\.\d+(?:v\d+)?)\b", re.I)),
    # SideFX Houdini
    ("SideFX", "Houdini", re.compile(r"\bHoudini(?:FX|Core|Engine)?[\s_\-]?(?:py\d+[\s_\-]?)?(\d{2}\.\d+(?:\.\d+)?)\b", re.I)),
    # Autodesk
    ("Autodesk", "Maya", re.compile(r"\bMaya[\s_\-]?(20\d{2}(?:\.\d+)?)\b", re.I)),
    ("Autodesk", "3ds Max", re.compile(r"\b3ds\s?Max[\s_\-]?(20\d{2}(?:\.\d+)?)\b", re.I)),
    ("Autodesk", "Mudbox", re.compile(r"\bMudbox[\s_\-]?(20\d{2}(?:\.\d+)?)\b", re.I)),
    ("Autodesk", "MotionBuilder", re.compile(r"\bMotionBuilder[\s_\-]?(20\d{2}(?:\.\d+)?)\b", re.I)),
    ("Autodesk", "Arnold (MtoA)", re.compile(r"\b(?:MtoA|Arnold)[^\r\n\\]{0,20}(20\d{2}|\d+\.\d+\.\d+)\b", re.I)),
    # Adobe
    ("Adobe", "Photoshop", re.compile(r"\bPhotoshop[\s_\-]?(CC\s?20\d{2}|20\d{2}|\d{2}\.\d+)\b", re.I)),
    ("Adobe", "After Effects", re.compile(r"\bAfter\s?Effects[\s_\-]?(CC\s?20\d{2}|20\d{2}|\d{2}\.\d+)\b", re.I)),
    ("Adobe", "Premiere Pro", re.compile(r"\bPremiere\s?Pro[\s_\-]?(CC\s?20\d{2}|20\d{2}|\d{2}\.\d+)\b", re.I)),
    ("Adobe", "Illustrator", re.compile(r"\bIllustrator[\s_\-]?(CC\s?20\d{2}|20\d{2}|\d{2}\.\d+)\b", re.I)),
    ("Adobe", "InDesign", re.compile(r"\bInDesign[\s_\-]?(CC\s?20\d{2}|20\d{2}|\d{2}\.\d+)\b", re.I)),
    ("Adobe", "Media Encoder", re.compile(r"\bMedia\s?Encoder[\s_\-]?(CC\s?20\d{2}|20\d{2}|\d{2}\.\d+)\b", re.I)),
    ("Adobe", "Audition", re.compile(r"\bAudition[\s_\-]?(CC\s?20\d{2}|20\d{2}|\d{2}\.\d+)\b", re.I)),
    ("Adobe", "Substance 3D Painter", re.compile(r"\bSubstance\s?3D\s?Painter(?:[\s_\-](\d+\.\d+(?:\.\d+)?))?\b", re.I)),
    ("Adobe", "Substance 3D Designer", re.compile(r"\bSubstance\s?3D\s?Designer(?:[\s_\-](\d+\.\d+(?:\.\d+)?))?\b", re.I)),
    ("Adobe", "Substance 3D Sampler", re.compile(r"\bSubstance\s?3D\s?Sampler(?:[\s_\-](\d+\.\d+(?:\.\d+)?))?\b", re.I)),
    ("Adobe", "Substance 3D Stager", re.compile(r"\bSubstance\s?3D\s?Stager(?:[\s_\-](\d+\.\d+(?:\.\d+)?))?\b", re.I)),
]

# Core priority executable basenames for verifying whether an execution trace is a real DCC launch
_PRIORITY_EXE_PREFIXES = (
    "nuke", "mari", "katana", "modo", "hiero",
    "houdini", "hython", "hbatch",
    "maya", "3dsmax", "mudbox", "motionbuilder",
    "photoshop", "afterfx", "adobe premiere pro", "illustrator",
    "indesign", "adobe media encoder", "adobe audition", "adobe substance 3d",
)

# Autodesk product key prefixes used inside C:\ProgramData\Autodesk\AdskLicensingService\
_ADSK_LIC_KEY_MAP = {
    "657": "Maya",
    "128": "3ds Max",
    "498": "Mudbox",
    "727": "MotionBuilder",
    "C0P": "Arnold",
}

_KNOWN_FOLDER_MAP = {
    "{6d809377-6af0-444b-8957-a3773f02200e}": r"C:\Program Files",
    "{7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e}": r"C:\Program Files (x86)",
    "{905e63b6-c1bf-494e-b29c-65b732d3d21a}": r"C:\Program Files\Common Files",
}


def extract_priority_version(text: str) -> tuple[str, str, str] | None:
    """
    Extract (vendor, product, version) from a path, registry key, or MSI product string.
    Returns None if not one of the 4 priority vendors (Foundry, SideFX, Adobe, Autodesk).
    """
    if not text:
        return None
    low = text.lower()
    # Skip benign plugin/helper noise like MayaUSD, AYON, Blender addons
    if any(b in low for b in ("mayausd", "ayon_", "blender", "sidefxlabs", "vray_blender")):
        return None
    for vendor, product, pat in _PRODUCT_VERSION_PATTERNS:
        m = pat.search(text)
        if m:
            ver = (m.group(1) or "").strip() if m.lastindex else ""
            ver = re.sub(r"\s+", " ", ver)
            if not ver and not product.startswith("Substance 3D"):
                continue
            return vendor, product, ver or "Installed"
    return None


def _normalize_adobe_version(product: str, raw_ver: str) -> str:
    """Convert Adobe internal version numbers (e.g. AE 26.0 -> 2026, PS 200.0 -> 2026) to release years."""
    m = re.match(r"^(\d+)(?:\.\d+)?$", raw_ver.strip())
    if not m:
        return raw_ver
    n = int(m.group(1))
    p_low = product.lower()
    if p_low == "photoshop" and 140 <= n <= 250 and n % 10 == 0:
        return str(2020 + (n - 140) // 10)
    if p_low in ("after effects", "premiere pro", "media encoder", "audition") and 17 <= n <= 35:
        return str(2000 + n)
    if p_low == "illustrator" and 24 <= n <= 35:
        return str(1996 + n)
    return raw_ver


def _major_version(ver: str) -> str:
    """Return normalized major version key (e.g. '20.5.445' -> '20.5', '17.1v2' -> '17.1', '2024.2' -> '2024')."""
    m = re.match(r"^(?:CC\s*)?(20\d{2})", ver, re.I)
    if m:
        return m.group(1)
    m2 = re.match(r"^(\d+\.\d+)", ver)
    if m2:
        return m2.group(1)
    return ver.lower()


def _resolve_userassist_path(raw_path: str) -> str:
    low = raw_path.lower()
    for guid, real_dir in _KNOWN_FOLDER_MAP.items():
        if low.startswith(guid):
            return real_dir + raw_path[len(guid):]
    return raw_path


def _is_priority_exe_path(path_str: str) -> bool:
    base = os.path.basename(path_str).lower()
    if not base.endswith(".exe"):
        return False
    return any(base.startswith(p) for p in _PRIORITY_EXE_PREFIXES)


def collect_priority_software_history(
    admin_mode: bool = False,
    skip_event_logs: bool = False,
    shimcache_entries: list[dict[str, str]] | None = None,
    amcache_entries: list[dict[str, str]] | None = None,
    amcache_apps: list[dict[str, str]] | None = None,
    vss_hist_shim: list[dict[str, str]] | None = None,
    vss_hist_uninst: list[dict[str, str]] | None = None,
    srum_paths: list[str] | None = None,
) -> list[dict[str, Any]]:
    """
    Build a deep 13-layer forensic inventory of Currently Installed vs Previously Installed (Uninstalled)
    Priority Software (Foundry/Nuke, SideFX/Houdini, Adobe, Autodesk):
      0. Current Program Files & Uninstall Registry (ground-truth INSTALLED baseline)
      1. Live ShimCache (AppCompatCache) deleted Program Files entries
      2. Multi-VSS Amcache.hve (InventoryApplicationFile + InventoryApplication package ledger)
      3. Older VSS SYSTEM hive (Historical ShimCache — defeats 1,024-entry ring-buffer rollover)
      4. Older VSS SOFTWARE hive (Historical Uninstall keys from BEFORE uninstallation)
      5. SRUM (SRUDB.dat via VSS) executed binary paths (survives uninstall & ShimCache rollover)
      6. Windows Error Reporting (WER\\ReportArchive\\*\\Report.wer) crash history (survives uninstall)
      7. BAM / DAM registry keys (resolved via QueryDosDeviceW)
      8. UserAssist (ROT13 + KnownFolder GUID resolution)
      9. Windows Prefetch (.pf decompressed Section C full paths)
     10. Compatibility Assistant Store & MuiCache
     11. HKLM/HKCU Vendor Version Registry Leftovers & Installer\\UserData\\S-1-5-18\\Products
     12. User Documents / AppData / ProgramData Versioned Residue Folders
     13. Application Event Log MsiInstaller Install/Uninstall Events (1033/1034/11707/11724)
    """
    dev_map = get_device_to_drive_map()

    # Map (vendor, product, version_key) -> record dict
    installed_map: dict[tuple[str, str, str], dict[str, Any]] = {}
    installed_majors: set[tuple[str, str, str]] = set()
    historical_map: dict[tuple[str, str, str], dict[str, Any]] = {}

    def _add_installed(vendor: str, product: str, version: str, source: str, path: str) -> None:
        key = (vendor, product, version.lower())
        installed_majors.add((vendor, product, _major_version(version)))
        rec = installed_map.get(key)
        if not rec:
            rec = {
                "vendor": vendor,
                "product": product,
                "version": version,
                "status": "INSTALLED",
                "sources": [],
                "evidence_paths": [],
                "last_seen_utc": "",
                "execution_proven": False,
            }
            installed_map[key] = rec
        if source not in rec["sources"]:
            rec["sources"].append(source)
        if path and path not in rec["evidence_paths"] and len(rec["evidence_paths"]) < 3:
            rec["evidence_paths"].append(path)

    def _add_historical(
        vendor: str,
        product: str,
        version: str,
        source: str,
        evidence: str,
        last_seen: str = "",
        executed: bool = False,
    ) -> None:
        key = (vendor, product, version.lower())
        rec = historical_map.get(key)
        if not rec:
            rec = {
                "vendor": vendor,
                "product": product,
                "version": version,
                "status": "UNINSTALLED",
                "sources": [],
                "evidence_paths": [],
                "last_seen_utc": last_seen,
                "execution_proven": executed,
            }
            historical_map[key] = rec
        if source not in rec["sources"]:
            rec["sources"].append(source)
        if evidence and evidence not in rec["evidence_paths"] and len(rec["evidence_paths"]) < 4:
            rec["evidence_paths"].append(evidence)
        if executed:
            rec["execution_proven"] = True
        if last_seen and (not rec["last_seen_utc"] or last_seen > rec["last_seen_utc"]):
            rec["last_seen_utc"] = last_seen

    # ------------------------------------------------------------------
    # 0. Ground-Truth Currently Installed Priority Software
    # ------------------------------------------------------------------
    pf_scan_dirs = [
        Path(r"C:\Program Files"),
        Path(r"C:\Program Files (x86)"),
        Path(r"C:\Program Files\Autodesk"),
        Path(r"C:\Program Files\Side Effects Software"),
        Path(r"C:\Program Files\Adobe"),
        Path(r"C:\Program Files\Foundry"),
        Path(r"C:\Program Files\The Foundry"),
    ]
    for pdir in pf_scan_dirs:
        if not pdir.is_dir():
            continue
        try:
            for child in pdir.iterdir():
                if not child.is_dir():
                    continue
                res = extract_priority_version(child.name)
                if res:
                    # Verify folder isn't an empty leftover directory (must contain at least 1 .exe within 2 levels)
                    has_exe = False
                    for sub in (child, child / "bin", child / "Support Files"):
                        if sub.is_dir():
                            try:
                                if any(f.name.lower().endswith(".exe") for f in os.scandir(sub) if f.is_file()):
                                    has_exe = True
                                    break
                            except OSError:
                                pass
                    if has_exe:
                        _add_installed(res[0], res[1], res[2], "Program Files", str(child))
                    else:
                        _add_historical(res[0], res[1], res[2], "Empty Program Files Leftover", str(child))
        except OSError:
            continue

    # Also check HKLM Uninstall keys whose InstallLocation still exists
    for subkey in (
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as uk:
                idx = 0
                while True:
                    try:
                        app_k = winreg.EnumKey(uk, idx)
                        idx += 1
                    except OSError:
                        break
                    try:
                        with winreg.OpenKey(uk, app_k) as ak:
                            try:
                                disp = str(winreg.QueryValueEx(ak, "DisplayName")[0])
                            except OSError:
                                continue
                            try:
                                loc = str(winreg.QueryValueEx(ak, "InstallLocation")[0]).strip()
                            except OSError:
                                loc = ""
                            res = extract_priority_version(disp)
                            if res:
                                if not loc or os.path.exists(loc):
                                    _add_installed(res[0], res[1], res[2], "HKLM Uninstall", loc or disp)
                                else:
                                    _add_historical(res[0], res[1], res[2], "Orphaned HKLM Uninstall Key", loc)
                    except OSError:
                        continue
        except OSError:
            continue

    # ------------------------------------------------------------------
    # 1. ShimCache (AppCompatCache) — Deleted Program Files / Installer Executions
    # ------------------------------------------------------------------
    if shimcache_entries is None:
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache",
            ) as sk:
                blob, _ = winreg.QueryValueEx(sk, "AppCompatCache")
                shimcache_entries = parse_shimcache_entries(bytes(blob))
        except OSError:
            shimcache_entries = []

    for e in shimcache_entries or []:
        p = e.get("path", "")
        if not p or os.path.exists(p):
            continue
        if not _is_priority_exe_path(p) and "\\program files" not in p.lower():
            continue
        res = extract_priority_version(p)
        if res:
            _add_historical(
                res[0], res[1], res[2], "ShimCache", p,
                last_seen=e.get("last_modified_utc", ""), executed=True,
            )

    # ------------------------------------------------------------------
    # 2. Multi-VSS Amcache.hve (InventoryApplicationFile + InventoryApplication)
    # ------------------------------------------------------------------
    if amcache_entries is None and amcache_apps is None and admin_mode:
        _, amcache_entries, amcache_apps = read_amcache_all_vss_readonly()
    for rec in amcache_entries or []:
        p = rec.get("path", "")
        if not p or os.path.exists(p):
            continue
        if not _is_priority_exe_path(p) and "\\program files" not in p.lower():
            continue
        res = extract_priority_version(p)
        if res:
            sha_txt = f" (SHA1={rec['sha1'][:12]}...)" if rec.get("sha1") else ""
            _add_historical(res[0], res[1], res[2], "Amcache File", f"{p}{sha_txt}", executed=True)

    for app in amcache_apps or []:
        disp = f"{app.get('name', '')} {app.get('version', '')}".strip()
        root_dir = app.get("root_dir", "").strip()
        if root_dir and os.path.exists(root_dir):
            continue
        res = extract_priority_version(disp) or extract_priority_version(root_dir)
        if res:
            ver = _normalize_adobe_version(res[1], res[2]) if res[0] == "Adobe" else res[2]
            _add_historical(
                res[0], res[1], ver, "Amcache InventoryApplication",
                root_dir or disp, last_seen=app.get("install_date", ""), executed=True,
            )

    # ------------------------------------------------------------------
    # 2b. Older VSS SYSTEM (Historical ShimCache) & SOFTWARE (Historical Uninstall)
    # ------------------------------------------------------------------
    if admin_mode and vss_hist_shim is None and vss_hist_uninst is None:
        vss_hist_shim, vss_hist_uninst = read_vss_historical_shimcache_and_uninstall()

    for e in vss_hist_shim or []:
        p = e.get("path", "")
        if not p or os.path.exists(p):
            continue
        if not _is_priority_exe_path(p) and "\\program files" not in p.lower():
            continue
        res = extract_priority_version(p)
        if res:
            snap = e.get("snapshot", "VSS")
            _add_historical(
                res[0], res[1], res[2], f"VSS Historical ShimCache ({snap})", p,
                last_seen=e.get("last_modified_utc", ""), executed=True,
            )

    for u in vss_hist_uninst or []:
        disp = u.get("display_name", "")
        loc = u.get("install_location", "")
        if loc and os.path.exists(loc):
            continue
        res = extract_priority_version(disp) or extract_priority_version(loc)
        if res:
            ver = _normalize_adobe_version(res[1], res[2]) if res[0] == "Adobe" else res[2]
            snap = u.get("snapshot", "VSS")
            _add_historical(
                res[0], res[1], ver, f"VSS Historical Uninstall ({snap})",
                loc or disp, executed=True,
            )

    # ------------------------------------------------------------------
    # 2c. SRUM (SRUDB.dat via VSS) Executed Binary Paths
    # ------------------------------------------------------------------
    if admin_mode and srum_paths is None:
        srum_paths = read_srum_exe_paths_readonly()
    for sp in srum_paths or []:
        if not sp or os.path.exists(sp):
            continue
        if not _is_priority_exe_path(sp) and "\\program files" not in sp.lower():
            continue
        res = extract_priority_version(sp)
        if res:
            _add_historical(res[0], res[1], res[2], "SRUM (SRUDB.dat)", sp, executed=True)

    # ------------------------------------------------------------------
    # 2d. Windows Error Reporting (WER ReportArchive — Survives Uninstall Forever!)
    # ------------------------------------------------------------------
    wer_dirs: list[Path] = [Path(r"C:\ProgramData\Microsoft\Windows\WER\ReportArchive")]
    users_root = Path(r"C:\Users")
    if users_root.is_dir():
        try:
            for uh in users_root.iterdir():
                wd = uh / "AppData" / "Local" / "Microsoft" / "Windows" / "WER" / "ReportArchive"
                if wd.is_dir():
                    wer_dirs.append(wd)
        except OSError:
            pass

    for wdir in wer_dirs:
        if not wdir.is_dir():
            continue
        try:
            for sub in wdir.iterdir():
                if not sub.is_dir():
                    continue
                rep_wer = sub / "Report.wer"
                if not rep_wer.is_file():
                    continue
                try:
                    raw = rep_wer.read_bytes()
                    txt = raw.decode("utf-16le", errors="ignore") if raw[:2] == b"\xff\xfe" else raw.decode("utf-8", errors="ignore")
                    app_m = re.search(r"AppPath=([^\r\n]+)", txt)
                    app_path = app_m.group(1).strip() if app_m else ""
                    if not app_path or os.path.exists(app_path):
                        continue
                    res = extract_priority_version(app_path)
                    if res:
                        mtime = datetime.fromtimestamp(rep_wer.stat().st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                        _add_historical(res[0], res[1], res[2], "Windows Error Reporting (WER)", app_path, last_seen=mtime, executed=True)
                except OSError:
                    continue
        except OSError:
            continue

    # ------------------------------------------------------------------
    # 3. BAM / DAM Registry Keys (Resolved Device Paths -> Deleted Program Files)
    # ------------------------------------------------------------------
    for bam_root in (
        r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings",
        r"SYSTEM\CurrentControlSet\Services\bam\UserSettings",
        r"SYSTEM\CurrentControlSet\Services\dam\State\UserSettings",
    ):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, bam_root) as rk:
                s_idx = 0
                while True:
                    try:
                        sid = winreg.EnumKey(rk, s_idx)
                        s_idx += 1
                    except OSError:
                        break
                    try:
                        with winreg.OpenKey(rk, sid) as sk:
                            v_idx = 0
                            while True:
                                try:
                                    nt_p, val, _ = winreg.EnumValue(sk, v_idx)
                                    v_idx += 1
                                except OSError:
                                    break
                                if not nt_p.startswith("\\Device\\"):
                                    continue
                                dos_p = nt_device_to_dos_path(nt_p, dev_map)
                                if not _is_priority_exe_path(dos_p) or os.path.exists(dos_p):
                                    continue
                                res = extract_priority_version(dos_p)
                                if res:
                                    ts_str = ""
                                    if isinstance(val, (bytes, bytearray)) and len(val) >= 8:
                                        dt = filetime_to_datetime(struct.unpack_from("<Q", val, 0)[0])
                                        if dt:
                                            ts_str = dt.strftime("%Y-%m-%d %H:%M:%S UTC")
                                    _add_historical(res[0], res[1], res[2], "BAM/DAM", dos_p, last_seen=ts_str, executed=True)
                    except OSError:
                        continue
        except OSError:
            continue

    # ------------------------------------------------------------------
    # 4. UserAssist (ROT13 + KnownFolder Program Files Resolution)
    # ------------------------------------------------------------------
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist") as rk:
            g_idx = 0
            while True:
                try:
                    guid_sub = winreg.EnumKey(rk, g_idx)
                    g_idx += 1
                except OSError:
                    break
                try:
                    with winreg.OpenKey(rk, f"{guid_sub}\\Count") as ck:
                        v_idx = 0
                        while True:
                            try:
                                raw_n, _, _ = winreg.EnumValue(ck, v_idx)
                                v_idx += 1
                            except OSError:
                                break
                            dec = _resolve_userassist_path(rot13_decode(raw_n))
                            if not _is_priority_exe_path(dec) or os.path.exists(dec):
                                continue
                            res = extract_priority_version(dec)
                            if res:
                                _add_historical(res[0], res[1], res[2], "UserAssist", dec, executed=True)
                except OSError:
                    continue
    except OSError:
        pass

    # ------------------------------------------------------------------
    # 5. Windows Prefetch (.pf Decompressed Section C Exact Path!)
    # ------------------------------------------------------------------
    prefetch_dir = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Prefetch"
    try:
        for pf_name in os.listdir(prefetch_dir):
            low_pf = pf_name.lower()
            if not low_pf.endswith(".pf"):
                continue
            if not any(low_pf.startswith(p) for p in _PRIORITY_EXE_PREFIXES):
                continue
            pf_path = prefetch_dir / pf_name
            hdr = inspect_prefetch_header(pf_path)
            exe_p = hdr.get("exe_path", "")
            if exe_p and not os.path.exists(exe_p):
                res = extract_priority_version(exe_p)
                if res:
                    mtime = datetime.fromtimestamp(pf_path.stat().st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                    _add_historical(res[0], res[1], res[2], "Prefetch (.pf)", exe_p, last_seen=mtime, executed=True)
    except OSError:
        pass

    # ------------------------------------------------------------------
    # 6. Compatibility Assistant Store & MuiCache (Survives Uninstall!)
    # ------------------------------------------------------------------
    for reg_p, src_lbl in (
        (r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store", "CompatAssistant"),
        (r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache", "MuiCache"),
    ):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, reg_p) as ck:
                idx = 0
                while True:
                    try:
                        vname, _, _ = winreg.EnumValue(ck, idx)
                        idx += 1
                    except OSError:
                        break
                    clean = vname
                    for suf in (".FriendlyAppName", ".ApplicationCompany"):
                        if clean.endswith(suf):
                            clean = clean[: -len(suf)]
                    if ":\\" not in clean or os.path.exists(clean):
                        continue
                    if not _is_priority_exe_path(clean) and "\\program files" not in clean.lower():
                        continue
                    res = extract_priority_version(clean)
                    if res:
                        _add_historical(res[0], res[1], res[2], src_lbl, clean, executed=True)
        except OSError:
            continue

    # ------------------------------------------------------------------
    # 7. Vendor Registry Version Leftovers (HKLM & HKCU)
    # ------------------------------------------------------------------
    reg_version_roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Autodesk\Maya", "Autodesk", "Maya", "HKLM Registry"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Autodesk\3dsMax", "Autodesk", "3ds Max", "HKLM Registry"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Autodesk\Mudbox", "Autodesk", "Mudbox", "HKLM Registry"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Side Effects Software", "SideFX", "Houdini", "HKLM Registry"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Foundry", "Foundry", "", "HKLM Registry"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\The Foundry", "Foundry", "", "HKLM Registry"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Adobe\Photoshop", "Adobe", "Photoshop", "HKLM Registry"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Adobe\After Effects", "Adobe", "After Effects", "HKLM Registry"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Adobe\Premiere Pro", "Adobe", "Premiere Pro", "HKLM Registry"),
        (winreg.HKEY_CURRENT_USER, r"Software\Autodesk\Maya", "Autodesk", "Maya", "HKCU Registry"),
        (winreg.HKEY_CURRENT_USER, r"Software\Foundry", "Foundry", "", "HKCU Registry"),
        (winreg.HKEY_CURRENT_USER, r"Software\The Foundry", "Foundry", "", "HKCU Registry"),
        (winreg.HKEY_CURRENT_USER, r"Software\Side Effects Software", "SideFX", "Houdini", "HKCU Registry"),
    ]
    for hive, subkey, fixed_vendor, fixed_prod, src_lbl in reg_version_roots:
        try:
            with winreg.OpenKey(hive, subkey) as rk:
                idx = 0
                while True:
                    try:
                        sk_name = winreg.EnumKey(rk, idx)
                        idx += 1
                    except OSError:
                        break
                    if sk_name.lower() in ("capabilities", "houdini launcher", "houdini"):
                        continue
                    # Check if this registry key points to an existing ApplicationPath / InstallPath on disk
                    # (handles Adobe internal version numbers like Photoshop\200.0 -> Photoshop 2026, After Effects\26.0 -> 2026)
                    reg_install_path = ""
                    try:
                        with winreg.OpenKey(rk, sk_name) as child_k:
                            for val_name in ("ApplicationPath", "InstallPath", "InstallDir", "Location", "PluginPath"):
                                try:
                                    v = str(winreg.QueryValueEx(child_k, val_name)[0]).strip()
                                    if v and ":\\" in v:
                                        reg_install_path = v
                                        break
                                except OSError:
                                    continue
                    except OSError:
                        pass
                    if reg_install_path and os.path.exists(reg_install_path):
                        continue

                    # Map Adobe internal registry numbers to year if path is missing (e.g. AE 26.0 -> 2026, PS 200.0 -> 2026)
                    display_ver = _normalize_adobe_version(fixed_prod, sk_name) if fixed_vendor == "Adobe" else sk_name

                    if fixed_prod and re.match(r"^(?:20\d{2}|\d+\.\d+)", display_ver):
                        _add_historical(fixed_vendor, fixed_prod, display_ver, src_lbl, reg_install_path or f"{subkey}\\{sk_name}")
                    else:
                        res = extract_priority_version(sk_name)
                        if res:
                            _add_historical(res[0], res[1], res[2], src_lbl, reg_install_path or f"{subkey}\\{sk_name}")
        except OSError:
            continue

    # ------------------------------------------------------------------
    # 8. User Documents / AppData / ProgramData Versioned Residue Folders
    # ------------------------------------------------------------------
    users_dir = Path(r"C:\Users")
    if users_dir.is_dir():
        try:
            user_homes = list(users_dir.iterdir())
        except OSError:
            user_homes = []
        for uh in user_homes:
            try:
                docs = uh / "Documents"
                if docs.is_dir():
                    # Documents\maya\<year>
                    maya_docs = docs / "maya"
                    if maya_docs.is_dir():
                        for sub in maya_docs.iterdir():
                            if sub.is_dir() and re.match(r"^20\d{2}(?:\.\d+)?$", sub.name):
                                _add_historical("Autodesk", "Maya", sub.name, "User Documents Residue", str(sub))
                    # Documents\houdini<ver>
                    for sub in docs.iterdir():
                        if sub.is_dir() and sub.name.lower().startswith("houdini"):
                            res = extract_priority_version(sub.name)
                            if res:
                                _add_historical(res[0], res[1], res[2], "User Documents Residue", str(sub))

                # AppData\Roaming\Adobe\<Product>\<ver>
                adobe_roam = uh / "AppData" / "Roaming" / "Adobe"
                if adobe_roam.is_dir():
                    for prod_dir in adobe_roam.iterdir():
                        if not prod_dir.is_dir():
                            continue
                        res = extract_priority_version(prod_dir.name)
                        if res:
                            _add_historical(res[0], res[1], res[2], "AppData Residue", str(prod_dir))
                        elif prod_dir.name.lower() in ("after effects", "premiere pro", "photoshop", "illustrator", "media encoder", "audition"):
                            try:
                                for ver_dir in prod_dir.iterdir():
                                    if ver_dir.is_dir() and re.match(r"^\d{2,3}\.\d+", ver_dir.name):
                                        norm_ver = _normalize_adobe_version(prod_dir.name, ver_dir.name)
                                        _add_historical("Adobe", prod_dir.name, norm_ver, "AppData Residue", str(ver_dir))
                            except OSError:
                                pass
            except OSError:
                continue

    # ProgramData\Autodesk\AdskLicensingService\<Key>_<Year>.0.0.F & Uninstallers
    adsk_lic_dir = Path(r"C:\ProgramData\Autodesk\AdskLicensingService")
    if adsk_lic_dir.is_dir():
        try:
            for item in adsk_lic_dir.iterdir():
                m = re.match(r"^([A-Z0-9]{3})[A-Z0-9]{2}_(20\d{2})\.", item.name, re.I)
                if m:
                    prod = _ADSK_LIC_KEY_MAP.get(m.group(1).upper())
                    if prod:
                        _add_historical("Autodesk", prod, m.group(2), "ProgramData AdskLicensing Residue", str(item))
        except OSError:
            pass

    adsk_uninst_dir = Path(r"C:\ProgramData\Autodesk\Uninstallers")
    if adsk_uninst_dir.is_dir():
        try:
            for item in adsk_uninst_dir.iterdir():
                res = extract_priority_version(item.name)
                if res:
                    _add_historical(res[0], res[1], res[2], "ProgramData Autodesk Uninstaller Residue", str(item))
        except OSError:
            pass

    # ------------------------------------------------------------------
    # 9. Application Event Log MsiInstaller Install/Uninstall History (1033/1034/11707/11724)
    # ------------------------------------------------------------------
    if not skip_event_logs:
        rc, out, _ = run_readonly_cmd(
            [
                "wevtutil", "qe", "Application",
                "/q:*[System[Provider[@Name='MsiInstaller'] and (EventID=1034 or EventID=11724 or EventID=1033 or EventID=11707)]]",
                "/c:150", "/rd:true", "/f:text",
            ],
            timeout=15,
        )
        if rc == 0 and "Event[" in out:
            for blk in out.split("Event[")[1:]:
                ev_m = re.search(r"Event ID:\s*(\d+)", blk)
                dt_m = re.search(r"Date:\s*([^\r\n]+)", blk)
                prod_m = re.search(r"Product Name:\s*([^.\r\n]+)|Product:\s*([^\-\r\n]+)", blk)
                if not prod_m:
                    continue
                prod_str = (prod_m.group(1) or prod_m.group(2) or "").strip()
                res = extract_priority_version(prod_str)
                if not res:
                    continue
                ev_id = ev_m.group(1) if ev_m else ""
                ev_date = dt_m.group(1).strip()[:19] if dt_m else ""
                lbl = f"MsiInstaller Removed (Event {ev_id})" if ev_id in ("1034", "11724") else f"MsiInstaller Installed (Event {ev_id})"
                _add_historical(res[0], res[1], res[2], lbl, prod_str, last_seen=ev_date, executed=True)

    # ------------------------------------------------------------------
    # Reconcile Historical Records Against Currently Installed Baseline
    # ------------------------------------------------------------------
    final_records: list[dict[str, Any]] = []
    for rec in installed_map.values():
        final_records.append(rec)

    for key, rec in historical_map.items():
        vendor, product, _ = key
        # If this exact version (or exact major version when historical only had major like "2024" or "20.5")
        # is currently installed, merge its corroborating sources into the INSTALLED record instead of flagging!
        if key in installed_map:
            inst = installed_map[key]
            for s in rec["sources"]:
                if s not in inst["sources"]:
                    inst["sources"].append(s)
            continue

        hist_ver = rec["version"]
        hist_maj = _major_version(hist_ver)
        # Only suppress major-only residue (e.g. Documents\maya\2024 or Documents\houdini20.5) if that major IS installed
        is_major_only = (hist_ver.lower() == hist_maj.lower())
        if is_major_only and (vendor, product, hist_maj) in installed_majors:
            continue

        final_records.append(rec)

    final_records.sort(key=lambda r: (0 if r["status"] == "UNINSTALLED" else 1, r["vendor"], r["product"], r["version"]))
    return final_records
