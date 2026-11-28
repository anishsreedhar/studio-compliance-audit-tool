# Studio Software Compliance & Anti-Piracy Audit Tool (StudioSAM v2.7.0)

Standalone, strictly **Read-Only** software compliance and anti-forensic audit toolkit for VFX/animation studios, compiled into a single portable Windows executable (`StudioComplianceAudit.exe`) requiring **zero Python** on target workstations.

Supports both **headless CLI / batch automation** (GPO, PDQ Deploy, SCCM, Task Scheduler, PsExec, Deadline) and an **interactive dark-mode desktop GUI**.

---

## Key Capabilities (v2.7.0)

### 1. Priority Vendor & Crack Forensics
Focused on studio-critical DCC suites — **Foundry** (Nuke, Mari, Katana, Modo, Hiero), **SideFX** (Houdini, `sesinetd`), **Adobe** (Photoshop, After Effects, Premiere Pro, Illustrator, InDesign, Media Encoder, Audition, Substance 3D), and **Autodesk** (Maya, 3ds Max, Arnold, Mudbox, MotionBuilder) — plus broad piracy signature detection:
- **Native Win32 Verification**: Offline `WinVerifyTrust` (`wintrust.dll`) Authenticode signature verification, native `version.dll` PE metadata inspection, PE compile timestamp checks, and multi-hash Golden SHA-256 allowlist (`golden_manifest.json` with `--append` multi-version merging).
- **High-Speed Deep Drive Sweep**: 32-thread work-stealing `os.scandir` + 24-thread Win32 inspector with 1 KB PE security-directory pre-checks (sweeps ~1M files in ~25 seconds).
- **License Server & Hijack Checks**: Hosts-file telemetry blocks, firewall blocks, rogue license ports/services, environment variable hijacks (`RLM_LICENSE`, `foundry_LICENSE`, `ADSKFLEX_LICENSE_FILE`, `SESI_LMHOST`), SideFX `sesinetd.exe` vs `sesictrl.exe` sibling tampering & `C:\Windows\keys\licenses` keygen checks, Adobe GenP/CCStopper/AppsPanelBL checks, and live running DCC process DLL memory-map checks.

### 2. 13-Layer Historical & Uninstalled Software Tracker (`software_history.py`)
Detects both **currently installed** and **previously installed / uninstalled** priority software versions across:
- Live Program Files + HKLM/HKCU Uninstall baseline
- Live & Volume Shadow Copy (VSS) `SYSTEM` ShimCache (`AppCompatCache`)
- Multi-VSS `Amcache.hve` (`InventoryApplication` & `InventoryApplicationFile`)
- Older VSS `SOFTWARE` Uninstall hives & VSS `SRUDB.dat` (SRUM)
- Prefetch Section C executable paths (native `ntdll.dll` MAM decompression)
- BAM/DAM, ROT13 UserAssist, WER `ReportArchive`, CompatAssistant/MuiCache
- MsiInstaller Event Logs (`1033`, `1034`, `11707`, `11724`)
- User AppData / ProgramData / Documents residue (with Adobe internal version normalization, e.g., `26.0` -> `2026`)

### 3. Anti-Forensic Tampering & Reformat Detection
- NTFS `$UsnJrnl` integrity (`fsutil usn queryjournal C:`)
- `Amcache.hve`, `SRUDB.dat`, `AppCompatCache`, and Prefetch tampering/disabled checks
- Windows Event Logs (`1102`/`104` log clears, `4616` clock rollbacks, `4104` anti-forensic PowerShell commands, `8210`/`8193` System Restore rollbacks)
- Recent OS reformat detection (`InstallDate` + `.lnk` Volume Serial mismatch) & timestomping heuristics

### 4. Multi-PC Fleet Safe & Offline Executive Reporting
- **Per-Hostname Subfolder Isolation (`--per-host-subdir`)**: Each workstation writes into `<ReportsDir>\<HOSTNAME>\` so 50+ machines can run simultaneously against one SMB share with zero file locks.
- **Recursive Fleet Aggregation (`aggregate`)**: Scans all `<HOSTNAME>\*_audit_report.json` subfolders (deduplicating to newest scan per host) to generate one combined offline dark-mode `compliance_dashboard.html`, `all_findings_export.csv`, and `studio_compliance.prom` with atomic lock-safe writes.
- **Central Storage Audit (`storage`)**: Scans `.nk`, `.nknc`, `.hip`, `.hiplc`, `.hipnc`, `.ma`, `.mb`, and optional `.exr` files for non-commercial/educational headers and floating seat concurrency spikes.

---

## Quick Start (CLI & IT Deployment)

### Run Endpoint Audit + Dashboard (Single Machine or Fleet)
```powershell
.\StudioComplianceAudit.exe full --priority-only --per-host-subdir --output-dir "\\server\share\reports"
```

### Build Master Studio-Wide Dashboard Across All `<HOSTNAME>\` Subfolders
```powershell
.\StudioComplianceAudit.exe aggregate --reports-dir "\\server\share\reports" --open-browser
```

### Generate Golden SHA-256 Baseline (on verified clean workstations)
```powershell
.\StudioComplianceAudit.exe manifest --manifest "golden_manifest.json"
# Merge additional versions from another clean workstation:
.\StudioComplianceAudit.exe manifest --manifest "golden_manifest.json" --append
```

### Scan Production Storage for Non-Commercial Scenes & Seat Concurrency
```powershell
.\StudioComplianceAudit.exe storage `
  --roots "\\nas\projects\show_a" "\\nas\projects\show_b" `
  --seats "Nuke=15,Maya=20,Houdini=10" `
  --scan-exr `
  --output-dir .\reports
```

---

## Building from Source

```powershell
pip install -r requirements.txt

# 1. Regular local build (defaults to <exe_folder>\reports):
python build_exe.py

# 2. Custom IT network build (baked network share + per-host subfolders + priority vendors ON by default):
python build_exe.py `
  --dist-dir dist_mom `
  --default-output-dir "\\mom\IT_TEMP\complaince_reports" `
  --per-host-subdir `
  --priority-only
```

Ready-to-use IT batch runners (`Run_Compliance_Audit_IT.bat`, `Rebuild_Master_Fleet_Dashboard.bat`) and deployment documentation are included in [`scripts/`](scripts/).

---

## Governance & Audit-Freeze Warning
This toolkit operates strictly in **READ-ONLY** mode. Never delete Prefetch files, registry keys, `$UsnJrnl`, or Event Logs after receiving a formal vendor or BSA audit notice. During routine internal hygiene sweeps (prior to any notice), isolate flagged machines, archive the JSON report, quarantine contaminated scene files, and wipe/re-image via PXE/MDT.
