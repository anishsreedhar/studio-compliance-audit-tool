"""Module 2: Studio Central Storage Scene Metadata & Concurrency Auditor (Read-Only)."""

from __future__ import annotations

import csv
import json
import os
import re
import threading
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from . import __version__

LogCallback = Callable[[str], None]
ProgressCallback = Callable[[int, str], None]

SCENE_EXTENSIONS = {".nk", ".nknc", ".hip", ".hiplc", ".hipnc", ".ma", ".mb"}
EXR_EXTENSION = ".exr"

NUKE_NC_PATTERNS = [
    re.compile(r"define_window_type\s+noncommercial", re.IGNORECASE),
    re.compile(r"license_type\s+nc\b", re.IGNORECASE),
    re.compile(r"NukeX?\s+\d+\.\d+v\d+\s+Non-commercial", re.IGNORECASE),
    re.compile(r"Non-commercial\s+Nuke", re.IGNORECASE),
]

MAYA_NC_PATTERNS = [
    re.compile(r'fileInfo\s+"license"\s+"(student|cutdown|ple|educational)"', re.IGNORECASE),
    re.compile(r"Maya\s+Student\s+Version", re.IGNORECASE),
    re.compile(r"Autodesk\s+Maya.*Personal\s+Learning\s+Edition", re.IGNORECASE),
]

# Tighter binary Maya (.mb) patterns to avoid false positives from node names like "student_rig"
MAYA_MB_PATTERNS = [
    re.compile(rb"license\x00{1,4}(student|cutdown|ple|educational)", re.IGNORECASE),
    re.compile(rb"Maya\s+Student\s+Version", re.IGNORECASE),
    re.compile(rb"Personal\s+Learning\s+Edition", re.IGNORECASE),
]

# Fast binary header check for OpenEXR Nuke Non-Commercial / Watermark attributes
EXR_NC_PATTERNS = [
    re.compile(rb"nuke/[^\x00]{0,40}non[-_ ]?commercial", re.IGNORECASE),
    re.compile(rb"Non-commercial\s+Nuke", re.IGNORECASE),
]


def inspect_scene_file(file_path: Path) -> dict[str, Any]:
    """Read-only header inspection of a single VFX scene or EXR render file."""
    ext = file_path.suffix.lower()
    result: dict[str, Any] = {
        "file_path": str(file_path),
        "extension": ext,
        "size_bytes": 0,
        "modified_utc": "",
        "hour_bucket": "",
        "ten_min_bucket": "",
        "violation": None,
        "read_error": None,
    }

    try:
        stat = file_path.stat()
        mtime_dt = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc)
        result["size_bytes"] = stat.st_size
        result["modified_utc"] = mtime_dt.isoformat()
        result["hour_bucket"] = mtime_dt.strftime("%Y-%m-%d %H:00 UTC")
        ten_min = (mtime_dt.minute // 10) * 10
        result["ten_min_bucket"] = mtime_dt.strftime(f"%Y-%m-%d %H:{ten_min:02d} UTC")

        if ext == ".hipnc":
            result["violation"] = {
                "severity": "CRITICAL",
                "code": "HOUDINI_NON_COMMERCIAL",
                "detail": "Houdini Apprentice / Non-Commercial (.hipnc) file in production storage",
            }
        elif ext == ".hiplc":
            result["violation"] = {
                "severity": "HIGH",
                "code": "HOUDINI_LIMITED_COMMERCIAL",
                "detail": "Houdini Indie / Limited Commercial (.hiplc) file detected — verify studio licensing",
            }
        elif ext == ".nknc":
            result["violation"] = {
                "severity": "CRITICAL",
                "code": "NUKE_NON_COMMERCIAL_FILE",
                "detail": "Nuke Non-Commercial encrypted (.nknc) script in production storage",
            }
        elif ext == ".nk":
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                header = "".join(f.readline() for _ in range(60))
            for pat in NUKE_NC_PATTERNS:
                if pat.search(header):
                    result["violation"] = {
                        "severity": "CRITICAL",
                        "code": "NUKE_NON_COMMERCIAL_HEADER",
                        "detail": f"Matched Nuke NC signature: {pat.pattern}",
                    }
                    break
        elif ext == ".ma":
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                header = "".join(f.readline() for _ in range(80))
            for pat in MAYA_NC_PATTERNS:
                if pat.search(header):
                    result["violation"] = {
                        "severity": "CRITICAL",
                        "code": "MAYA_EDUCATIONAL_HEADER",
                        "detail": f"Matched Maya educational/student signature: {pat.pattern}",
                    }
                    break
        elif ext == ".mb":
            with open(file_path, "rb") as f:
                chunk = f.read(32768)
            for pat in MAYA_MB_PATTERNS:
                if pat.search(chunk):
                    result["violation"] = {
                        "severity": "CRITICAL",
                        "code": "MAYA_BINARY_EDU_SIGNATURE",
                        "detail": "Embedded student/educational/PLE license header in Maya binary (.mb)",
                    }
                    break
        elif ext == ".exr":
            with open(file_path, "rb") as f:
                chunk = f.read(8192)
            # Valid OpenEXR magic number: 76 2f 31 01
            if chunk[:4] == b"\x76\x2f\x31\x01":
                for pat in EXR_NC_PATTERNS:
                    if pat.search(chunk):
                        result["violation"] = {
                            "severity": "CRITICAL",
                            "code": "EXR_NON_COMMERCIAL_METADATA",
                            "detail": "Non-commercial Nuke attribute embedded in OpenEXR header",
                        }
                        break
    except OSError as exc:
        result["read_error"] = str(exc)

    return result


def parse_licensed_seats(spec: str | None) -> dict[str, int]:
    """Parse seat mapping string like 'Nuke=15,Maya=20,Houdini=10' into dict."""
    seats: dict[str, int] = {}
    if not spec:
        return seats
    for item in spec.split(","):
        item = item.strip()
        if "=" in item:
            k, v = item.split("=", 1)
            try:
                seats[k.strip()] = int(v.strip())
            except ValueError:
                pass
    return seats


def run_storage_audit(
    roots: list[str],
    output_dir: str | Path = "./reports",
    workers: int = 8,
    scan_exr: bool = False,
    licensed_seats: dict[str, int] | None = None,
    log_cb: LogCallback | None = None,
    progress_cb: ProgressCallback | None = None,
    stop_event: threading.Event | None = None,
) -> tuple[dict[str, Any], Path, Path]:
    """Scan production storage roots for non-commercial scene files & peak save concurrency."""
    log = log_cb or (lambda m: print(m))
    progress = progress_cb or (lambda pct, label: None)
    stop = stop_event or threading.Event()

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    target_exts = set(SCENE_EXTENSIONS)
    if scan_exr:
        target_exts.add(EXR_EXTENSION)

    progress(5, "Indexing production scene files...")
    log(f"[*] Indexing scene files across: {', '.join(roots)}")
    scene_files: list[Path] = []
    for root in roots:
        root_path = Path(root)
        if not root_path.exists():
            log(f"[!] Root path does not exist (skipped): {root}")
            continue
        for dirpath, _, filenames in os.walk(root_path):
            if stop.is_set():
                break
            for fname in filenames:
                if os.path.splitext(fname)[1].lower() in target_exts:
                    scene_files.append(Path(dirpath) / fname)

    total = len(scene_files)
    log(f"[*] Inspecting {total} files using {workers} threads...")
    progress(20, f"Inspecting {total} scene files...")

    violations: list[dict[str, Any]] = []
    read_errors = 0
    hourly_by_dcc: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    ten_min_by_dcc: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    dcc_file_counts: dict[str, int] = defaultdict(int)

    ext_to_dcc = {
        ".nk": "Nuke",
        ".nknc": "Nuke",
        ".hip": "Houdini",
        ".hiplc": "Houdini",
        ".hipnc": "Houdini",
        ".ma": "Maya",
        ".mb": "Maya",
        ".exr": "OpenEXR",
    }

    processed = 0
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for res in pool.map(inspect_scene_file, scene_files):
            if stop.is_set():
                break
            processed += 1
            if total > 0 and processed % max(1, total // 20) == 0:
                pct = 20 + int((processed / total) * 70)
                progress(pct, f"Inspected {processed}/{total} files...")

            if res.get("read_error"):
                read_errors += 1
                continue

            dcc = ext_to_dcc.get(res["extension"], "Other")
            dcc_file_counts[dcc] += 1
            if res["hour_bucket"]:
                hourly_by_dcc[dcc][res["hour_bucket"]] += 1
            if res["ten_min_bucket"]:
                ten_min_by_dcc[dcc][res["ten_min_bucket"]] += 1

            if res["violation"]:
                violations.append(
                    {
                        "severity": res["violation"]["severity"],
                        "code": res["violation"]["code"],
                        "detail": res["violation"]["detail"],
                        "file_path": res["file_path"],
                        "modified_utc": res["modified_utc"],
                    }
                )

    peak_concurrency: dict[str, Any] = {}
    seat_map = {k.lower(): v for k, v in (licensed_seats or {}).items()}
    seat_overage_alerts: list[dict[str, Any]] = []

    for dcc, buckets in hourly_by_dcc.items():
        if not buckets or dcc == "OpenEXR":
            continue
        peak_hour, peak_hour_cnt = max(buckets.items(), key=lambda x: x[1])
        t_buckets = ten_min_by_dcc.get(dcc, {})
        peak_10m, peak_10m_cnt = max(t_buckets.items(), key=lambda x: x[1]) if t_buckets else ("", 0)
        purchased = seat_map.get(dcc.lower())
        entry: dict[str, Any] = {
            "total_files": dcc_file_counts[dcc],
            "peak_hour_utc": peak_hour,
            "saves_in_peak_hour": peak_hour_cnt,
            "peak_10min_utc": peak_10m,
            "saves_in_peak_10min": peak_10m_cnt,
            "licensed_seats": purchased,
        }
        peak_concurrency[dcc] = entry
        if purchased is not None and peak_10m_cnt > purchased:
            alert = {
                "severity": "HIGH",
                "code": "SEAT_CONCURRENCY_OVERAGE",
                "detail": f"{dcc} recorded {peak_10m_cnt} saves in 10-min window ({peak_10m}) vs {purchased} licensed seats — reconcile RLM/FlexNet logs.",
                "file_path": f"CONCURRENCY://{dcc}/{peak_10m}",
                "modified_utc": datetime.now(timezone.utc).isoformat(),
            }
            seat_overage_alerts.append(alert)
            violations.append(alert)

    report = {
        "tool_version": __version__,
        "scan_timestamp": datetime.now(timezone.utc).isoformat(),
        "scanned_roots": roots,
        "scan_exr_enabled": scan_exr,
        "total_files_scanned": total,
        "read_errors": read_errors,
        "total_violations": len(violations),
        "peak_hourly_save_concurrency": peak_concurrency,
        "seat_overage_alerts": seat_overage_alerts,
        "violations": violations,
    }

    json_path = out_dir / "storage_compliance_report.json"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    csv_path = out_dir / "storage_compliance_report.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["severity", "code", "detail", "file_path", "modified_utc"])
        writer.writeheader()
        writer.writerows(violations)

    progress(100, f"Storage scan complete ({len(violations)} flags)")
    log(f"[+] Storage scan complete: {len(violations)} violations found across {total} files (read errors: {read_errors}).")
    log(f"[+] JSON report: {json_path}")
    log(f"[+] CSV report : {csv_path}")
    return report, json_path, csv_path
