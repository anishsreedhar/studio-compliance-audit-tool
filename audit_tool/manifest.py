"""Golden Build SHA-256 Manifest Generator (Read-Only)."""

from __future__ import annotations

import fnmatch
import json
import os
import socket
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .config import GOLDEN_TARGET_PATTERNS
from .win_utils import compute_sha256, extract_pe_metadata, verify_authenticode

LogCallback = Callable[[str], None]


def generate_golden_manifest(
    manifest_path: str | Path = "./golden_manifest.json",
    search_roots: list[str] | None = None,
    workers: int | None = None,
    append: bool = False,
    log_cb: LogCallback | None = None,
) -> tuple[dict[str, Any], Path]:
    """
    Scan approved installation directories on a verified clean workstation
    and export baseline SHA-256 hashes + Authenticode status into golden_manifest.json
    using parallel worker threads. If append=True, merges new hashes into an existing
    manifest's allowed_sha256 lists (ideal when a studio runs multiple official DCC builds).
    """
    log = log_cb or (lambda m: print(m, flush=True))
    roots = [Path(r) for r in (search_roots or [r"C:\Program Files", r"C:\Program Files (x86)"])]
    out_path = Path(manifest_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    num_workers = max(1, workers if workers is not None else min(16, max(4, (os.cpu_count() or 4) * 2)))

    log(f"[*] Generating Golden SHA-256 Manifest from: {', '.join(str(r) for r in roots)} (threads={num_workers})")
    matched_files: list[Path] = []
    seen: set[str] = set()

    lower_patterns = [p.lower() for p in GOLDEN_TARGET_PATTERNS]
    exact_names = {p for p in lower_patterns if "*" not in p and "?" not in p}
    wildcard_patterns = [p for p in lower_patterns if "*" in p or "?" in p]
    skip_pf_dirs = {
        "windowsapps", "windows defender", "microsoft visual studio",
        "dotnet", "nodejs", "git", "reference assemblies", "windows nt",
    }

    top_dirs: list[Path] = []
    for root in roots:
        if not root.exists():
            continue
        try:
            for e in os.scandir(root):
                if e.is_dir(follow_symlinks=False) and e.name.lower() not in skip_pf_dirs:
                    top_dirs.append(Path(e.path))
        except OSError:
            continue

    def _walk_pf_dir(start_dir: Path) -> list[Path]:
        found: list[Path] = []
        base_depth = str(start_dir).count(os.sep)
        for dirpath, dirnames, filenames in os.walk(start_dir):
            # Official DCC binaries & licensing agents live within depth <= 5 of Program Files\<Vendor>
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
                found.append(Path(dirpath) / fname)
        return found

    with ThreadPoolExecutor(max_workers=num_workers) as pool:
        for batch in pool.map(_walk_pf_dir, top_dirs):
            for file_path in batch:
                key = str(file_path).lower()
                if key not in seen:
                    seen.add(key)
                    matched_files.append(file_path)

    def _hash_one(file_path: Path) -> dict[str, Any] | None:
        try:
            sha = compute_sha256(file_path)
            meta = extract_pe_metadata(file_path)
            sig = verify_authenticode(file_path)
            log(f"    + {file_path.name} ({sig.get('status', '')}) -> {sha[:16]}...")
            return {
                "file_name": file_path.name,
                "full_path": str(file_path),
                "sha256": sha,
                "product": meta.get("product", ""),
                "company": meta.get("company", ""),
                "version": meta.get("version", ""),
                "authenticode_status": sig.get("status", ""),
                "signer": sig.get("signer", ""),
            }
        except OSError as exc:
            log(f"    [!] Skipped {file_path}: {exc}")
            return None

    entries: list[dict[str, Any]] = []
    if matched_files:
        with ThreadPoolExecutor(max_workers=min(num_workers, len(matched_files))) as pool:
            for item in pool.map(_hash_one, matched_files):
                if item is not None:
                    entries.append(item)

    if append and out_path.exists():
        try:
            existing = json.loads(out_path.read_text(encoding="utf-8-sig"))
            merged_by_path: dict[str, dict[str, Any]] = {}
            for old in existing.get("binaries", []):
                fp_key = str(old.get("full_path", "")).lower()
                if not fp_key:
                    continue
                hashes = set()
                sh = str(old.get("sha256", "")).upper()
                if sh and not sh.startswith("REPLACE_WITH"):
                    hashes.add(sh)
                for ah in old.get("allowed_sha256", []) or []:
                    if ah and not str(ah).startswith("REPLACE_WITH"):
                        hashes.add(str(ah).upper())
                old["allowed_sha256"] = sorted(hashes)
                merged_by_path[fp_key] = old

            for new_e in entries:
                fp_key = new_e["full_path"].lower()
                if fp_key in merged_by_path:
                    cur = merged_by_path[fp_key]
                    hashes = set(cur.get("allowed_sha256", []))
                    hashes.add(new_e["sha256"])
                    cur["allowed_sha256"] = sorted(hashes)
                    cur["sha256"] = new_e["sha256"]
                else:
                    new_e["allowed_sha256"] = [new_e["sha256"]]
                    merged_by_path[fp_key] = new_e
            entries = list(merged_by_path.values())
            log(f"[*] Merged into existing manifest ({len(entries)} total tracked binary paths).")
        except Exception as exc:
            log(f"[!] Could not merge existing manifest ({exc}); writing fresh manifest.")

    entries.sort(key=lambda e: e["full_path"].lower())
    manifest_obj = {
        "tool_version": __version__,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_machine": os.environ.get("COMPUTERNAME") or socket.gethostname(),
        "total_binaries": len(entries),
        "binaries": entries,
    }
    out_path.write_text(json.dumps(manifest_obj, indent=2), encoding="utf-8")
    log(f"[+] Saved {len(entries)} golden binary entries to {out_path}")
    return manifest_obj, out_path
