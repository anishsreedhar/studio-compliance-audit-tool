"""Build script to compile StudioComplianceAudit.exe via PyInstaller."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

# Exclude heavy unrelated packages installed in the global Python environment
# so the standalone executable stays compact (~12-18 MB) and fast to launch.
EXCLUDED_MODULES = [
    "torch", "torchvision", "torchaudio", "ultralytics", "jax", "jaxlib",
    "scipy", "numpy", "pandas", "polars", "pyarrow", "matplotlib", "plotly",
    "altair", "cv2", "PIL", "OpenImageIO", "PySide6", "shiboken6", "PyQt5",
    "PyQt6", "pyqtgraph", "streamlit", "fastapi", "uvicorn", "starlette",
    "sqlalchemy", "psycopg", "sklearn", "scikit-learn", "librosa", "numba",
    "llvmlite", "mediapipe", "IPython", "ipykernel", "jupyter", "jupyter_core",
    "pytest", "Cython", "cryptography", "sympy", "networkx", "openpyxl",
    "fpdf", "watchdog", "tornado", "zmq", "pyzmq", "pydeck", "rich", "pefile",
]


def main() -> int:
    parser = argparse.ArgumentParser(description="Compile StudioComplianceAudit.exe")
    parser.add_argument(
        "--uac-admin",
        action="store_true",
        help="Embed requireAdministrator UAC manifest into the compiled .exe",
    )
    parser.add_argument(
        "--name",
        default="StudioComplianceAudit",
        help="Output executable base name (default: StudioComplianceAudit)",
    )
    parser.add_argument(
        "--dist-dir",
        default="dist",
        help="Output directory relative to project root (default: dist)",
    )
    parser.add_argument(
        "--default-output-dir",
        default="",
        help="Bake a custom default reports directory (e.g. \\\\mom\\IT_TEMP\\complaince_reports) into this build",
    )
    parser.add_argument(
        "--per-host-subdir",
        action="store_true",
        help="Bake per_host_subdir=true so each workstation writes into <ReportsDir>\\<HOSTNAME>\\ (collision-free fleet runs)",
    )
    parser.add_argument(
        "--priority-only",
        action="store_true",
        help="Bake priority_only=true so Priority Vendors Only (Foundry/SideFX/Adobe/Autodesk + anti-forensics) is ON by default",
    )
    args = parser.parse_args()

    root = Path(__file__).resolve().parent
    dist_path = (root / args.dist_dir).resolve()
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--console",
        "--name",
        args.name,
        "--distpath",
        str(dist_path),
        "--version-file",
        str(root / "version_info.txt"),
    ]
    if args.uac_admin:
        cmd.append("--uac-admin")

    temp_profile: Path | None = None
    if args.default_output_dir or args.per_host_subdir or args.priority_only:
        tmp_dir = Path(tempfile.mkdtemp(prefix="studiosam_profile_"))
        temp_profile = tmp_dir / "build_profile.json"
        profile_data: dict[str, object] = {}
        if args.default_output_dir:
            profile_data["default_output_dir"] = args.default_output_dir
        if args.per_host_subdir:
            profile_data["per_host_subdir"] = True
        if args.priority_only:
            profile_data["priority_only"] = True
        temp_profile.write_text(json.dumps(profile_data, indent=2), encoding="utf-8")
        cmd.extend(["--add-data", f"{temp_profile};."])

    for mod in EXCLUDED_MODULES:
        cmd.extend(["--exclude-module", mod])

    cmd.append(str(root / "main.py"))

    print("[*] Running PyInstaller:")
    print("    " + " ".join(cmd))
    try:
        res = subprocess.run(cmd, cwd=str(root))
    finally:
        if temp_profile and temp_profile.exists():
            try:
                temp_profile.unlink()
                temp_profile.parent.rmdir()
            except OSError:
                pass

    if res.returncode == 0:
        exe_path = dist_path / f"{args.name}.exe"
        size_mb = exe_path.stat().st_size / (1024 * 1024)
        print(f"\n[+] Build succeeded: {exe_path} ({size_mb:.2f} MB)")
        if args.default_output_dir:
            print(f"[+] Baked default reports directory: {args.default_output_dir}")
        if args.per_host_subdir:
            print("[+] Baked default per_host_subdir  : True")
        if args.priority_only:
            print("[+] Baked default priority_only    : True")
    return res.returncode


if __name__ == "__main__":
    raise SystemExit(main())
