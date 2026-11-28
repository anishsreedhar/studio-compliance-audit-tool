"""Configuration, high-precision signatures, and exclusion rules for StudioSAM v2.0."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path


def _load_build_profile() -> dict:
    search_bases = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        search_bases.append(Path(meipass))
    search_bases.append(Path(__file__).resolve().parent.parent)

    for base in search_bases:
        prof = base / "build_profile.json"
        if prof.is_file():
            try:
                return json.loads(prof.read_text(encoding="utf-8-sig"))
            except Exception:
                pass
    return {}


def get_default_per_host_subdir() -> bool:
    """Return True if this build is configured to write each workstation's reports into <output_dir>\\<HOSTNAME>\\."""
    return bool(_load_build_profile().get("per_host_subdir", False))


def get_default_priority_only() -> bool:
    """Return True if this build defaults to Priority Vendors Only (Foundry, SideFX, Adobe, Autodesk + anti-forensics)."""
    return bool(_load_build_profile().get("priority_only", False))


def get_default_output_dir(for_gui: bool = False) -> str:
    """
    Return the default reports directory.
    If a build_profile.json was bundled into this executable (e.g. for a studio network share),
    return its default_output_dir; otherwise default to '<exe_dir>\\reports' when running as a
    compiled .exe (or '<cwd>\\reports' when running from Python source).
    """
    val = str(_load_build_profile().get("default_output_dir", "")).strip()
    if val:
        return val

    if getattr(sys, "frozen", False):
        return str(Path(sys.executable).resolve().parent / "reports")
    if for_gui:
        return str(Path.cwd() / "reports")
    return "./reports"

# Vendor & DCC keywords (used with word-boundary / context checks)
VENDOR_KEYWORDS = (
    "foundry", "nuke", "mari", "katana", "modo", "hiero", "flix",
    "autodesk", "maya", "3dsmax", "arnold", "mudbox", "motionbuilder",
    "sidefx", "houdini", "mantra", "karma", "sesinetd",
    "adobe", "substance", "aftereffects", "afterfx", "premiere", "photoshop", "illustrator",
    "maxon", "zbrush", "cinema4d", "cinema 4d", "redshift", "redgiant",
    "chaos", "vray", "v-ray", "corona", "phoenixfd",
    "marvelous", "clo3d", "blackmagic", "fusion", "resolve",
    "topaz", "borisfx", "mocha", "silhouette", "sapphire", "syntheyes", "pftrack",
    "reprise", "rlm", "flexnet", "flexlm", "adskflex", "lmgrd",
)

# High-confidence piracy / crack / release-group regex patterns (word-boundary safe:
# avoids matching "dispatcher" -> patcher, "cracked_shale" / "cracksMask" -> crack,
# "shot_310_repack" -> repack, etc.)
CRACK_PATTERNS = (
    re.compile(r"\bkeygen\b", re.IGNORECASE),
    re.compile(r"\bpatcher\b", re.IGNORECASE),
    re.compile(r"\bxf[-_]?adsk\b", re.IGNORECASE),
    re.compile(r"\bx[-_]?force\b", re.IGNORECASE),
    re.compile(r"\bamtlib\b", re.IGNORECASE),
    re.compile(r"\bamtemu\b", re.IGNORECASE),
    re.compile(r"\badobegenp\b", re.IGNORECASE),
    re.compile(r"\bgenp\b", re.IGNORECASE),
    re.compile(r"\bccstopper\b", re.IGNORECASE),
    re.compile(r"\badsknlm\b", re.IGNORECASE),
    re.compile(r"\bxf[-_]?foundry\b", re.IGNORECASE),
    re.compile(r"\bflt[-_]?crack\b", re.IGNORECASE),
    re.compile(r"\bsesinetd[-_]?crack\b", re.IGNORECASE),
    re.compile(r"\bssq[-_]?mix\b", re.IGNORECASE),
    re.compile(r"\bamped\b", re.IGNORECASE),
    re.compile(r"\bm0nkrus\b", re.IGNORECASE),
    re.compile(r"\bmagnitude\b", re.IGNORECASE),
    re.compile(r"\bvfxmed\b", re.IGNORECASE),
    re.compile(r"\bcgpersia\b", re.IGNORECASE),
    re.compile(r"\bcgpeers\b", re.IGNORECASE),
    re.compile(r"\bkmsauto\b", re.IGNORECASE),
    re.compile(r"\bkmspico\b", re.IGNORECASE),
    re.compile(r"\blicgen\b", re.IGNORECASE),
    re.compile(r"\brlm[-_]?crack\b", re.IGNORECASE),
    re.compile(r"\bprecracked\b", re.IGNORECASE),
    re.compile(r"\bcracked\s+by\b", re.IGNORECASE),
    re.compile(r"\bcrack\b", re.IGNORECASE),
    re.compile(r"\bmedicine\b", re.IGNORECASE),
    re.compile(r"(?:^|[\s_\-.])kg(?:[\s_\-.]|$)", re.IGNORECASE),
)

# Exact commercial DCC executable patterns for portable binary detection
# (prevents flagging artist/TD scripts like Maya_alembic_export_script.exe or HoudiniEnvToggle.exe)
PORTABLE_DCC_EXE_PATTERNS = (
    # Foundry
    "nuke*.exe",
    "mari*.exe",
    "katana*.exe",
    "modo*.exe",
    "hiero*.exe",
    "foundry.exe",
    "foundrylicenseutility.exe",
    # Autodesk
    "maya.exe",
    "mayabatch.exe",
    "3dsmax.exe",
    "mudbox.exe",
    "motionbuilder.exe",
    "adskflex.exe",
    "adsknlm*.exe",
    "adsklicensingagent.exe",
    "adsklicensingservice.exe",
    # SideFX Houdini
    "houdini.exe",
    "houdinifx.exe",
    "houdinicore.exe",
    "hython.exe",
    "hbatch.exe",
    "sesinetd.exe",
    # Adobe
    "afterfx.exe",
    "photoshop.exe",
    "illustrator.exe",
    "indesign.exe",
    "adobe premiere pro.exe",
    "adobe media encoder.exe",
    "adobe audition.exe",
    "adobe substance 3d*.exe",
    "genp*.exe",
    "adobegenp*.exe",
    "ccstopper*.exe",
    # Other VFX & License Daemons
    "zbrush.exe",
    "cinema 4d.exe",
    "cinema4d.exe",
    "marvelousdesigner*.exe",
    "fusion.exe",
    "resolve.exe",
    "vray.exe",
    "vray_*.exe",
    "rlm.exe",
    "lmgrd.exe",
    "lmtools.exe",
)

# Legitimate developer / system tools that contain words like "keygen" or "flame"
BENIGN_TOOL_EXES = {
    "ssh-keygen.exe",
    "pyrsa-keygen.exe",
    "puttygen.exe",
    "gpg-agent.exe",
    "flamenco-worker.exe",
    "flamenco-manager.exe",
    "flame.exe",  # GIMP flame plugin (checked unless Company is Autodesk)
}

# Commercial vendor names expected in PE CompanyName / ProductName of real DCC binaries
COMMERCIAL_PE_VENDORS = (
    "autodesk",
    "foundry",
    "side effects",
    "sidefx",
    "adobe",
    "maxon",
    "pixologic",
    "chaos",
    "reprise software",
    "flexera",
    "blackmagic design",
    "boris fx",
    "borisfx",
    "clo virtual fashion",
    "marvelous",
    "topaz labs",
    "m0nkrus",
    "magnitude",
)

# Legitimate official vendor installer/updater/telemetry helpers that live in ProgramData/Temp
OFFICIAL_VENDOR_HELPER_EXES = {
    "adpsdkutil.exe",
    "adpclientservice.exe",
    "adskuninstallhelper.exe",
    "odis_uninstaller.exe",
    "processmanager.exe",
    "loganalyzer.exe",
    "adupdatechecker.exe",
    "adselfupdateinstaller.exe",
    "adsvchost.exe",
    "downloadmanager.exe",
    "autodeskdesktopservice.exe",
    "removeodis.exe",
    "autodeskaccessservicehost.exe",
    "adappmgr.exe",
    "adskaccesscore.exe",
    "adskaccessservicehost.exe",
    "adskidentitymanager.exe",
}

# Vendor licensing, activation, and telemetry domains to check in hosts file
VENDOR_DOMAINS = (
    # Foundry
    "foundry.com", "thefoundry.co.uk", "foundrylicensing.com",
    # Autodesk
    "autodesk.com", "autodesk.net", "akamaiedge.net",
    # Adobe (including Genuine Service / GenP blocklists)
    "adobe.io", "adobe.com", "adobelogin.com", "adobestats.io",
    "lm.licenses.adobe.com", "adobegenuine.com", "adobejanus.com", "adobesc.com",
    # SideFX Houdini
    "sidefx.com",
    # Other VFX & Floating License Managers
    "maxon.net", "maxon.de", "pixologic.com",
    "chaos.com", "chaosgroup.com",
    "marvelousdesigner.com", "clo3d.com",
    "blackmagicdesign.com",
    "reprisesoftware.com", "flexerasoftware.com", "revenera.com",
    "borisfx.com", "topazlabs.com",
)

# System DLL names commonly abused as crack proxy-DLL shims when placed in non-system app folders
PROXY_DLL_NAMES = {
    "version.dll",
    "winmm.dll",
    "netapi32.dll",
    "dxgi.dll",
    "winhttp.dll",
    "dbghelp.dll",
    "msimg32.dll",
    "ws2_32.dll",
    "iphlpapi.dll",
    "amtlib.dll",
    "rlm.dll",
}

# Known rogue/local floating license daemon ports
LICENSE_PORTS = {
    5053: "Reprise License Manager (RLM)",
    4101: "Foundry Licensing Utility (RLM)",
    1055: "ANSYS / FlexNet License Manager",
    1715: "SideFX Houdini License Server (sesinetd)",
    **{p: f"FlexNet / Autodesk License Manager (port {p})" for p in range(27000, 27010)},
}

# Target DCC binaries & key licensing DLLs for Golden SHA-256 Manifest + Program Files HashMismatch check
# (Includes Adobe GenP target DLLs like AppsPanelBL.dll, AfterFXLib.dll, Registration.dll & Autodesk adlmint.dll)
GOLDEN_TARGET_PATTERNS = (
    # Foundry
    "Nuke*.exe",
    "Mari*.exe",
    "Katana*.exe",
    "Modo*.exe",
    "foundry.exe",
    "rlm.dll",
    "rlm.exe",
    # Autodesk
    "maya.exe",
    "mayabatch.exe",
    "3dsmax.exe",
    "mudbox.exe",
    "motionbuilder.exe",
    "adskflex.exe",
    "AdskLicensingSDK*.dll",
    "AdskLicensingAgent.exe",
    "AdskLicensingService.exe",
    "adlmint.dll",
    # SideFX Houdini
    "houdini*.exe",
    "hython.exe",
    "hbatch.exe",
    "sesinetd.exe",
    # Adobe (Creative Cloud, After Effects, Photoshop, Premiere, Illustrator, Substance 3D + GenP targets)
    "AfterFX.exe",
    "AfterFXLib.dll",
    "Photoshop.exe",
    "Illustrator.exe",
    "InDesign.exe",
    "Adobe Premiere Pro.exe",
    "Adobe Media Encoder.exe",
    "Adobe Audition.exe",
    "Adobe Substance 3D*.exe",
    "AppsPanelBL.dll",
    "Registration.dll",
    "amtlib.dll",
    # Other VFX
    "ZBrush.exe",
    "Cinema 4D.exe",
    "MarvelousDesigner*.exe",
    "Fusion.exe",
    "Resolve.exe",
    "vray.dll",
)

# Running DCC process names to inspect for live loaded DLLs (memory/reflective/proxy shim check)
LIVE_DCC_PROCESS_KEYWORDS = (
    "nuke", "mari", "katana", "modo", "hiero", "foundry",
    "maya", "3dsmax", "mudbox", "motionbuilder",
    "houdini", "hython", "sesinetd",
    "afterfx", "photoshop", "premiere", "illustrator", "indesign", "substance", "creative cloud",
    "zbrush", "cinema 4d", "marvelous", "fusion", "resolve",
    "rlm", "adskflex", "lmgrd",
)

# Priority vendor classification (Foundry, SideFX Houdini, Adobe, Autodesk)
PRIORITY_VENDORS = ("Foundry", "SideFX", "Adobe", "Autodesk")

_VENDOR_CLASSIFIERS = (
    ("Foundry", ("foundry", "nuke", "mari", "katana", "modo", "hiero", "flix", "flt", "reprise", "rlm", "5053", "4101")),
    ("SideFX", ("sidefx", "side effects", "houdini", "hython", "hbatch", "sesinetd", "hipnc", "hiplc", "1715", "karma", "mantra")),
    ("Adobe", ("adobe", "photoshop", "afterfx", "after effects", "premiere", "illustrator", "indesign", "substance", "audition", "media encoder", "creative cloud", "genp", "ccstopper", "amtlib", "amtemu", "appspanelbl", "m0nkrus")),
    ("Autodesk", ("autodesk", "maya", "3dsmax", "3ds max", "arnold", "mtoa", "mudbox", "motionbuilder", "adsk", "adlmint", "flexnet", "flexlm", "lmgrd", "lmtools", "27000", "xforce", "x-force", "ssq-mix", "magnitude")),
)

# License environment variables commonly hijacked by Foundry / Autodesk / SideFX cracks
LICENSE_ENV_VARS = (
    "foundry_LICENSE",
    "RLM_LICENSE",
    "ADSKFLEX_LICENSE_FILE",
    "LM_LICENSE_FILE",
    "SESI_LMHOST",
    "SOLIDANGLE_LICENSE",
    "ARNOLD_LICENSE",
)


def classify_vendor(text: str) -> tuple[str, bool]:
    """Classify a finding into (vendor_name, is_priority_vendor)."""
    low = text.lower()
    for vendor_name, tokens in _VENDOR_CLASSIFIERS:
        if any(tok in low for tok in tokens):
            return vendor_name, True
    return "Other", False

# Archive / disk image extensions checked for staged piracy archives & Zone.Identifier
ARCHIVE_EXTENSIONS = {".zip", ".7z", ".rar", ".iso", ".msi"}

# Virtual disk / container extensions for VM/WSL2 evasion checks
VM_DISK_EXTENSIONS = {".vhdx", ".vhd", ".vmdk", ".vdi", ".ova", ".ovf"}

# Orphaned vendor folders in AppData / ProgramData to check against installed Program Files
VENDOR_APPDATA_FOLDERS = {
    "foundry": ("foundry", "nuke", "mari", "katana", "modo"),
    "thefoundry": ("foundry", "nuke", "mari", "katana", "modo"),
    "autodesk": ("autodesk", "maya", "3ds max", "mudbox"),
    "sidefx": ("side effects software", "houdini"),
    "chaosgroup": ("chaos", "chaos group", "v-ray"),
    "chaos": ("chaos", "chaos group", "v-ray"),
    "maxon": ("maxon", "cinema 4d", "zbrush", "redshift"),
    "pixologic": ("pixologic", "maxon", "zbrush"),
    "reprise": ("reprise", "foundry", "nuke"),
    "borisfx": ("boris fx", "borisfx"),
}

# Benign official vendor installer/downloader/launcher name or PE product tokens
# (skipped when validly signed or ExpiredCert with intact hash and no crack keyword)
OFFICIAL_INSTALLER_TOKENS = (
    "webinstall",
    "install-houdini-launcher",
    "install_houdini_launcher",
    "houdini-py",
    "houdini-20.",
    "houdini-21.",
    "houdini-19.",
    "create_installer_",
    "maxon_app_",
    "substance_3d_",
    "reader_uk_install",
    "adberdr",
    "autodesk_maya_",
    "autodesk_3ds_max_",
    "autodesk_licensing-",
    "autodesk_nlm-",
    "mayausd_",
    "autodesk installation services",
    "autodesk create installer",
    "autodesk download manager",
    "autodesk installer",
    "autodesk access",
    "autodesk identity manager",
    "adobe installer",
    "adobe download manager",
    "adobe self extractor",
    "maxon installer",
    "houdini launcher",
    "senddmp.exe",
    "installcustomaction.exe",
    "setup.exe",
)

# Benign directory basenames pruned immediately during os.walk (O(1) set lookup)
PRUNE_DIR_NAMES = {
    "$recycle.bin",
    "system volume information",
    "winsxs",
    "node_modules",
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "site-packages",
    "gpucache",
    "code cache",
    "shadercache",
    "dxcache",
    "glcache",
    "nv_cache",
    "cache2",
    "service worker",
    "indexeddb",
    "npm-cache",
    "pip",
    "steamapps",
    "windowsapps",
    "megascans",
    "maxtree",
    "blenderaddons",
    "sidefxlabs",
    "gimpportable",
    "adappmgrrollbackbackup",
}

# Benign path substrings skipped during deep drive scan to eliminate false positives
BENIGN_PATH_FRAGMENTS = (
    "\\windows\\",
    "\\$recycle.bin\\",
    "\\system volume information\\",
    "\\appdata\\local\\microsoft\\",
    "\\appdata\\local\\google\\",
    "\\appdata\\local\\packages\\",
    "\\appdata\\local\\temp\\scoped_dir",
    "\\appdata\\local\\temp\\pytest-of-",
    "\\appdata\\local\\temp\\adappmgrrollbackbackup\\",
    "\\appdata\\local\\temp\\download_dest\\",
    "\\appdata\\local\\temp\\odis_download_dest\\",
    "\\appdata\\local\\claude-data\\",
    "\\appdata\\local\\pip\\",
    "\\appdata\\local\\uv\\",
    "\\appdata\\local\\npm-cache\\",
    "\\appdata\\local\\programs\\python\\",
    "\\appdata\\local\\programs\\git\\",
    "\\appdata\\local\\programs\\microsoft vs code\\",
    "\\appdata\\roaming\\code\\",
    "\\appdata\\roaming\\npm\\",
    "\\appdata\\roaming\\blender foundation\\",
    "\\programdata\\microsoft\\",
    "\\programdata\\package cache\\",
    "\\programdata\\nvidia corporation\\",
    "\\programdata\\autodesk\\adpsdk\\",
    "\\programdata\\autodesk\\uninstallers\\",
    "\\programdata\\autodesk\\adsklicensingservice\\",
    "\\programdata\\autodesk\\odis\\",
    "\\games\\",
    "\\dcs world\\",
    "\\megascans\\",
    "\\maxtree\\",
    "\\blenderaddons\\",
    "\\ayon\\",
    "\\ynput\\",
    "\\.venv\\",
    "\\venv\\",
    "\\site-packages\\",
    "\\node_modules\\",
    "\\.git\\",
    "\\winsxs\\",
)

# Windows KnownFolder GUIDs in UserAssist that resolve to official Program Files / System32
USERASSIST_OFFICIAL_GUIDS = (
    "{6d809377-6af0-444b-8957-a3773f02200e}",  # Program Files (64-bit)
    "{7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e}",  # Program Files (x86)
    "{905e63b6-c1bf-494e-b29c-65b732d3d21a}",  # Program Files (common)
    "{1ac14e77-02e7-4e5d-b744-2eb1ae5198b7}",  # System32
    "{d65231b0-b2f1-4857-a4ce-a8e7c6ea7d27}",  # SysWOW64
    "{f38bf404-1d43-42f2-9305-67de0b28fc23}",  # Windows
)

# Self-exclusion filenames so the compiled audit tool never flags itself
SELF_EXCLUSION_NAMES = {
    "studiocomplianceaudit.exe",
    "endpoint_audit.ps1",
    "storage_scene_audit.py",
    "aggregate_reports.py",
}


def match_crack_pattern(text: str) -> str | None:
    """Return matched piracy/crack token using word-boundary regexes, or None."""
    for pat in CRACK_PATTERNS:
        m = pat.search(text)
        if m:
            return m.group(0).strip(" _-.")
    return None


def get_self_exclusion_paths() -> list[str]:
    """Return normalized lowercase directory/file paths belonging to this running binary."""
    paths: set[str] = set()
    try:
        exe_path = Path(sys.executable).resolve()
        if getattr(sys, "frozen", False):
            paths.add(str(exe_path).lower())
            paths.add(str(exe_path.parent).lower())
    except OSError:
        pass

    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        try:
            paths.add(str(Path(meipass).resolve()).lower())
        except OSError:
            paths.add(str(meipass).lower())

    try:
        main_file = Path(sys.argv[0]).resolve()
        if main_file.name.lower() in SELF_EXCLUSION_NAMES:
            paths.add(str(main_file).lower())
    except OSError:
        pass

    return list(paths)


def is_path_excluded(full_path: str, extra_excludes: list[str] | None = None) -> bool:
    """Check if a file path should be skipped during deep drive traversal."""
    lower = full_path.lower()
    base = os.path.basename(lower)
    if base in SELF_EXCLUSION_NAMES:
        return True
    for frag in BENIGN_PATH_FRAGMENTS:
        if frag in lower:
            return True
    if extra_excludes:
        for ex in extra_excludes:
            ex_l = ex.lower()
            if ex_l and (lower == ex_l or lower.startswith(ex_l + "\\")):
                return True
    return False
