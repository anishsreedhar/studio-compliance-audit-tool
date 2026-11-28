"""Top-level entry point for StudioComplianceAudit.exe (PyInstaller target)."""

import sys
from audit_tool.cli import main

if __name__ == "__main__":
    sys.exit(main())
