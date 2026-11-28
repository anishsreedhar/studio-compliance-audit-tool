@echo off
setlocal EnableExtensions

REM ============================================================================
REM Studio Compliance Audit Agent (StudioSAM v2.7.0) - IT Headless Batch Runner
REM - Requires ZERO Python installed on target workstations (uses standalone EXE)
REM - Strictly READ-ONLY forensic scan (safe under active audit-freeze)
REM - Priority Vendors Only (Foundry, SideFX Houdini, Adobe, Autodesk + Anti-Forensics) ON by default
REM - Saves reports into \\mom\IT_TEMP\complaince_reports\<HOSTNAME>\ (multi-PC safe)
REM - Non-blocking: safe for GPO, PDQ Deploy, SCCM, Task Scheduler, PsExec, WinRM
REM
REM Optional overrides (pass as arguments to this .bat):
REM   Run_Compliance_Audit_IT.bat --no-priority-only     (include all vendors)
REM   Run_Compliance_Audit_IT.bat --no-deep-scan         (fast scan, skip full drive sweep)
REM   Run_Compliance_Audit_IT.bat --output-dir "C:\Temp" (override output folder)
REM ============================================================================

set "EXE_PATH=%~dp0StudioComplianceAudit.exe"
set "REPORTS_ROOT=\\mom\IT_TEMP\complaince_reports"

if not exist "%EXE_PATH%" (
    echo [ERROR] StudioComplianceAudit.exe not found next to this batch file:
    echo         "%EXE_PATH%"
    exit /b 1
)

echo ============================================================================
echo  Studio Compliance Audit Agent (IT Headless Mode - No Python Required)
echo  Host         : %COMPUTERNAME%
echo  Report Target: %REPORTS_ROOT%\%COMPUTERNAME%\
echo  Scope        : Priority Vendors (Foundry, SideFX, Adobe, Autodesk) + Anti-Forensics
echo ============================================================================

REM Warn if not running elevated (Admin recommended for Amcache/VSS/Prefetch/Event Logs)
net session >nul 2>&1
if %ERRORLEVEL% NEQ 0 (
    echo [WARN] Not running as Administrator. Run elevated for full VSS/Amcache/Prefetch coverage.
)

"%EXE_PATH%" full --priority-only --per-host-subdir --output-dir "%REPORTS_ROOT%" %*
set "EXIT_CODE=%ERRORLEVEL%"

echo.
if %EXIT_CODE% EQU 0 (
    echo [DONE] Audit completed cleanly for %COMPUTERNAME%.
) else if %EXIT_CODE% EQU 2 (
    echo [DONE] Audit completed for %COMPUTERNAME% with CRITICAL/HIGH findings ^(exit code 2^).
) else (
    echo [ERROR] Audit exited with code %EXIT_CODE% on %COMPUTERNAME%.
)

endlocal & exit /b %EXIT_CODE%
