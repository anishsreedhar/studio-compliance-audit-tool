@echo off
setlocal EnableExtensions

REM ============================================================================
REM Studio Compliance Audit Agent - IT Master Fleet Dashboard Builder
REM - Requires ZERO Python installed (uses standalone StudioComplianceAudit.exe)
REM - Recursively scans all <HOSTNAME>\ subfolders under \\mom\IT_TEMP\complaince_reports
REM - Builds one combined studio-wide compliance_dashboard.html, CSV, and .prom
REM ============================================================================

set "EXE_PATH=%~dp0StudioComplianceAudit.exe"
set "REPORTS_ROOT=\\mom\IT_TEMP\complaince_reports"

if not exist "%EXE_PATH%" (
    echo [ERROR] StudioComplianceAudit.exe not found next to this batch file:
    echo         "%EXE_PATH%"
    exit /b 1
)

echo [*] Aggregating all workstation reports under "%REPORTS_ROOT%" ...
"%EXE_PATH%" aggregate --reports-dir "%REPORTS_ROOT%" %*
set "EXIT_CODE=%ERRORLEVEL%"

echo.
if %EXIT_CODE% EQU 0 (
    echo [DONE] Master fleet dashboard generated in "%REPORTS_ROOT%\"
) else (
    echo [ERROR] Aggregation exited with code %EXIT_CODE%.
)

endlocal & exit /b %EXIT_CODE%
