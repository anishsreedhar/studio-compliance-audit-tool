@echo off
setlocal EnableExtensions

REM ============================================================================
REM Studio Compliance Audit Agent (StudioSAM v2.8.0) - IT Network Fleet Scanner
REM - Requires ZERO Python installed (uses standalone StudioComplianceAudit.exe)
REM - Run from ONE Domain Admin workstation to discover & audit ALL studio PCs
REM - Discovery: Active Directory + Local Subnet (SMB 445 / WinRM 5985)
REM - Auto-Cascade: WinRM -> Remote Task (SYSTEM) -> Agentless SMB + Remote Reg
REM - Priority Vendors (Foundry, SideFX, Adobe, Autodesk + Anti-Forensics) ON
REM - Automatically builds Master Fleet Dashboard in \\mom\IT_TEMP\complaince_reports\
REM
REM Common options (append to this .bat):
REM   Run_Network_Fleet_Audit_IT.bat --discover-only
REM   Run_Network_Fleet_Audit_IT.bat --subnet 192.168.10.0/24
REM   Run_Network_Fleet_Audit_IT.bat --hosts-file hosts.txt
REM   Run_Network_Fleet_Audit_IT.bat --include "WS-*" --exclude-host "DC-*"
REM   Run_Network_Fleet_Audit_IT.bat --mode agentless
REM   Run_Network_Fleet_Audit_IT.bat --no-priority-only
REM ============================================================================

set "EXE_PATH=%~dp0StudioComplianceAudit.exe"
set "REPORTS_ROOT=\\mom\IT_TEMP\complaince_reports"

if not exist "%EXE_PATH%" (
    echo [ERROR] StudioComplianceAudit.exe not found next to this batch file:
    echo         "%EXE_PATH%"
    exit /b 1
)

echo ============================================================================
echo  Studio Compliance Audit Agent (v2.8.0) - Network Fleet Audit Mode
echo  Controller   : %COMPUTERNAME% (User: %USERDOMAIN%\%USERNAME%)
echo  Reports Root : %REPORTS_ROOT%
echo  Scope        : Priority Vendors (Foundry, SideFX, Adobe, Autodesk) + Anti-Forensics
echo ============================================================================

net session >nul 2>&1
if %ERRORLEVEL% NEQ 0 (
    echo [WARN] Not running elevated. Run as Domain/Local Administrator for full remote access.
)

"%EXE_PATH%" fleet --priority-only --output-dir "%REPORTS_ROOT%" %*
set "EXIT_CODE=%ERRORLEVEL%"

echo.
if %EXIT_CODE% EQU 0 (
    echo [DONE] Network Fleet Audit completed. Master dashboard: "%REPORTS_ROOT%\compliance_dashboard.html"
) else if %EXIT_CODE% EQU 2 (
    echo [DONE] Network Fleet Audit completed with CRITICAL/HIGH findings ^(exit code 2^).
) else (
    echo [ERROR] Network Fleet Audit exited with code %EXIT_CODE%.
)

endlocal & exit /b %EXIT_CODE%
