#Requires -Version 5.1
<#
.SYNOPSIS
    Runs the same checks as CI: build, syntax and analyzer, regression tests and GUI smoke tests.

.DESCRIPTION
    Run from any folder. Tests run in Windows PowerShell 5.1 (the compatibility baseline); the
    Fluent smoke test runs in PowerShell 7.5+ when it is installed. Needs Pester 3.4 or 4.x and
    PSScriptAnalyzer for the analyzer check.

.PARAMETER Only
    Runs only the named checks: build, syntax, regression, automap, gui.

.EXAMPLE
    .\scripts\check.ps1
.EXAMPLE
    .\scripts\check.ps1 -Only build, regression
#>
param([string[]]$Only)

$root = Split-Path -Parent $PSScriptRoot
$allChecks = @('build', 'syntax', 'regression', 'automap', 'gui')
# -File passes "build,regression" as one string.
$checks = @($Only | ForEach-Object { $_ -split '[,\s]+' } | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
foreach ($name in $checks) { if ($allChecks -notcontains $name) { Write-Host "Unknown check '$name'. Use: $($allChecks -join ', ')" -ForegroundColor Red; exit 2 } }
if ($checks.Count -eq 0) { $checks = $allChecks }
$windowsPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$failed = @()

function Invoke-Check {
    param([string]$Name, [string]$Exe, [string[]]$Arguments)
    Write-Host ''
    Write-Host "== $Name" -ForegroundColor Cyan
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { $script:failed += $Name }
}

function Get-ScriptArgument {
    param([string]$Path, [switch]$Sta)
    $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass')
    if ($Sta) { $arguments += '-STA' }
    return $arguments + @('-File', (Join-Path $root $Path))
}

foreach ($check in $checks) {
    switch ($check) {
        'build' {
            Invoke-Check 'Share_Manager.ps1 matches src/' $windowsPowerShell ((Get-ScriptArgument 'scripts\build.ps1') + '-Check')
            Invoke-Check 'Version is the same everywhere' $windowsPowerShell ((Get-ScriptArgument 'scripts\set-version.ps1') + '-Check')
        }
        'syntax' { Invoke-Check 'Syntax and analyzer' $windowsPowerShell (Get-ScriptArgument 'Debug\test_syntax.ps1') }
        'regression' { Invoke-Check 'Regression tests (Windows PowerShell 5.1)' $windowsPowerShell (Get-ScriptArgument 'Debug\test_regression.ps1') }
        'automap' { Invoke-Check 'AutoMap and launcher' $windowsPowerShell (Get-ScriptArgument 'Debug\test_automap.ps1') }
        'gui' {
            Invoke-Check 'First-run GUI' $windowsPowerShell (Get-ScriptArgument 'Debug\test_first_run_gui.ps1' -Sta)
            Invoke-Check 'Updater GUI' $windowsPowerShell (Get-ScriptArgument 'Debug\test_update_gui.ps1' -Sta)
            Invoke-Check 'Standard GUI (Windows PowerShell 5.1)' $windowsPowerShell (Get-ScriptArgument 'Debug\test_standard_gui.ps1' -Sta)
            $pwsh = Get-Command pwsh.exe -ErrorAction SilentlyContinue
            if ($pwsh) {
                Invoke-Check 'Standard GUI (PowerShell 7)' $pwsh.Source (Get-ScriptArgument 'Debug\test_standard_gui.ps1' -Sta)
                Invoke-Check 'Fluent GUI (PowerShell 7)' $pwsh.Source (Get-ScriptArgument 'Debug\test_fluent_gui.ps1' -Sta)
            }
            else { Write-Host ''; Write-Host '== Standard and Fluent GUI in PowerShell 7: skipped, PowerShell 7 is not installed.' -ForegroundColor DarkGray }
        }
    }
}

Write-Host ''
if ($failed.Count) {
    Write-Host "Failed: $($failed -join ', ')" -ForegroundColor Red
    exit 1
}
Write-Host 'All checks passed.' -ForegroundColor Green
exit 0
