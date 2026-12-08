#region Mode Selection (Entry Point)

# Allow test harnesses and the GUI background runner to load functions without executing startup flow.
if ($env:SM_SKIP_ENTRYPOINT -eq '1' -or $ShareManagerLibraryMode) { return }

if ($ApplyCleanup -and -not $CleanupData) { throw 'Use -CleanupData with -ApplyCleanup. Run -CleanupData alone to preview first.' }
if ($CleanupData) {
    $cleanupResults = @(Invoke-DataCleanup -CurrentScriptPath $script:ApplicationPath -Apply:$ApplyCleanup)
    if ($cleanupResults.Count) { $cleanupResults | Format-Table -AutoSize }
    else { Write-Host 'No old log archives or updater backups are eligible for cleanup.' }
    if (-not $ApplyCleanup) { Write-Host 'Preview only. Add -ApplyCleanup to delete eligible files. Recent rollback backups and active data are preserved.' }
    return
}
if ($PostUpdate) {
    Invoke-ShareManagerPostUpdateTask
    return
}

Invoke-StartupDataCleanup

# Log script startup
Write-ActionLog -Message "Share Manager v$version starting" -Level INFO -Category 'Startup' -Data @{ 
    mode = if ($StartupMode) { $StartupMode } else { "Auto" }
    psVersion = "$($PSVersionTable.PSVersion.Major).$($PSVersionTable.PSVersion.Minor).$($PSVersionTable.PSVersion.Patch)"
    psEdition = $PSVersionTable.PSEdition
}

# Migrate legacy config first time
Convert-LegacyConfig
try { [void](Invoke-CredentialStorageMigration) }
catch { Write-ActionLog -Message "Credential storage migration failed: $_" -Level WARN -Category 'Migration' }

$cfg = Import-AllShares
Show-ConfigRecoveryNotice
$needsSetup = Test-FirstRunNeeded -Config $cfg

Write-ActionLog -Message "Configuration loaded: $($cfg.Shares.Count) share(s)" -Level INFO -Category 'Startup'

# The desktop shortcut starts Share Manager without a console window, so no terminal flashes up
# before the GUI. The CLI and the startup question need one: open Share Manager again in a console.
if ($NoConsole -and (Test-NoConsoleWindow)) {
    $consoleMode = Get-NoConsoleStartMode -Config $cfg -NeedsSetup $needsSetup -StartupMode $StartupMode
    if ($null -ne $consoleMode) {
        Start-ShareManagerConsole -StartupMode $consoleMode
        return
    }
}

# If StartupMode parameter is provided, override preference
if ($StartupMode -eq "CLI" -or $StartupMode -eq "GUI") {
    if ($StartupMode -eq "CLI") {
        $script:UseGUI = $false
        if ($needsSetup) {
            $cliSetup = Initialize-Config-CLI
            if (-not $cliSetup) { Write-Host "Setup cancelled. Exiting..." -ForegroundColor Yellow; return }
        }
        Start-CliMode
        return
    }
    elseif ($StartupMode -eq "GUI") {
        Start-GuiMode -NeedsSetup $needsSetup -NoHostSwitch:$NoHostSwitch
        return
    }
}

# Otherwise, use saved preference if present
if (-not $needsSetup) {
    switch ($cfg.Preferences.PreferredMode) {
        "CLI" {
            $script:UseGUI = $false
            Start-CliMode
            return
        }
        "GUI" {
            Start-GuiMode -NeedsSetup $false -NoHostSwitch:$NoHostSwitch
            return
        }
        default { }  # Prompt if "Prompt"
    }
}

# If no saved config or preference is "Prompt", ask user, unless only the CLI can run here.
$guiAvailability = Test-GuiAvailability
if (-not $guiAvailability.Available) {
    Start-CliFallback -Reason $guiAvailability.Reason -NeedsSetup $needsSetup
    return
}
Set-TerminalBlackBackground
Write-Host ""
Write-Host "Choose startup mode for Share Manager v${version}:" -ForegroundColor Cyan
Write-Host "1. CLI Mode"
Write-Host "2. GUI Mode"
try { $mode = Read-CliPrompt "Enter 1 or 2" }
catch [System.OperationCanceledException] { return }

    switch ($mode) {
    "1" {
        $script:UseGUI = $false
        if ($needsSetup) {
            $cliSetup = Initialize-Config-CLI
            if (-not $cliSetup) { Write-Host "Setup cancelled. Exiting..." -ForegroundColor Yellow; return }
        }
        Start-CliMode
    }
    "2" {
        Start-GuiMode -NeedsSetup $needsSetup -NoHostSwitch:$NoHostSwitch
    }
        default {
        Write-Host "Invalid. Defaulting to CLI v${version}." -ForegroundColor Yellow
        $script:UseGUI = $false
        if ($needsSetup) {
            $cliSetup = Initialize-Config-CLI
            if (-not $cliSetup) { Write-Host "Setup cancelled. Exiting..." -ForegroundColor Yellow; return }
        }
        Start-CliMode
    }
}#endregion

#endregion
