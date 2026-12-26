<#
.SYNOPSIS
    Share Manager Script - Production-ready network share management with CLI/GUI interfaces.

.DESCRIPTION
    A comprehensive network share manager featuring:
    - Interactive CLI and GUI interfaces with seamless switching
    - Multi-share configuration management with profiles
    - Secure credential storage using Windows DPAPI (per-user, per-machine)
    - Automatic credential migration from legacy AES to DPAPI
    - Quick connect/disconnect/reconnect operations
    - Detailed status monitoring and diagnostics
    - Import/Export configuration with automatic backup
    - Atomic configuration saves with rollback support
    - Enhanced retry logic with exponential backoff
    - Comprehensive logging (text and structured JSONL)
    - GDPR-compliant logging (personal data only at DEBUG level)
    - Persistent mapping with automatic reconnection at logon
    - Theme support (Classic/Modern)
    
    Security Features:
    - Credentials encrypted with Windows DPAPI (no password files)
    - Secure password handling with memory cleanup (ZeroFreeBSTR)
    - Automatic migration from legacy encryption
    - Credentials stored per-user, per-machine (non-portable)
    - Passwords go to Windows through its API, never on a command line
    
    Reliability and usability:
    - Atomic file operations prevent configuration corruption
    - Automatic backup before destructive operations
    - Enhanced UNC path validation with auto-correction
    - Comprehensive error messages with troubleshooting guidance
    - Resource cleanup and disposal handlers
    - Configuration caching for performance
    - Complete audit trail logging (startup, operations, shutdown)
    - Batch operations with status indicators and retry limits
    - Input validation with user-friendly escape options
    
.PARAMETER StartupMode
    Optional. Pass "CLI" or "GUI" to force that mode on launch, bypassing saved preference.

.PARAMETER CleanupData
    Preview obsolete rotated log archives and updater backups beside this script.

.PARAMETER ApplyCleanup
    With CleanupData, delete preview-eligible archives and updater backups. Other files are preserved.

.VERSION
    2.8.0

.NOTES
    - No administrator permissions required
    - GUI mode requires '-STA' when launching PowerShell:
      powershell.exe -ExecutionPolicy Bypass -STA -File "C:\Scripts\Share_Manager.ps1"
    - Author: Dantdmnl
    - License: See LICENSE file
    - Default log level: INFO (personal data only visible at DEBUG level)
#>

param(
    [string]$StartupMode,
    [switch]$CleanupData,
    [switch]$ApplyCleanup,
    # Internal: run by the updater with the new script to refresh generated files.
    [switch]$PostUpdate,
    # Internal: stay in this PowerShell host instead of moving the GUI to PowerShell 7.
    [switch]$NoHostSwitch,
    # Internal: started by the desktop shortcut without a console window (conhost --headless).
    [switch]$NoConsole
)

#region Global Variables (Version, Paths, Defaults)

$version        = '2.8.0'
$author         = 'Dantdmnl'
$script:DocumentationUrl = 'https://dantdmnl.github.io/Share_Manager/'
$script:ApplicationPath = $PSCommandPath

# Configuration constants
$script:CONFIG_CACHE_MAX_AGE_SECONDS = 5
$script:MAX_CONNECTION_RETRIES = 3
$script:LOG_ROTATION_DAYS = 30
$script:LOG_ROTATION_SIZE_MB = 5
$script:CONNECTION_RETRY_BACKOFF_BASE = 2  # Exponential backoff base (2^n seconds)
$script:CONNECTION_HISTORY_MAX = 100  # Maximum connection history entries
$script:FLUENT_DISABLED_OPACITY = 0.4  # How faded unavailable buttons, options and icons look in the Windows 11 style
$script:KEEP_CONNECTED_INTERVAL_SECONDS = 120  # "Reconnect dropped drives" check while the GUI is open

$baseFolder     = Join-Path $env:APPDATA "Share_Manager"
if (-not (Test-Path $baseFolder)) {
    New-Item -Path $baseFolder -ItemType Directory -Force | Out-Null
}
$configPath       = Join-Path $baseFolder "config.json"
$sharesPath       = Join-Path $baseFolder "shares.json"
$credentialPath   = Join-Path $baseFolder "cred.txt"
$credentialsStorePath = Join-Path $baseFolder "creds.json"
$keyPath          = Join-Path $baseFolder "key.bin"
$logPath          = Join-Path $baseFolder "Share_Manager.log"
$eventsPath       = Join-Path $baseFolder "Share_Manager.events.jsonl"
$script:SessionId = [guid]::NewGuid().ToString()
$script:LogThrottle = @{}

# ============================================================================
# DEBUG CONFIGURATION: Set log level here for easy debugging
# Options: 'DEBUG', 'INFO', 'WARN', 'ERROR'
# - DEBUG: Shows all logs including cache operations and detailed troubleshooting
# - INFO:  Shows normal operations (default, GDPR-compliant)
# - WARN:  Shows only warnings and errors
# - ERROR: Shows only errors
# ============================================================================
$MANUAL_LOG_LEVEL = 'INFO'  # Change to 'DEBUG' to see detailed logs

# Minimal level filtering via environment variable (SM_LOG_LEVEL): DEBUG, INFO, WARN, ERROR
$script:LogLevelMap = @{ DEBUG = 10; INFO = 20; WARN = 30; ERROR = 40 }
$rawLevel = if ($MANUAL_LOG_LEVEL) { $MANUAL_LOG_LEVEL } else { $env:SM_LOG_LEVEL }
if ([string]::IsNullOrWhiteSpace($rawLevel)) {
    $envLevel = 'INFO'
} else {
    $envLevel = $rawLevel.ToUpperInvariant()
    switch ($envLevel) {
        'INFORMATION' { $envLevel = 'INFO' }
        'WARNING'     { $envLevel = 'WARN' }
        'ERR'         { $envLevel = 'ERROR' }
    }
}
if (-not $script:LogLevelMap.ContainsKey($envLevel)) { $envLevel = 'INFO' }
$script:MinLogLevel = $script:LogLevelMap[$envLevel]

function New-DefaultConfigTemplate {
    return [PSCustomObject]@{
        SharePath   = $null
        DriveLetter = $null
        Username    = $null
        Preferences = [PSCustomObject]@{
            UnmapOldMapping = $true
            PreferredMode   = "Prompt"
            SyncShareNameToDriveLabel = $true
            UncProbeTimeoutSeconds = 3
            NetUseTimeoutSeconds = 15
        }
    }
}

function New-DefaultSharesConfig {
    return [PSCustomObject]@{
        Shares = @()
        SetupCompleted = $false
        Preferences = [PSCustomObject]@{
            UnmapOldMapping   = $true
            PreferredMode     = "Prompt"
            PersistentMapping = $false
            KeepConnected     = $false
            Theme             = "Classic"
            SyncShareNameToDriveLabel = $true
            UncProbeTimeoutSeconds = 3
            NetUseTimeoutSeconds = 15
        }
    }
}

$script:UseGUI = $false
# WinForms or Fluent (WPF, PowerShell 7.5+); set when the GUI starts.
$script:GuiFlavor = 'WinForms'
$script:PowerShell7InstalledThisSession = $false
# Startup window while the GUI loads, and the signal from a parent process that shows it.
$script:StartupSplash = $null
$script:StartupSignalName = $null
# Startup steps, shown in the startup window and timed in the log (see Write-StartupStep).
$script:StartupCurrentStep = $null
$script:StartupDoneSteps = $null
$script:StartupFirstTicks = $null
$script:LastStartedProcess = $null
# Background runner for GUI network work (see Invoke-GuiRunner). 'Inline' runs work on the GUI thread.
$script:GuiRunner = $null
$script:GuiRunnerSpares = $null
$script:GuiRunnerMode = 'Background'
$script:GuiRunnerDepth = 0
$script:GuiBusyChanged = $null
$script:GuiBulkOperationInProgress = $false

#endregion
