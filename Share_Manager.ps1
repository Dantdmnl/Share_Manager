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

#region Updates, Data Cleanup and Logging

function ConvertTo-ShareManagerReleaseInfo {
    param([Parameter(Mandatory=$true)]$Release)

    if ($Release.draft -or $Release.prerelease -or $Release.tag_name -cnotmatch '^[Vv]?\d+\.\d+\.\d+$') {
        throw 'The release is not a supported stable version.'
    }
    $releaseVersion = [version]($Release.tag_name -replace '^[Vv]', '')
    $assets = @($Release.assets | Where-Object { $_.name -ceq 'Share_Manager.ps1' -and $_.state -eq 'uploaded' })
    if ($assets.Count -ne 1) { throw 'The release must contain one Share_Manager.ps1 asset.' }
    $asset = $assets[0]
    if ($asset.digest -notmatch '^sha256:[a-fA-F0-9]{64}$') {
        throw 'The release has no SHA-256 asset digest. Use the release page to download manually.'
    }
    if ([long]$asset.size -le 0 -or [long]$asset.size -gt 5MB) { throw 'Unexpected release asset size.' }
    $downloadUrl = "https://github.com/Dantdmnl/Share_Manager/releases/download/$($Release.tag_name)/Share_Manager.ps1"
    if ($asset.browser_download_url -cne $downloadUrl) { throw 'Unexpected release download URL.' }
    return [PSCustomObject]@{
        Version = $releaseVersion.ToString()
        Tag = [string]$Release.tag_name
        DownloadUrl = $downloadUrl
        Digest = [string]$asset.digest
        Size = [long]$asset.size
        ReleaseUrl = "https://github.com/Dantdmnl/Share_Manager/releases/tag/$($Release.tag_name)"
    }
}

function Get-ShareManagerRelease {
    <# .SYNOPSIS
        Checks the public GitHub stable release without downloading or executing code.
    #>
    $previousProtocol = [Net.ServicePointManager]::SecurityProtocol
    try {
        [Net.ServicePointManager]::SecurityProtocol = $previousProtocol -bor [Net.SecurityProtocolType]::Tls12
        $release = Invoke-RestMethod -Uri 'https://api.github.com/repos/Dantdmnl/Share_Manager/releases/latest' `
            -Headers @{ Accept = 'application/vnd.github+json'; 'User-Agent' = 'Share-Manager-Updater' } `
            -TimeoutSec 20 -ErrorAction Stop
        return ConvertTo-ShareManagerReleaseInfo -Release $release
    }
    finally {
        [Net.ServicePointManager]::SecurityProtocol = $previousProtocol
    }
}

function Get-ShareManagerScriptVersion {
    param([Parameter(Mandatory=$true)][string]$Path)

    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$parseErrors)
    if ($parseErrors.Count -gt 0) { throw 'The script failed PowerShell parser validation.' }
    $assignments = @($ast.EndBlock.Statements | Where-Object {
        $_ -is [System.Management.Automation.Language.AssignmentStatementAst] -and
        $_.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and
        $_.Left.VariablePath.UserPath -eq 'version'
    })
    if ($assignments.Count -ne 1) { throw 'The script has no unique version assignment.' }
    $expression = $assignments[0].Right.Expression
    if ($expression -isnot [System.Management.Automation.Language.StringConstantExpressionAst]) {
        throw 'The script version must be a literal string.'
    }
    $value = $expression.Value
    if ($value -notmatch '^\d+\.\d+\.\d+$') { throw 'Invalid script version.' }
    $functions = @($ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] } | ForEach-Object { $_.Name })
    foreach ($required in @('Connect-NetworkShare', 'Start-CliMode', 'Show-GUI')) {
        if ($functions -notcontains $required) { throw 'The download is not a complete Share Manager script.' }
    }
    return [version]$value
}

function Install-ShareManagerUpdate {
    <# .SYNOPSIS
        Verifies a release download and atomically replaces the script, retaining a backup.
    #>
    param(
        [Parameter(Mandatory=$true)]$Release,
        [Parameter(Mandatory=$true)][string]$CurrentScriptPath
    )

    # Revalidate the install input and construct the URL from the repository and tag.
    $checked = ConvertTo-ShareManagerReleaseInfo -Release ([PSCustomObject]@{
        tag_name = $Release.Tag; draft = $false; prerelease = $false
        assets = @([PSCustomObject]@{
            name = 'Share_Manager.ps1'; state = 'uploaded'; digest = $Release.Digest
            size = $Release.Size; browser_download_url = $Release.DownloadUrl
        })
    })
    $currentFile = Get-Item -LiteralPath $CurrentScriptPath -ErrorAction Stop
    if ($currentFile.PSIsContainer -or $currentFile.Extension -ne '.ps1') { throw 'The current script path must be a .ps1 file.' }
    $currentPath = $currentFile.FullName
    $localVersion = Get-ShareManagerScriptVersion -Path $currentPath
    if ([version]$checked.Version -le $localVersion) { throw 'This version is already installed, or the local script is newer. Restart Share Manager.' }
    $originalHash = (Get-FileHash -LiteralPath $currentPath -Algorithm SHA256 -ErrorAction Stop).Hash
    $id = [guid]::NewGuid().ToString('N')
    $stagedPath = Join-Path $currentFile.DirectoryName ('.Share_Manager.' + $id + '.update.ps1')
    $backupPath = $currentPath + '.' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.' + $id + '.bak'
    $previousProtocol = [Net.ServicePointManager]::SecurityProtocol
    try {
        [Net.ServicePointManager]::SecurityProtocol = $previousProtocol -bor [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $checked.DownloadUrl -UseBasicParsing -TimeoutSec 60 -OutFile $stagedPath -ErrorAction Stop | Out-Null
        if ((Get-Item -LiteralPath $stagedPath).Length -ne $checked.Size) { throw 'The downloaded size does not match the release asset.' }
        $downloadHash = (Get-FileHash -LiteralPath $stagedPath -Algorithm SHA256 -ErrorAction Stop).Hash
        if ('sha256:' + $downloadHash -ine $checked.Digest) { throw 'The downloaded SHA-256 does not match the release asset.' }
        if ((Get-ShareManagerScriptVersion -Path $stagedPath) -ne [version]$checked.Version) { throw 'The script version does not match the release tag.' }
        if ((Get-FileHash -LiteralPath $currentPath -Algorithm SHA256 -ErrorAction Stop).Hash -ne $originalHash) {
            throw 'The local script changed during the download. Update cancelled.'
        }
        [System.IO.File]::Replace($stagedPath, $currentPath, $backupPath)
        return [PSCustomObject]@{ Version = $checked.Version; BackupPath = $backupPath }
    }
    finally {
        [Net.ServicePointManager]::SecurityProtocol = $previousProtocol
        if (Test-Path -LiteralPath $stagedPath) { Remove-Item -LiteralPath $stagedPath -Force -ErrorAction SilentlyContinue }
    }
}

function Invoke-ShareManagerUpdateTask {
    param([ValidateSet('Check', 'Install')][string]$Operation, $Release, [switch]$UseGUI)

    if (-not $UseGUI) {
        if ($Operation -eq 'Check') { return Get-ShareManagerRelease }
        return Install-ShareManagerUpdate -Release $Release -CurrentScriptPath $script:ApplicationPath
    }

    # Only updater functions enter the worker; application startup and credentials stay out.
    $message = if ($Operation -eq 'Check') { 'Checking GitHub for updates...' } else { 'Downloading and verifying the update...' }
    return Invoke-GuiBackgroundTask -Title 'Share Manager Update' -Message $message `
        -FunctionName @('ConvertTo-ShareManagerReleaseInfo', 'Get-ShareManagerRelease', 'Get-ShareManagerScriptVersion', 'Install-ShareManagerUpdate') `
        -ScriptBlock {
            param($operation, $release, $path)
            $ErrorActionPreference = 'Stop'
            if ($operation -eq 'Check') { Get-ShareManagerRelease }
            else { Install-ShareManagerUpdate -Release $release -CurrentScriptPath $path }
        } -ArgumentList @($Operation, $Release, $script:ApplicationPath)
}

function Start-HiddenProcess {
    param([Parameter(Mandatory = $true)][string]$FilePath, [string]$ArgumentList)
    return (Start-Process -FilePath $FilePath -ArgumentList $ArgumentList -WindowStyle Hidden -PassThru -ErrorAction Stop)
}

function Invoke-ShareManagerPostUpdate {
    <# .SYNOPSIS
        Runs the newly installed script with -PostUpdate so files it generates (such as the AutoMap
        logon script) match the new version even before Share Manager restarts. Returns $true on success.
    #>
    param([string]$ScriptPath = $script:ApplicationPath, [int]$TimeoutSeconds = 60)
    try {
        $arguments = Get-ShareManagerLaunchArguments -ScriptPath $ScriptPath -PostUpdate
        $process = Start-HiddenProcess -FilePath (Get-PowerShellHostPath) -ArgumentList $arguments
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            Write-ActionLog -Message "Post-update maintenance did not finish within $TimeoutSeconds seconds" -Level WARN -Category 'Update'
            return $false
        }
        if ($process.ExitCode -ne 0) {
            Write-ActionLog -Message "Post-update maintenance exited with code $($process.ExitCode)" -Level WARN -Category 'Update'
            return $false
        }
        Write-ActionLog -Message 'Post-update maintenance completed' -Category 'Update'
        return $true
    } catch {
        Write-ActionLog -Message "Post-update maintenance failed: $_" -Level WARN -Category 'Update'
        return $false
    }
}

function Invoke-ShareManagerPostUpdateTask {
    <# .SYNOPSIS
        Entry point for -PostUpdate: refreshes generated files without user interaction.
    #>
    Write-ActionLog -Message "Post-update maintenance for v$version" -Category 'Update'
    if (Get-PreferenceValue -Name 'PersistentMapping' -Default $false -AsBoolean) {
        Install-LogonScript -Silent
    }
}

function Update-ShareManager {
    <# .SYNOPSIS
        Offers a user-initiated stable update in the CLI or GUI, with an install confirmation.
    #>
    param([switch]$UseGUI)

    try {
        if (-not $UseGUI) { Write-Host 'Checking GitHub for updates...' -ForegroundColor Cyan }
        $release = Invoke-ShareManagerUpdateTask -Operation Check -UseGUI:$UseGUI
        if ([version]$release.Version -le [version]$version) {
            $message = "No newer stable release. Running: $version; latest release: $($release.Version)."
        } else {
            $question = "Install Share Manager $($release.Version)?`n`nCurrent version: $version`nRelease notes: $($release.ReleaseUrl)`n`nThis replaces the script file and keeps a backup beside it. Local script edits will be replaced."
            if ($UseGUI) {
                $approved = (Show-GuiMessage -Message $question -Title 'Share Manager Update' -Buttons YesNo -Icon Question -DefaultButton Second -YesText 'Install' -NoText 'Not now') -eq 'Yes'
            } else {
                Write-Host $question
                $approved = (Read-CliPrompt 'Install update? [y/N]').Trim() -ieq 'y'
            }
            if (-not $approved) { return }
            if (-not $UseGUI) { Write-Host 'Downloading and verifying the update...' -ForegroundColor Cyan }
            $installed = Invoke-ShareManagerUpdateTask -Operation Install -Release $release -UseGUI:$UseGUI
            # The new script refreshes files it generates (AutoMap logon script) right away.
            $maintained = Invoke-ShareManagerPostUpdate
            $note = if ($maintained) { '' } else { "`nGenerated files refresh on the next start." }
            $restartQuestion = "Installed $($installed.Version).$note`nBackup: $($installed.BackupPath)`n`nRestart Share Manager now to use it?"
            if ($UseGUI) {
                $restart = (Show-GuiMessage -Message $restartQuestion -Title 'Share Manager Update' -Buttons YesNo -Icon Information -YesText 'Restart now' -NoText 'Later') -eq 'Yes'
                if ($restart) { Restart-ShareManagerGui }
            } else {
                Write-Host $restartQuestion -ForegroundColor Green
                $restartAnswer = try { [string](Read-CliPrompt 'Restart now? [Y/n]') } catch [System.OperationCanceledException] { 'n' }
                if ($restartAnswer.Trim() -notin @('n', 'N')) {
                    Write-ActionLog -Message "Restarting CLI after update to $($installed.Version)" -Category 'Update'
                    & (Get-PowerShellHostPath) -NoProfile -ExecutionPolicy Bypass -File $script:ApplicationPath -StartupMode CLI
                    exit
                }
            }
            return
        }
        if ($UseGUI) { [void](Show-GuiMessage -Message $message -Title 'Share Manager Update') }
        else { Write-Host $message -ForegroundColor Green }
    }
    catch {
        $message = "Update failed: $($_.Exception.Message)`nYou can retry or download manually: https://github.com/Dantdmnl/Share_Manager/releases"
        if ($UseGUI) { [void](Show-GuiMessage -Message $message -Title 'Share Manager Update' -Icon Error) }
        else { Write-Host $message -ForegroundColor Yellow }
    }
}

function Restart-ShareManagerGui {
    <# .SYNOPSIS
        Closes every window and starts the GUI again in the preferred host.
    #>
    Write-ActionLog -Message 'Restarting GUI' -Category 'Lifecycle'
    # A startup window still open when this process exits would end in an error dialog.
    Stop-StartupSplash
    $forms = @([System.Windows.Forms.Application]::OpenForms)
    foreach ($f in $forms) {
        try { $f.Close() } catch { Write-ActionLog -Message "Failed to close form during restart: $_" -Level DEBUG -Category 'Lifecycle' -OncePerSeconds 5 }
    }
    Start-ShareManagerProcess -Mode GUI
    [System.Environment]::Exit(0)
}

function Set-TerminalBlackBackground {
    param([switch]$Refresh)

    try {
        $rawUI = $Host.UI.RawUI
        if (-not $rawUI) { return }

        $needsRefresh = $false
        if ($rawUI.BackgroundColor -ne [System.ConsoleColor]::Black) {
            $rawUI.BackgroundColor = [System.ConsoleColor]::Black
            $needsRefresh = $true
        }

        # Keep text readable if a host starts with black-on-black defaults.
        if ($rawUI.ForegroundColor -eq [System.ConsoleColor]::Black) {
            $rawUI.ForegroundColor = [System.ConsoleColor]::Gray
            $needsRefresh = $true
        }

        if ($Refresh -or $needsRefresh) {
            Clear-Host
        }
    }
    catch {
        # Non-console hosts may not support RawUI color manipulation.
        Write-ActionLog -Message "Terminal background update skipped: $_" -Level DEBUG -Category 'Theme' -OncePerSeconds 60
    }
}

function Get-DataCleanupCandidates {
    param([string]$Folder = $baseFolder, [datetime]$Now = (Get-Date))
    if (-not (Test-Path -LiteralPath $Folder -PathType Container)) { return }
    $root = Get-Item -LiteralPath $Folder -Force -ErrorAction Stop
    if ($root.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Cleanup refuses a linked application data folder.' }
    $archives = @(Get-ChildItem -LiteralPath $root.FullName -File -Force | Where-Object {
        -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
        $_.Name -match '^(Share_Manager|LogonScript)(\.events)?_\d{4}-\d{2}-\d{2}_\d{6}\.(log|jsonl)$'
    })
    foreach ($stream in @('Share_Manager', 'Share_Manager.events', 'LogonScript', 'LogonScript.events')) {
        $extension = if ($stream.EndsWith('.events')) { 'jsonl' } else { 'log' }
        $pattern = '^' + [regex]::Escape($stream) + '_(\d{4}-\d{2}-\d{2}_\d{6})\.' + $extension + '$'
        $ordered = @($archives | Where-Object { $_.Name -match $pattern } | Sort-Object Name -Descending)
        foreach ($file in @($ordered | Select-Object -Skip 2)) {
            $null = $file.Name -match $pattern
            $archivedAt = [datetime]::MinValue
            if (-not [datetime]::TryParseExact($Matches[1], 'yyyy-MM-dd_HHmmss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$archivedAt)) { continue }
            if ($archivedAt -lt $Now.AddDays(-90) -and $file.LastWriteTime -lt $Now.AddDays(-90)) { $file }
        }
    }
}

function Get-UpdateBackupCleanupCandidates {
    param([string]$CurrentScriptPath, [datetime]$Now = (Get-Date))
    if (-not $CurrentScriptPath -or -not (Test-Path -LiteralPath $CurrentScriptPath -PathType Leaf)) { return }
    $scriptFile = Get-Item -LiteralPath $CurrentScriptPath -Force -ErrorAction Stop
    $root = Get-Item -LiteralPath $scriptFile.DirectoryName -Force -ErrorAction Stop
    if ($scriptFile.Extension -ne '.ps1' -or
        ($scriptFile.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        ($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return }
    $pattern = '^' + [regex]::Escape($scriptFile.Name) + '\.(\d{8}-\d{6})\.[0-9a-f]{32}\.bak$'
    $backups = @(Get-ChildItem -LiteralPath $root.FullName -File -Force -ErrorAction Stop | Where-Object {
        $_.Name -match $pattern -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)
    } | Sort-Object Name -Descending)
    foreach ($file in @($backups | Select-Object -Skip 2)) {
        $null = $file.Name -match $pattern
        $createdAt = [datetime]::MinValue
        if (-not [datetime]::TryParseExact($Matches[1], 'yyyyMMdd-HHmmss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$createdAt)) { continue }
        if ($createdAt -lt $Now.AddDays(-90) -and $file.LastWriteTime -lt $Now.AddDays(-90)) { $file }
    }
}

function Invoke-DataCleanup {
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$Folder = $baseFolder, [switch]$Apply, [string]$CurrentScriptPath)
    $rootPath = [IO.Path]::GetFullPath($Folder).TrimEnd('\')
    $allowedRoots = @($rootPath)
    if ($CurrentScriptPath) { $allowedRoots += [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($CurrentScriptPath)).TrimEnd('\') }
    $candidates = @(Get-DataCleanupCandidates -Folder $Folder)
    $candidates += @(Get-UpdateBackupCleanupCandidates -CurrentScriptPath $CurrentScriptPath)
    foreach ($candidate in $candidates) {
        $status = 'Preview'
        if ($Apply -and $PSCmdlet.ShouldProcess($candidate.FullName, 'Delete expired log archive or updater backup')) {
            try {
                $candidateRoot = $candidate.DirectoryName.TrimEnd('\')
                if ($candidateRoot -notin $allowedRoots) { throw 'File is outside the cleanup folders.' }
                $root = Get-Item -LiteralPath $candidateRoot -Force -ErrorAction Stop
                $current = Get-Item -LiteralPath $candidate.FullName -Force -ErrorAction Stop
                if (($root.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                    ($current.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                    $current.PSIsContainer -or $current.DirectoryName.TrimEnd('\') -ne $candidateRoot -or
                    $current.Length -ne $candidate.Length -or $current.LastWriteTimeUtc -ne $candidate.LastWriteTimeUtc) {
                    throw 'File changed or no longer resides directly in the application folder.'
                }
                Remove-Item -LiteralPath $current.FullName -ErrorAction Stop
                $status = 'Removed'
            } catch { $status = 'Failed'; Write-Warning "Could not clean $($candidate.Name): $($_.Exception.Message)" }
        }
        [PSCustomObject]@{ Name = $candidate.Name; Bytes = $candidate.Length; Status = $status; Folder = $candidate.DirectoryName }
    }
}

function Invoke-StartupDataCleanup {
    try {
        $results = @(Invoke-DataCleanup -CurrentScriptPath $script:ApplicationPath -Apply -Confirm:$false -WarningAction SilentlyContinue -ErrorAction Stop)
        $removed = @($results | Where-Object { $_.Status -eq 'Removed' }).Count
        $failed = @($results | Where-Object { $_.Status -eq 'Failed' }).Count
        if ($removed -gt 0 -or $failed -gt 0) {
            $level = if ($failed -gt 0) { 'WARN' } else { 'INFO' }
            Write-ActionLog -Message "Archive cleanup: $removed removed, $failed failed." -Level $level -Category 'Maintenance'
        }
    } catch {
        # Maintenance must not prevent the application from opening.
        try { Write-ActionLog -Message "Archive cleanup skipped: $($_.Exception.Message)" -Level WARN -Category 'Maintenance' } catch { }
    }
}

function Invoke-LogFileRotation {
    param(
        [Parameter(Mandatory)] [string]$Path,
        [string]$Prefix = 'Share_Manager'
    )
    if (-not (Test-Path $Path)) { return }
    $fileInfo = Get-Item $Path
    $ageDays  = (Get-Date) - $fileInfo.LastWriteTime
    $sizeMB   = [math]::Round($fileInfo.Length / 1MB, 2)
    if ($ageDays.TotalDays -ge $script:LOG_ROTATION_DAYS -or $sizeMB -ge $script:LOG_ROTATION_SIZE_MB) {
        $timestamp = (Get-Date).ToString("yyyy-MM-dd_HHmmss")
        $archived  = Join-Path $baseFolder ("$Prefix`_$timestamp" + [System.IO.Path]::GetExtension($Path))
        try {
            Rename-Item -Path $Path -NewName (Split-Path $archived -Leaf) -ErrorAction Stop
            New-Item -Path $Path -ItemType File -Force | Out-Null
            if (-not $UseGUI) {
                Write-Host "Log rotated: $(Split-Path $archived -Leaf)" -ForegroundColor Cyan
            }
        }
        catch {
            if (-not $UseGUI) {
                Write-Host "Warning: Failed to rotate log '$Path': $_" -ForegroundColor Yellow
            }
        }
    }
}

function Invoke-LogRotation {
    Invoke-LogFileRotation -Path $logPath -Prefix 'Share_Manager'
    Invoke-LogFileRotation -Path $eventsPath -Prefix 'Share_Manager.events'
}

function Get-LogSource { if ($script:UseGUI) { return 'GUI' } else { return 'CLI' } }

function Protect-LogText {
    <# .SYNOPSIS
        Removes personal details from log text: network paths, user profile folders, and the Windows
        user and computer names. Write-ActionLog applies it unless the log level is DEBUG.
    #>
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    # \\server\share\folder (stops at whitespace, quotes, ; and ,)
    $Text = [regex]::Replace($Text, '\\\\[^\\\s"''<>|;,]+(?:\\[^\s"''<>|;,]*)?', '<network path>')
    # C:\Users\anna\... and other profiles on any drive
    $Text = [regex]::Replace($Text, '(?i)\b[A-Z]:\\Users\\[^\\\s"'']+', '%USERPROFILE%')
    foreach ($pair in @(@($env:USERNAME, '<user>'), @($env:COMPUTERNAME, '<computer>'))) {
        # Short names would also match inside ordinary words.
        if ($pair[0] -and $pair[0].Length -ge 3) {
            $Text = [regex]::Replace($Text, '(?i)(?<![\w.-])' + [regex]::Escape($pair[0]) + '(?![\w-])', $pair[1])
        }
    }
    return $Text
}

function Write-ActionLog {
    <#
    .SYNOPSIS
        Centralized logging function with GDPR compliance
    .DESCRIPTION
        Writes logs to both plain text (human-readable) and JSONL (structured) formats.
        
        GDPR COMPLIANCE (v2.1.0+):
        - INFO, WARN, ERROR levels: MUST NOT contain personal data (usernames, paths with usernames, etc.)
        - DEBUG level: MAY contain personal data for troubleshooting purposes
        
        Why dual logging?
        - Plain text: Easy scanning, grep-friendly, human debugging
        - JSONL: Machine parsing, analytics, correlation tracking
        
        Logging best practices:
        - Use INFO for user actions without personal data: "Connected to network share"
        - Use DEBUG for diagnostic details: "Connected to \\server\share as DOMAIN\user"
        - Always provide Category for filtering (Connection, Config, GUI, Credentials, etc.)
        - Use OncePerSeconds with Key for throttling repeated messages
        
    .PARAMETER Message
        Log message (be mindful of GDPR at INFO/WARN/ERROR levels)
    .PARAMETER Level
        DEBUG (10), INFO (20), WARN (30), ERROR (40)
    .PARAMETER Category
        Logical grouping (Connection, Config, GUI, Credentials, ConfigCache, etc.)
    .PARAMETER OncePerSeconds
        Throttle identical messages by Key within time window
    #>
    param (
        [Parameter(Mandatory)] [string]$Message,
        [ValidateSet('DEBUG','INFO','WARN','ERROR')] [string]$Level = 'INFO',
        [string]$Category,
        [string]$CorrelationId,
        [hashtable]$Data,
        [string]$Source,
        [string]$Key,
        [int]$OncePerSeconds = 0
    )
    try {
        if (-not (Test-Path $baseFolder)) { New-Item -Path $baseFolder -ItemType Directory -Force | Out-Null }
        if (-not (Test-Path $logPath))     { New-Item -Path $logPath -ItemType File -Force | Out-Null }
        if (-not (Test-Path $eventsPath))  { New-Item -Path $eventsPath -ItemType File -Force | Out-Null }

        # Throttle identical messages by key within a time window; without a key, by the message.
        if ($OncePerSeconds -gt 0 -and -not $Key) { $Key = "$Category|$Message" }
        if ($OncePerSeconds -gt 0 -and $Key) {
            $now = Get-Date
            $last = $script:LogThrottle[$Key]
            if ($last -and ($now - $last).TotalSeconds -lt $OncePerSeconds) { return }
            $script:LogThrottle[$Key] = $now
        }

        $lvl = $Level.ToUpperInvariant()
        $lvlNum = $script:LogLevelMap[$lvl]
        if (-not $lvlNum) { $lvlNum = 20 }
        if ($lvlNum -lt $script:MinLogLevel) { return }

        # Personal details stay out of the log unless DEBUG logging is on for troubleshooting.
        if ($script:MinLogLevel -gt $script:LogLevelMap['DEBUG']) {
            $Message = Protect-LogText -Text $Message
            if ($Data) {
                $safeData = @{}
                foreach ($entry in $Data.GetEnumerator()) {
                    $safeData[$entry.Key] = if ($entry.Value -is [string]) { Protect-LogText -Text $entry.Value }
                        elseif ($entry.Value -is [array]) { @($entry.Value | ForEach-Object { if ($_ -is [string]) { Protect-LogText -Text $_ } else { "$_" | ForEach-Object { Protect-LogText -Text $_ } } }) }
                        else { $entry.Value }
                }
                $Data = $safeData
            }
        }

        $timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        $src = if ($Source) { $Source } else { Get-LogSource }

        # Plain text for human scanning
        $prefix = if ($Category) { "[$lvl][$Category]" } else { "[$lvl]" }
        "$timestamp`t$prefix $Message" | Out-File -FilePath $logPath -Encoding UTF8 -Append

        # Structured JSONL event for analysis
        # Note: Personal data follows GDPR rules (DEBUG only)
        $evt = [ordered]@{
            ts            = (Get-Date).ToString("o")
            level         = $lvl
            msg           = $Message
            category      = $Category
            source        = $src
            correlationId = $CorrelationId
            sessionId     = $script:SessionId
            pid           = $PID
            ver           = $version
            data          = $Data
        }
        ($evt | ConvertTo-Json -Compress) | Out-File -FilePath $eventsPath -Encoding UTF8 -Append
    }
    catch {
        if (-not $UseGUI) {
            Write-Host "Warning: Failed to write to log: $_" -ForegroundColor Yellow
        }
    }
}

if (-not $CleanupData -and -not $ApplyCleanup -and -not $ShareManagerLibraryMode) { Invoke-LogRotation }

#endregion

#region Share Configuration

function New-ShareEntry {
    <#
    .SYNOPSIS
        Creates a new share configuration entry
    #>
    param (
        [string]$Name,
        [string]$SharePath,
        [string]$DriveLetter,
        [string]$Username,
        [string]$Description = "",
        [bool]$Enabled = $true
    )
    
    return [PSCustomObject]@{
        Id          = [guid]::NewGuid().ToString()
        Name        = $Name
        SharePath   = $SharePath
        DriveLetter = $DriveLetter
        Username    = $Username
        Description = $Description
        Enabled     = $Enabled
        LastConnected = $null
        CredentialId = $Username  # Links to credential storage
        IsFavorite  = $false  # Quick access flag
        Category    = "General"  # Share grouping
        ConnectionCount = 0  # Track usage
        LastError   = $null  # Last connection error
        Tags        = @()  # Custom tags for organization
    }
}

function Import-AllShares {
    <#
    .SYNOPSIS
        Imports all share configurations from shares.json with comprehensive validation
    .DESCRIPTION
        Loads and validates share configuration, repairing issues and ensuring data integrity.
        Returns valid configuration object or default template on failure.
    .NOTES
        - Validates all required fields per share
        - Removes duplicates and invalid entries
        - Auto-repairs missing optional fields
        - Returns safe defaults if file missing or corrupt
    #>
    if (Test-Path $sharesPath) {
        try {
            # Another program (antivirus, a sync client) can hold the file for a moment.
            $json = $null
            for ($attempt = 1; $attempt -le 3; $attempt++) {
                try { $json = Get-Content -LiteralPath $sharesPath -Raw -ErrorAction Stop; break }
                catch { if ($attempt -eq 3) { throw }; Start-Sleep -Milliseconds 200 }
            }
            $config = ConvertFrom-Json $json -ErrorAction Stop
            if ($null -eq $config) { throw 'The configuration file is empty.' }
            
            # Ensure Shares is an array
            if (-not $config.PSObject.Properties['Shares']) {
                $config | Add-Member -MemberType NoteProperty -Name Shares -Value @()
            }
            
            # Validate and repair shares array
            $validShares = @()
            $duplicateCheck = @{}
            
            # Track if we need to save config due to backfills
            $configModified = $false
            
            foreach ($share in $config.Shares) {
                # Validate required fields
                $isValid = $true
                $missingFields = @()
                
                if (-not $share.PSObject.Properties['Id'] -or [string]::IsNullOrWhiteSpace($share.Id)) { 
                    $missingFields += 'Id'
                    $isValid = $false 
                }
                if (-not $share.PSObject.Properties['Name'] -or [string]::IsNullOrWhiteSpace($share.Name)) { 
                    $missingFields += 'Name'
                    $isValid = $false 
                }
                if (-not $share.PSObject.Properties['SharePath'] -or [string]::IsNullOrWhiteSpace($share.SharePath)) { 
                    $missingFields += 'SharePath'
                    $isValid = $false 
                }
                if (-not $share.PSObject.Properties['DriveLetter'] -or [string]::IsNullOrWhiteSpace($share.DriveLetter)) { 
                    $missingFields += 'DriveLetter'
                    $isValid = $false 
                }
                if (-not $share.PSObject.Properties['Username'] -or [string]::IsNullOrWhiteSpace($share.Username)) { 
                    $missingFields += 'Username'
                    $isValid = $false 
                }
                
                if (-not $isValid) {
                    Write-ActionLog -Message "Skipping invalid share (missing: $($missingFields -join ', ')): $($share.Name)" -Level WARN -Category 'Config'
                    continue
                }
                
                # Check for duplicate IDs
                if ($duplicateCheck.ContainsKey($share.Id)) {
                    Write-ActionLog -Message "Skipping duplicate share ID: $($share.Id) (Name: $($share.Name))" -Level WARN -Category 'Config'
                    continue
                }
                $duplicateCheck[$share.Id] = $true
                
                # Ensure all optional fields exist with defaults
                if (-not $share.PSObject.Properties['Description']) {
                    $share | Add-Member -MemberType NoteProperty -Name Description -Value ""
                }
                if (-not $share.PSObject.Properties['Enabled']) {
                    $share | Add-Member -MemberType NoteProperty -Name Enabled -Value $true
                }
                if (-not $share.PSObject.Properties['LastConnected']) {
                    $share | Add-Member -MemberType NoteProperty -Name LastConnected -Value ""
                }
                
                # Backfill Category with default 'General' if missing
                if (-not $share.PSObject.Properties['Category'] -or [string]::IsNullOrWhiteSpace($share.Category)) {
                    if (-not $share.PSObject.Properties['Category']) {
                        $share | Add-Member -MemberType NoteProperty -Name Category -Value 'General'
                    } else {
                        $share.Category = 'General'
                    }
                    $configModified = $true
                }
                
                # Normalize drive letter to uppercase single char
                $share.DriveLetter = $share.DriveLetter.ToUpper().Substring(0, 1)

                # Paths saved before 2.7.1 may be in a form that is now corrected on
                # input (trailing or doubled backslashes, forward slashes). Store the
                # corrected form, but only when it is valid, so nothing gets worse.
                $normalizedPath = (ConvertTo-UncPathInput -Path $share.SharePath).Path
                if ($normalizedPath -and $normalizedPath -cne $share.SharePath -and (Test-ValidUncPath -Path $normalizedPath)) {
                    $share.SharePath = $normalizedPath
                    $configModified = $true
                }

                $validShares += $share
            }
            
            # Replace shares array with validated version
            $config.Shares = $validShares
            
            # Ensure Preferences exist
            if (-not $config.PSObject.Properties['Preferences']) {
                $config | Add-Member -MemberType NoteProperty -Name Preferences -Value (New-DefaultSharesConfig).Preferences
            } else {
                # Settings from before 2.7 that never had an effect; dropped on the next save.
                foreach ($obsolete in @('AutoReconnect', 'ReconnectInterval')) {
                    if ($config.Preferences.PSObject.Properties[$obsolete]) { $config.Preferences.PSObject.Properties.Remove($obsolete) }
                }
                if (-not $config.Preferences.PSObject.Properties['Theme']) {
                    $config.Preferences | Add-Member -MemberType NoteProperty -Name Theme -Value "Classic"
                }
                if (-not $config.Preferences.PSObject.Properties['SyncShareNameToDriveLabel']) {
                    $config.Preferences | Add-Member -MemberType NoteProperty -Name SyncShareNameToDriveLabel -Value $true
                }
                if (-not $config.Preferences.PSObject.Properties['UncProbeTimeoutSeconds']) {
                    $config.Preferences | Add-Member -MemberType NoteProperty -Name UncProbeTimeoutSeconds -Value 3
                }
                if (-not $config.Preferences.PSObject.Properties['NetUseTimeoutSeconds']) {
                    $config.Preferences | Add-Member -MemberType NoteProperty -Name NetUseTimeoutSeconds -Value 15
                }
            }
            
            # Save config if we backfilled categories or corrected paths
            if ($configModified) {
                Save-AllShares -Config $config | Out-Null
                Write-ActionLog -Message "Backfilled categories or corrected share paths during config import" -Level DEBUG -Category 'Config'
            }
            
            return $config
        }
        catch {
            Write-ActionLog -Message "Failed to import shares config: $_" -Level ERROR -Category 'Config' -Data @{ error = ("$_") }
            Save-UnreadableConfigCopy
            return (New-DefaultSharesConfig)
        }
    }
    
    return (New-DefaultSharesConfig)
}

function Save-UnreadableConfigCopy {
    <# .SYNOPSIS
        Keeps a shares.json that cannot be read, so the next save does not replace it with an empty
        configuration: renames it to shares.json.unreadable-<time>. If that fails too, saving stays
        blocked while the file is there. Show-ConfigRecoveryNotice tells the user.
    #>
    $folder = Split-Path -Parent $sharesPath
    $copyName = 'shares.json.unreadable-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
    for ($n = 2; Test-Path -LiteralPath (Join-Path $folder $copyName); $n++) {
        $copyName = 'shares.json.unreadable-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + "-$n"
    }
    try {
        Move-Item -LiteralPath $sharesPath -Destination (Join-Path $folder $copyName) -ErrorAction Stop
        $script:ConfigRecoveryCopy = $copyName
        $script:ConfigWriteBlocked = $false
        Write-ActionLog -Message "Kept the unreadable configuration as $copyName" -Level ERROR -Category 'Config'
    } catch {
        $script:ConfigWriteBlocked = $true
        Write-ActionLog -Message "Could not set the unreadable configuration aside; saving is blocked: $_" -Level ERROR -Category 'Config'
    }
}

function Show-ConfigRecoveryNotice {
    <# .SYNOPSIS
        Tells the user once that shares.json could not be read and where it was kept.
    #>
    if (-not $script:ConfigRecoveryCopy -and -not $script:ConfigWriteBlocked) { return }
    if ($script:ConfigRecoveryNoticeShown) { return }
    $script:ConfigRecoveryNoticeShown = $true
    $message = if ($script:ConfigRecoveryCopy) {
        "Share Manager could not read its configuration (shares.json), so it starts without shares. Your file is kept as $($script:ConfigRecoveryCopy) in the data folder.`n`nTo get your shares back, restore a backup (Backup & Restore), or repair that file and rename it to shares.json while Share Manager is closed."
    } else {
        "Share Manager could not read its configuration (shares.json). Another program may be using it. Changes are not saved until Share Manager can read it again; close Share Manager and try again."
    }
    Write-Host ''
    Write-Host $message -ForegroundColor Yellow
    if ($UseGUI -or ((Get-Command Test-GuiAvailability -ErrorAction SilentlyContinue) -and (Test-GuiAvailability).Available)) {
        try { [void](Show-GuiMessage -Message $message -Title 'Share Manager' -Buttons 'OK' -Icon 'Warning') } catch { }
    }
}

# ================================================================================
# Configuration Caching System (v2.1.0+)
# ================================================================================
# Reduces disk I/O by 80-95% during bulk operations by caching the configuration
# in memory for 5 seconds. Cache is automatically invalidated on save operations.
#
# Usage:
#   - Use Get-CachedConfig instead of Import-AllShares
#   - Use -Force flag when you need fresh data (e.g., after user edits)
#   - Call Clear-ConfigCache after Save-AllShares
# ================================================================================

# Script-level cache for configuration
$script:CachedConfig = $null
$script:ConfigCacheTime = $null

function Get-CachedConfig {
    <#
    .SYNOPSIS
        Returns cached configuration or reloads if needed
    .DESCRIPTION
        Intelligently caches the configuration to reduce disk reads. Automatically
        expires after 5 seconds (configurable). Use -Force to bypass cache.
        
        Performance: Reduces disk I/O by 80-95% during rapid operations like
        Connect All or Disconnect All which may trigger multiple config reads.
        
    .PARAMETER Force
        Forces a reload from disk, ignoring cache. Use after user makes changes.
    .PARAMETER MaxAge
        Maximum age in seconds before cache is considered stale (default: 5)
    .EXAMPLE
        $config = Get-CachedConfig
        # Uses cache if fresh, otherwise reloads
    .EXAMPLE
        $config = Get-CachedConfig -Force
        # Always loads from disk
    #>
    param (
        [switch]$Force,
        [int]$MaxAge = $script:CONFIG_CACHE_MAX_AGE_SECONDS
    )
    
    $now = Get-Date
    $cacheAge = if ($script:ConfigCacheTime) { 
        ($now - $script:ConfigCacheTime).TotalSeconds 
    } else { 
        999 
    }
    
    # Reload if: forced, cache is empty, or cache is expired
    if ($Force -or $null -eq $script:CachedConfig -or $cacheAge -gt $MaxAge) {
        $reason = if ($Force) { "forced" } elseif ($null -eq $script:CachedConfig) { "empty" } else { "expired (${cacheAge}s)" }
        $script:CachedConfig = Import-AllShares
        $script:ConfigCacheTime = $now
        Write-ActionLog -Message "Config loaded from disk (reason: $reason)" -Level DEBUG -Category 'ConfigCache'
    } else {
        Write-ActionLog -Message "Config served from cache (age: ${cacheAge}s)" -Level DEBUG -Category 'ConfigCache'
    }
    
    return $script:CachedConfig
}

function Clear-ConfigCache {
    <#
    .SYNOPSIS
        Clears the configuration cache, forcing next read to reload from disk
    .DESCRIPTION
        Invalidates the cached configuration. Call this after saving changes
        with Save-AllShares to ensure subsequent reads get fresh data.
        
        This is part of the caching system's write-through pattern:
        1. Modify config in memory
        2. Save-AllShares to disk
        3. Clear-ConfigCache to invalidate
        4. Next Get-CachedConfig will reload fresh data
        
    .EXAMPLE
        Save-AllShares -ConfigData $config
        Clear-ConfigCache
        # Next read will get updated data from disk
    #>
    $script:CachedConfig = $null
    $script:ConfigCacheTime = $null
    Write-ActionLog -Message "Config cache cleared (next access will reload from disk)" -Level DEBUG -Category 'ConfigCache'
}

# ================================================================================
# Preference Helper (v2.1.0+)
# ================================================================================
# Provides safe, null-checked access to user preferences with type conversion.
# Replaces repetitive null-checking patterns throughout the codebase.
#
# Benefits:
#   - Consistent null-handling across all preference reads
#   - Type conversion with validation (-AsBoolean, -AsInteger)
#   - Default values prevent crashes on missing preferences
#   - Single source of truth for preference access logic
# ================================================================================

function ConvertTo-SafeBoolean {
    <#
    .SYNOPSIS
        Converts common boolean representations to true/false with fallback
    #>
    param(
        [AllowNull()]
        [object]$Value,
        [bool]$Default = $false
    )

    if ($Value -is [bool]) { return $Value }
    if ($null -eq $Value) { return $Default }

    if ($Value -is [byte] -or
        $Value -is [sbyte] -or
        $Value -is [int16] -or
        $Value -is [uint16] -or
        $Value -is [int32] -or
        $Value -is [uint32] -or
        $Value -is [int64] -or
        $Value -is [uint64] -or
        $Value -is [decimal] -or
        $Value -is [double] -or
        $Value -is [single]) {
        return ([double]$Value -ne 0)
    }

    $text = [string]$Value
    if ([string]::IsNullOrWhiteSpace($text)) { return $Default }

    switch ($text.Trim().ToLowerInvariant()) {
        'true'  { return $true }
        'false' { return $false }
        'yes'   { return $true }
        'no'    { return $false }
        '1'     { return $true }
        '0'     { return $false }
        default { return $Default }
    }
}

function Get-PreferenceValue {
    <#
    .SYNOPSIS
        Safely retrieves a preference value with null-checking and type conversion
    .DESCRIPTION
        Consolidated helper for accessing user preferences from the configuration.
        Handles null/missing preferences gracefully and provides type conversion.
        
        Uses Get-CachedConfig internally for performance (no redundant disk reads).
        
    .PARAMETER Name
        The preference name to retrieve (e.g., 'AutoConnectAtStartup')
    .PARAMETER Default
        Default value if preference doesn't exist or is null
    .PARAMETER AsBoolean
        Convert to boolean type. Handles: $true/$false, 1/0, "true"/"false", "yes"/"no"
    .PARAMETER AsInteger
        Convert to integer type with validation
    .EXAMPLE
        $autoConnect = Get-PreferenceValue -Name "AutoConnectAtStartup" -Default $false -AsBoolean
        # Returns boolean, defaults to $false if not set
    .EXAMPLE
        $delay = Get-PreferenceValue -Name "ReconnectDelay" -Default 5 -AsInteger
        # Returns integer, defaults to 5 if not set
    #>
    param (
        [Parameter(Mandatory)]
        [string]$Name,
        
        [object]$Default = $null,
        
        [switch]$AsBoolean,
        [switch]$AsInteger
    )
    
    $config = Get-CachedConfig
    
    # Handle null config safely
    if ($null -eq $config) {
        return $Default
    }
    
    if (-not $config.PSObject.Properties['Preferences']) {
        return $Default
    }
    
    if (-not $config.Preferences.PSObject.Properties[$Name]) {
        return $Default
    }
    
    $value = $config.Preferences.$Name
    
    if ($AsBoolean) {
        $defaultBool = ConvertTo-SafeBoolean -Value $Default -Default $false
        return (ConvertTo-SafeBoolean -Value $value -Default $defaultBool)
    } elseif ($AsInteger) {
        $intValue = 0
        if ([int]::TryParse([string]$value, [ref]$intValue)) {
            return $intValue
        }
        $defaultInt = 0
        if ([int]::TryParse([string]$Default, [ref]$defaultInt)) {
            return $defaultInt
        }
        return 0
    } else {
        return $value
    }
}

function Save-AllShares {
    <#
    .SYNOPSIS
        Saves all share configurations to shares.json
    #>
    param (
        [PSCustomObject]$Config
    )
    
    if ($script:ConfigWriteBlocked -and (Test-Path -LiteralPath $sharesPath)) {
        Write-ActionLog -Message 'Save refused: the configuration on disk could not be read and is kept unchanged' -Level WARN -Category 'Config'
        return $false
    }
    try {
        $newJson = $Config | ConvertTo-Json -Depth 10
        $existing = if (Test-Path $sharesPath) { Get-Content -Path $sharesPath -Raw -ErrorAction SilentlyContinue } else { $null }
        if ($existing -eq $newJson) {
            Write-ActionLog -Message "Save skipped: shares configuration unchanged" -Level DEBUG -Category 'Config'
            return $true
        }
        
        # Atomic write: write to temp file, then rename (prevents corruption)
        $tempPath = "$sharesPath.tmp"
        $backupPath = "$sharesPath.backup"
        
        try {
            # Write to temp file
            $newJson | Set-Content -LiteralPath $tempPath -Encoding UTF8 -Force -ErrorAction Stop
            
            # Create backup of existing config if it exists
            if (Test-Path $sharesPath) {
                Copy-Item -LiteralPath $sharesPath -Destination $backupPath -Force -ErrorAction Stop
            }
            
            # Atomic rename (overwrites destination)
            Move-Item -LiteralPath $tempPath -Destination $sharesPath -Force -ErrorAction Stop
            
            # Clean up backup on success
            if (Test-Path $backupPath) {
                Remove-Item -Path $backupPath -Force -ErrorAction SilentlyContinue
            }
            
            Write-ActionLog -Message "Saved all shares configuration (atomic write)" -Level DEBUG -Category 'Config'
            Clear-ConfigCache  # Invalidate cache after save
            return $true
        }
        catch {
            # Restore from backup if write failed
            if (Test-Path $backupPath) {
                Copy-Item -LiteralPath $backupPath -Destination $sharesPath -Force -ErrorAction Stop
                Remove-Item -Path $backupPath -Force -ErrorAction SilentlyContinue
                Write-ActionLog -Message "Restored config from backup after failed write" -Level WARN -Category 'Config'
            }
            throw
        }
        finally {
            # Clean up temp file if it still exists
            if (Test-Path $tempPath) {
                Remove-Item -Path $tempPath -Force -ErrorAction SilentlyContinue
            }
        }
    }
    catch {
        Write-ActionLog -Message "Failed to save shares config: $_" -Level ERROR -Category 'Config' -Data @{ error = ("$_") }
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("Failed to save configuration: $_") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
        }
        return $false
    }
}

function Add-ShareConfiguration {
    <#
    .SYNOPSIS
        Adds a new share to the configuration with validation
    .DESCRIPTION
        Creates a new share entry with duplicate detection and atomic save.
        Returns the created share object on success, null on failure.
    .NOTES
        - Validates drive letter availability across all shares (enabled or disabled)
        - Uses atomic save to prevent configuration corruption
        - Automatically invalidates cache after successful save
    #>
    param (
        [string]$Name,
        [string]$SharePath,
        [string]$DriveLetter,
        [string]$Username,
        [string]$Description = "",
        [bool]$Enabled = $true
    )
    
    $config = Get-CachedConfig -Force
    # Create share entry honoring the Enabled flag from callers (GUI/CLI)
    $newShare = New-ShareEntry -Name $Name -SharePath $SharePath -DriveLetter $DriveLetter -Username $Username -Description $Description -Enabled $Enabled
    
    # Check for duplicate drive letters (any state) to avoid future enablement conflicts
    $existing = $config.Shares | Where-Object { $_.DriveLetter -eq $DriveLetter }
    if ($existing) {
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("Drive letter $DriveLetter is already assigned to share '$($existing.Name)'") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Warning')
        } else {
            Write-Host "Warning: Drive $DriveLetter already assigned to '$($existing.Name)'" -ForegroundColor Yellow
        }
        Write-ActionLog -Message "Rejected duplicate drive letter assignment: $DriveLetter" -Level WARN -Category 'Config'
        return $null  # FIXED: Prevent adding duplicate drive letter
    }
    
    $config.Shares += $newShare
    if (Save-AllShares -Config $config) {
    Write-ActionLog -Message "Added new share: $Name" -Level INFO -Category 'Config'
        return $newShare
    }
    return $null
}

function Update-ShareConfiguration {
    <#
    .SYNOPSIS
        Updates an existing share by ID with validation
    .DESCRIPTION
        Safely updates share properties with conflict detection and auto-unmapping.
        Validates drive letter conflicts before applying changes.
    .NOTES
        - Prevents drive letter conflicts with other enabled shares
        - Auto-unmaps old drive if letter changed (when preference enabled)
        - Uses atomic save for configuration integrity
    #>
    param (
        [Parameter(Mandatory)]
        [string]$ShareId,
        [string]$Name,
        [string]$SharePath,
        [string]$DriveLetter,
        [string]$Username,
        [string]$Description = "",
        [bool]$Enabled
    )
    $config = Get-CachedConfig -Force
    $share = $config.Shares | Where-Object { $_.Id -eq $ShareId }
    if (-not $share) {
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("Share not found.") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Warning')
        } else {
            Write-Host "Share not found." -ForegroundColor Yellow
        }
        return $false
    }

    # If the drive letter is changing, it must not belong to another share, enabled or not: as when
    # adding a share, so enabling that share later cannot put two shares on one letter.
    $oldDriveLetter = $share.DriveLetter
    if ($DriveLetter -and $DriveLetter -ne $share.DriveLetter) {
        $conflict = $config.Shares | Where-Object { $_.Id -ne $ShareId -and $_.DriveLetter -eq $DriveLetter } | Select-Object -First 1
        if ($conflict) {
            if ($UseGUI) {
                [void](Show-GuiMessage -Message ("Drive letter $DriveLetter is already assigned to share '$($conflict.Name)'.") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Warning')
            } else {
                Write-Host "Warning: Drive $DriveLetter already assigned to '$($conflict.Name)'" -ForegroundColor Yellow
            }
            return $false
        }
    }

    # Apply updates
    if ($null -ne $Name)        { $share.Name        = $Name }
    if ($null -ne $SharePath)   { $share.SharePath   = $SharePath }
    if ($null -ne $DriveLetter) { $share.DriveLetter = $DriveLetter }
    if ($null -ne $Username)    { $share.Username    = $Username }
    if ($null -ne $Description) { $share.Description = $Description }
    if ($PSBoundParameters.ContainsKey('Enabled')) { $share.Enabled = [bool]$Enabled }

    if (Save-AllShares -Config $config) {
        try {
            # Auto-unmap old drive if drive letter changed and preference allows
            if ($DriveLetter -and $DriveLetter -ne $oldDriveLetter) {
                $autoUnmap = Get-PreferenceValue -Name "UnmapOldMapping" -Default $false -AsBoolean
                if ($autoUnmap -and (Test-Path "$oldDriveLetter`:")) {
                    Write-ActionLog -Message "Auto-unmapping previous drive $oldDriveLetter due to drive letter change to $DriveLetter" -Level DEBUG -Category 'Mapping'
                    Disconnect-NetworkShare -DriveLetter $oldDriveLetter -Silent
                }
            }
        } catch {
            Write-ActionLog -Message "Failed to auto-unmap previous drive $oldDriveLetter after letter change: $_" -Level WARN -Category 'Mapping'
        }
    Write-ActionLog -Message "Updated share: $($share.Name)" -Level INFO -Category 'Config'
        return $true
    }
    return $false
}

function Set-ShareFavorite {
    <#
    .SYNOPSIS
        Toggles favorite status for a share
    #>
    param(
        [Parameter(Mandatory)]
        [string]$ShareId,
        [Parameter(Mandatory)]
        [bool]$IsFavorite
    )
    
    $config = Get-CachedConfig -Force
    $share = $config.Shares | Where-Object { $_.Id -eq $ShareId }
    
    if ($share) {
        # Add property if missing (for shares created before this feature)
        if (-not $share.PSObject.Properties['IsFavorite']) {
            $share | Add-Member -MemberType NoteProperty -Name IsFavorite -Value $IsFavorite
        } else {
            $share.IsFavorite = $IsFavorite
        }
        
        Save-AllShares -Config $config | Out-Null
        Write-ActionLog -Message "Set favorite status for share: $($share.Name) = $IsFavorite" -Level DEBUG -Category 'Config'
        return $true
    }
    return $false
}

function Set-ShareCategory {
    <#
    .SYNOPSIS
        Sets category for a share
    #>
    param(
        [Parameter(Mandatory)]
        [string]$ShareId,
        [Parameter(Mandatory)]
        [string]$Category
    )
    
    $config = Get-CachedConfig -Force
    $share = $config.Shares | Where-Object { $_.Id -eq $ShareId }
    
    if ($share) {
        if (-not $share.PSObject.Properties['Category']) {
            $share | Add-Member -MemberType NoteProperty -Name Category -Value $Category
        } else {
            $share.Category = $Category
        }
        
        Save-AllShares -Config $config | Out-Null
        Write-ActionLog -Message "Set category for share: $($share.Name) = $Category" -Level DEBUG -Category 'Config'
        return $true
    }
    return $false
}

function Get-ShareCategories {
    <#
    .SYNOPSIS
        Gets list of all unique categories
    #>
    param([switch]$IncludeSuggestions)
    $defaults = @('General', 'Home', 'Work', 'Backups', 'Media', 'Projects')
    $config = Get-CachedConfig
    if ($config -and $config.Shares) {
        $categories = @($config.Shares | Where-Object { $_.PSObject.Properties['Category'] -and -not [string]::IsNullOrWhiteSpace($_.Category) } | Select-Object -ExpandProperty Category -Unique | Sort-Object)
        if ($IncludeSuggestions) { return @($defaults) + @($categories | Where-Object { $_ -notin $defaults }) }
        if ($categories.Count -eq 0) { return @('General') }
        return $categories
    }
    if ($IncludeSuggestions) { return $defaults }
    return @('General')
}

function Remove-ShareConfiguration {
    <#
    .SYNOPSIS
        Removes a share from configuration by ID
    #>
    param (
        [string]$ShareId
    )
    
    $config = Get-CachedConfig
    $share = $config.Shares | Where-Object { $_.Id -eq $ShareId }
    
    if (-not $share) {
        Write-Host "Share not found." -ForegroundColor Yellow
        return $false
    }
    
    $config.Shares = @($config.Shares | Where-Object { $_.Id -ne $ShareId })
    
    if (Save-AllShares -Config $config) {
    Write-ActionLog -Message "Removed share: $($share.Name)" -Level INFO -Category 'Config'
        return $true
    }
    return $false
}

function Get-ShareConfiguration {
    <#
    .SYNOPSIS
        Gets a specific share by ID or all shares
    #>
    param (
        [string]$ShareId = $null
    )
    
    $config = Get-CachedConfig
    
    # Handle null config safely
    if ($null -eq $config) {
        if ($ShareId) { return $null }
        return @()
    }
    
    # Handle null shares array
    if ($null -eq $config.Shares) {
        if ($ShareId) { return $null }
        return @()
    }
    
    if ($ShareId) {
        # When a specific ID is requested, return the single matching object
        return ($config.Shares | Where-Object { $_.Id -eq $ShareId })
    }
    
    # Always return an array when no ShareId is provided to avoid .Count/$index issues
    return @($config.Shares)
}

function Add-ConnectionHistory {
    <#
    .SYNOPSIS
        Records connection event to history
    .DESCRIPTION
        Maintains a rolling history of connection events for analytics and troubleshooting.
    #>
    param(
        [string]$ShareId,
        [string]$ShareName,
        [string]$Action,  # Connect, Disconnect, Failed
        [string]$Result,  # Success, Failed
        [string]$ErrorMessage = ""
    )
    
    try {
        $historyPath = Join-Path $baseFolder "connection_history.jsonl"
        $entry = [PSCustomObject]@{
            Timestamp = (Get-Date).ToString("o")
            ShareId = $ShareId
            ShareName = $ShareName
            Action = $Action
            Result = $Result
            ErrorMessage = $ErrorMessage
            SessionId = $script:SessionId
        }
        
        ($entry | ConvertTo-Json -Compress) | Out-File -FilePath $historyPath -Encoding UTF8 -Append
        
        # Rotate history if too large
        if (Test-Path $historyPath) {
            $lines = @(Get-Content $historyPath)
            if ($lines.Count -gt $script:CONNECTION_HISTORY_MAX) {
                $lines[-$script:CONNECTION_HISTORY_MAX..-1] | Set-Content -Path $historyPath -Encoding UTF8
            }
        }
    }
    catch {
        Write-ActionLog -Message "Failed to record connection history: $_" -Level DEBUG -Category 'History'
    }
}

function Test-ShareConnection {
    <#
    .SYNOPSIS
        Tests if a share is currently connected
    #>
    param (
        [string]$DriveLetter
    )
    
    if (Test-DrivePath -DriveLetter $DriveLetter) {
        try {
            # Verify it's actually our network share
            $drive = Get-PSDrive -Name $DriveLetter -PSProvider FileSystem -ErrorAction Stop
            return ($drive.DisplayRoot -match '^\\\\')
        }
        catch {
            # Fall through to net use below; mapped drives can be invisible to
            # the current PowerShell provider context in some sessions.
        }
    }

    try {
        $netUseOutput = Invoke-NetUseQuery -DriveLetter $DriveLetter
        if ($netUseOutput -match '(?im)^\s*Unavailable\s+') {
            return $false
        }
        if ($netUseOutput -match '(?im)^\s*Remote name\s+\\\\') {
            return $true
        }
    }
    catch {
        Write-ActionLog -Message "Failed to query mapping state for $DriveLetter - $_" -Level DEBUG -Category 'Mapping' -OncePerSeconds 30
    }

    return $false
}

function Get-CredentialForShare {
    <#
    .SYNOPSIS
        Gets credential for a specific username with automatic migration from legacy AES to DPAPI
    #>
    param (
        [string]$Username
    )
    
    if ([string]::IsNullOrWhiteSpace($Username)) { return $null }

    # Prefer JSON multi-credential store
    $store = Import-CredentialStore
    if ($store -and $store.Entries) {
        # A store edited by hand can hold the same username twice; use the first entry.
        $entry = @($store.Entries | Where-Object { $_.Username -eq $Username })[0]
        if ($entry) {
            try {
                $securePW = $null
                
                # Check encryption type and decrypt accordingly
                if ($entry.EncryptionType -eq "DPAPI") {
                    # Modern DPAPI encryption
                    $securePW = $entry.Encrypted | ConvertTo-SecureString
                } else {
                    # Legacy AES encryption - migrate to DPAPI
                    $aesKey = Get-Key
                    if ($aesKey) {
                        $securePW = $entry.Encrypted | ConvertTo-SecureString -Key $aesKey
                        
                        # Migrate to DPAPI and save
                        $entry.Encrypted = $securePW | ConvertFrom-SecureString
                        $entry.EncryptionType = "DPAPI"
                        $store | ConvertTo-Json -Depth 5 | Set-Content -Path $credentialsStorePath -Encoding UTF8 -Force
                        Write-ActionLog -Message "Migrated credential to DPAPI encryption" -Category 'Credentials'
                    } else {
                        # Try DPAPI anyway (might be legacy DPAPI without marker)
                        $securePW = $entry.Encrypted | ConvertTo-SecureString
                    }
                }
                
                if ($securePW) {
                    return New-Object System.Management.Automation.PSCredential($Username, $securePW)
                }
            } catch { 
                Write-ActionLog -Message "Failed to decrypt credential: $_" -Level WARN -Category 'Credentials' -Data @{ error = ("$_") }
            }
        }
    }
    
    # Fallback to legacy single cred file (auto-migrate if found)
    $legacy = Import-SavedCredential
    if ($legacy -and $legacy.UserName -eq $Username) { 
        # Auto-migrate to modern store
        try {
            Save-Credential -Credential $legacy
            Write-ActionLog -Message "Auto-migrated legacy credential to modern store" -Category 'Credentials'
        } catch {
            Write-ActionLog -Message "Failed to auto-migrate legacy credential: $_" -Level ERROR -Category 'Credentials' -Data @{ error = ("$_") }
        }
        return $legacy
    }

    return $null
}

function Export-ShareConfiguration {
    <#
    .SYNOPSIS
        Exports configuration to a backup file
    #>
    param (
        [string]$ExportPath
    )
    
    try {
        $config = Get-CachedConfig
        $exportData = @{
            Version = $version
            ExportDate = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
            Shares = $config.Shares
            Preferences = $config.Preferences
        }
        
        $exportData | ConvertTo-Json -Depth 10 | Set-Content -Path $ExportPath -Encoding UTF8 -Force
        Write-ActionLog -Message "Exported configuration to $ExportPath" -Category 'BackupRestore'
        return $true
    }
    catch {
        Write-ActionLog -Message "Failed to export configuration: $_" -Level ERROR -Category 'BackupRestore' -Data @{ path = $ExportPath; error = ("$_") }
        return $false
    }
}

function Import-ShareConfiguration {
    <#
    .SYNOPSIS
        Imports configuration from a backup file
    .OUTPUTS
        Returns hashtable with Success, Added, Skipped, Updated properties for merge operations
    #>
    param (
        [string]$ImportPath,
        [bool]$Merge = $false
    )
    
    if (-not (Test-Path $ImportPath)) {
        Write-Host "Import file not found: $ImportPath" -ForegroundColor Red
        return @{ Success = $false; Added = 0; Skipped = 0; Updated = 0 }
    }
    
    try {
        $json = Get-Content -Path $ImportPath -Raw
        $importData = ConvertFrom-Json $json
        
        $added = 0
        $skipped = 0
        
        # Auto-backup existing config before destructive operations (non-merge imports)
        if (-not $Merge -and (Test-Path $sharesPath)) {
            $timestamp = (Get-Date).ToString('yyyyMMdd_HHmmss')
            $autoBackupPath = Join-Path $baseFolder "shares_preimport_$timestamp.json"
            try {
                Copy-Item -Path $sharesPath -Destination $autoBackupPath -Force
                Write-ActionLog -Message "Auto-backup created before import: $autoBackupPath" -Category 'BackupRestore'
                if ($UseGUI) {
                    # Inform user about auto-backup (non-intrusive)
                    Write-ActionLog -Message "Config backed up to: $autoBackupPath" -Level INFO -Category 'BackupRestore'
                }
            }
            catch {
                Write-ActionLog -Message "Warning: Could not create auto-backup: $_" -Level WARN -Category 'BackupRestore'
                # Continue with import even if backup fails (user was warned)
            }
        }
        
        if ($Merge) {
            # Merge with existing (update duplicates, add new)
            $config = Get-CachedConfig
            
            foreach ($share in $importData.Shares) {
                # Check if duplicate exists (same SharePath OR same DriveLetter)
                $existingMatches = @($config.Shares | Where-Object {
                    $_.SharePath -eq $share.SharePath -or $_.DriveLetter -eq $share.DriveLetter
                })
                
                if ($existingMatches.Count -eq 0) {
                    # Generate new ID to avoid conflicts
                    $share.Id = [guid]::NewGuid().ToString()
                    $config.Shares += $share
                    $added++
                } else {
                    $existing = $existingMatches | Select-Object -First 1
                    if ($existingMatches.Count -gt 1) {
                        Write-ActionLog -Message "Multiple merge targets found for import share '$($share.Name)'; updating first match only" -Level WARN -Category 'BackupRestore' -Data @{ shareName = $share.Name; matchCount = $existingMatches.Count }
                    }

                    # Update existing share with imported properties (IsFavorite, Category, Description, etc.)
                    if ($share.PSObject.Properties['IsFavorite']) {
                        if (-not $existing.PSObject.Properties['IsFavorite']) {
                            $existing | Add-Member -MemberType NoteProperty -Name IsFavorite -Value $share.IsFavorite
                        } else {
                            $existing.IsFavorite = $share.IsFavorite
                        }
                    }
                    if ($share.PSObject.Properties['Category']) {
                        if (-not $existing.PSObject.Properties['Category']) {
                            $existing | Add-Member -MemberType NoteProperty -Name Category -Value $share.Category
                        } else {
                            $existing.Category = $share.Category
                        }
                    }
                    if ($share.PSObject.Properties['Description']) {
                        if (-not $existing.PSObject.Properties['Description']) {
                            $existing | Add-Member -MemberType NoteProperty -Name Description -Value $share.Description
                        } else {
                            $existing.Description = $share.Description
                        }
                    }
                    if ($share.PSObject.Properties['Enabled']) {
                        if (-not $existing.PSObject.Properties['Enabled']) {
                            $existing | Add-Member -MemberType NoteProperty -Name Enabled -Value ([bool]$share.Enabled)
                        } else {
                            $existing.Enabled = [bool]$share.Enabled
                        }
                    }
                    $skipped++
                }
            }
            
            Write-ActionLog -Message "Merged configuration: $added added, $skipped duplicates skipped" -Category 'BackupRestore' -Data @{ added = $added; skipped = $skipped }
        } else {
            # Replace existing
            $config = [PSCustomObject]@{
                Shares = $importData.Shares
                Preferences = $importData.Preferences
            }
            $added = $importData.Shares.Count
        }
        
        if (Save-AllShares -Config $config) {
            Clear-ConfigCache  # Force refresh so GUI shows imported shares immediately
            Write-ActionLog -Message "Imported configuration from $ImportPath (Merge: $Merge)" -Category 'BackupRestore' -Data @{ path = $ImportPath; merge = $Merge; added = $added }
            return @{ Success = $true; Added = $added; Skipped = $skipped; Updated = $skipped }
        }
    }
    catch {
        Write-ActionLog -Message "Failed to import configuration: $_" -Level ERROR -Category 'BackupRestore' -Data @{ path = $ImportPath; error = ("$_") }
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("Failed to import: $_") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
        }
        return @{ Success = $false; Added = 0; Skipped = 0; Updated = 0 }
    }
    
    return @{ Success = $false; Added = 0; Skipped = 0; Updated = 0 }
}

function Get-DetailedShareStatus {
    <#
    .SYNOPSIS
        Gets detailed status information for a share with diagnostics
    .DESCRIPTION
        Provides comprehensive status including connection state, host availability,
        credentials, and diagnostic information for troubleshooting.
    #>
    param (
        [Parameter(Mandatory)]
        [string]$ShareId
    )
    
    $share = Get-ShareConfiguration -ShareId $ShareId
    if (-not $share) { 
        Write-ActionLog -Message "Get-DetailedShareStatus: Share not found: $ShareId" -Level WARN -Category 'Status'
        return $null 
    }
    
    $hostState = Get-ShareHostState -SharePath $share.SharePath
    $status = [PSCustomObject]@{
        Share = $share
        IsConnected = Test-ShareConnection -DriveLetter $share.DriveLetter
        HostOnline = $hostState.State -eq 'Online'
        HasCredentials = $null -ne (Get-CredentialForShare -Username $share.Username)
        DriveAvailable = -not (Test-Path "$($share.DriveLetter):")
    }
    
    # Determine issue if not connected
    if (-not $status.IsConnected) {
        if (-not $status.HostOnline) {
            $status | Add-Member -NotePropertyName Issue -NotePropertyValue $hostState.Message
        } elseif (-not $status.HasCredentials) {
            $status | Add-Member -NotePropertyName Issue -NotePropertyValue "No credentials available"
        } elseif (-not $status.DriveAvailable) {
            $status | Add-Member -NotePropertyName Issue -NotePropertyValue "Drive letter in use by another resource"
        } else {
            $status | Add-Member -NotePropertyName Issue -NotePropertyValue "Unknown - may need to reconnect"
        }
    } else {
        $status | Add-Member -NotePropertyName Issue -NotePropertyValue "None"
    }
    
    return $status
}

function Get-ShareCredentialDiagnostics {
    <#
    .SYNOPSIS
        Finds likely Windows SMB credential conflict risks in configured shares.
    #>
    $config = Get-CachedConfig -Force
    $shares = @()
    if ($config -and $config.Shares) {
        $shares = @($config.Shares | Where-Object { $_.Enabled })
    }

    $serverMap = @{}
    foreach ($share in @($shares | Where-Object { $_.Enabled })) {
        if (-not $share.SharePath -or $share.SharePath -notmatch '^\\\\([^\\]+)') { continue }
        $server = "\\$($Matches[1])"
        $key = $server.ToLowerInvariant()
        if (-not $serverMap.ContainsKey($key)) {
            $serverMap[$key] = @{
                Server = $server
                Usernames = @{}
                Shares = @()
            }
        }
        $username = if ($share.Username) { [string]$share.Username } else { "" }
        if (-not $serverMap[$key].Usernames.ContainsKey($username)) {
            $serverMap[$key].Usernames[$username] = 0
        }
        $serverMap[$key].Usernames[$username]++
        $serverMap[$key].Shares += $share.Name
    }

    $diagnostics = @()
    foreach ($entry in $serverMap.Values) {
        $usernames = @($entry.Usernames.Keys | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        if ($usernames.Count -gt 1) {
            $diagnostics += [PSCustomObject]@{
                Server = $entry.Server
                Issue = "MultipleConfiguredUsernames"
                Detail = "Windows may reject multiple credentials for the same SMB server."
                Usernames = ($usernames -join ', ')
                Shares = ($entry.Shares -join ', ')
            }
        }
    }

    return @($diagnostics)
}

function Convert-LegacyConfig {
    <#
    .SYNOPSIS
        Migrates old single-share config to new multi-share format
    #>
    $oldConfig = Import-ShareConfig
    if (-not $oldConfig) { return }
    
    # Check if already migrated
    $newConfig = Import-AllShares
    if ($newConfig.Shares.Count -gt 0) { return }
    
    Write-ActionLog -Message "Migrating legacy configuration to v2.0 format" -Category 'Migration'
    
    # Create share entry from old config
    if ($oldConfig.SharePath -and $oldConfig.DriveLetter) {
        $share = New-ShareEntry `
            -Name "Primary Share" `
            -SharePath $oldConfig.SharePath `
            -DriveLetter $oldConfig.DriveLetter `
            -Username $oldConfig.Username `
            -Description "Migrated from v1.x"
        
        $newConfig.Shares += $share
        
        # Migrate preferences
        if ($oldConfig.Preferences) {
            $newConfig.Preferences.UnmapOldMapping = $oldConfig.Preferences.UnmapOldMapping
            $newConfig.Preferences.PreferredMode = $oldConfig.Preferences.PreferredMode
            if ($oldConfig.Preferences.PSObject.Properties['PersistentMapping']) {
                $newConfig.Preferences.PersistentMapping = $oldConfig.Preferences.PersistentMapping
            }
        }
        
        Save-AllShares -Config $newConfig | Out-Null
        
        # Backup and remove old config
        $backupPath = "$configPath.v1.backup"
        Copy-Item $configPath $backupPath -Force
        Remove-Item $configPath -Force -ErrorAction SilentlyContinue
        Write-ActionLog -Message "Legacy config backed up to $backupPath and removed" -Category 'Migration'
        
        # Clean up old single-credential file if it exists
        $oldCredPath = Join-Path $baseFolder "cred.txt"
        if (Test-Path $oldCredPath) {
            $oldCredBackup = "$oldCredPath.v1.backup"
            Copy-Item $oldCredPath $oldCredBackup -Force
            Remove-Item $oldCredPath -Force -ErrorAction SilentlyContinue
            Write-ActionLog -Message "Legacy cred.txt backed up and removed" -Category 'Migration'
        }
        
        # Note: key.bin is kept for legacy credential decryption compatibility
        
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("Your configuration has been upgraded to v2.0 format.`n`nYou can now manage multiple network shares!`n`nOld files backed up to *.v1.backup and removed.") -Title ("Share Manager v$version - Upgraded") -Buttons 'OK' -Icon 'Information')
        } else {
            Write-Host "`nConfiguration upgraded to v2.0 format!" -ForegroundColor Green
            Write-Host "You can now manage multiple shares." -ForegroundColor Cyan
            Write-Host "Old files backed up to *.v1.backup and removed`n" -ForegroundColor Gray
        }
    }
}

function Import-ShareConfig {
    if (Test-Path $configPath) {
        try {
            $json = Get-Content -Path $configPath -Raw
            $cfg  = ConvertFrom-Json $json
            if (-not $cfg.PSObject.Properties['Preferences']) {
                $cfg | Add-Member -MemberType NoteProperty -Name Preferences -Value (New-DefaultConfigTemplate).Preferences
            }
            # Add PersistentMapping if missing
            if (-not $cfg.Preferences.PSObject.Properties['PersistentMapping']) {
                $cfg.Preferences | Add-Member -MemberType NoteProperty -Name PersistentMapping -Value $false
            }
            return $cfg
        }
        catch {
            if ($UseGUI) {
                [void](Show-GuiMessage -Message ("Config is invalid and will be recreated.") -Title ("Config Error") -Buttons 'OK' -Icon 'Warning')
            }
            else {
                Write-Host "Warning: Config invalid; recreating." -ForegroundColor Yellow
            }
            Remove-Item $configPath -Force -ErrorAction SilentlyContinue
        }
    }
    return $null
}

#endregion

#region Credential Storage (DPAPI)

function Get-Key {
    # Reads key.bin from before 2.0; only Invoke-CredentialStorageMigration and old entries need it.
    if (Test-Path $keyPath) {
        return [System.IO.File]::ReadAllBytes($keyPath)
    }
    return $null
}

function Save-Credential {
    param ([System.Management.Automation.PSCredential]$Credential, [switch]$PassThru)

    # Save credential by username in JSON store using DPAPI encryption
    try {
        $user        = $Credential.UserName
        $securePW    = $Credential.Password
        # Use DPAPI encryption (no key needed - Windows manages it per-user)
        $encryptedPW = $securePW | ConvertFrom-SecureString

        # Load store (migrate legacy if needed)
        $store = Import-CredentialStore
        if (-not $store) { $store = [PSCustomObject]@{ Entries = @() } }
        
        # Replace or add
        $existing = $store.Entries | Where-Object { $_.Username -eq $user }
        if ($existing) {
            $existing.Encrypted = $encryptedPW
            $existing.EncryptionType = "DPAPI"
        } else {
            $store.Entries += [PSCustomObject]@{ 
                Username = $user
                Encrypted = $encryptedPW
                EncryptionType = "DPAPI"
            }
        }
        
        # Persist JSON
        $store | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $credentialsStorePath -Encoding UTF8 -Force -ErrorAction Stop

        # Silent in GUI (caller handles messaging), verbose in CLI
        if (-not $UseGUI) {
            Write-Host "  [OK] Credentials saved for $user" -ForegroundColor Green
        }
        Write-ActionLog -Message "Saved credential for $user" -Level DEBUG -Category 'Credentials'
        if ($PassThru) { return $true }
    }
    catch {
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("Error: Failed to save credentials.`n$_") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
        }
        else {
            Write-Host "Error: Failed to save credentials: $_" -ForegroundColor Red
        }
        Write-ActionLog -Message "Failed to save credential: $_" -Level ERROR -Category 'Credentials' -Data @{ error = ("$_") }
        if ($PassThru) { return $false }
    }
}

# Utility: Get-StartupFolder (returns user's Startup folder)
function Get-StartupFolder {
    # Use direct path for Windows 11+ compatibility (COM object can be unreliable)
    $startupPath = [System.IO.Path]::Combine($env:APPDATA, 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup')
    if (-not (Test-Path $startupPath)) {
        try {
            New-Item -Path $startupPath -ItemType Directory -Force | Out-Null
        } catch {
            # Fallback to COM object if direct path fails
            try {
                $shell = New-Object -ComObject WScript.Shell
                return $shell.SpecialFolders.Item('Startup')
            } catch {
                # Last resort: use well-known path
                return [System.IO.Path]::Combine($env:USERPROFILE, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup')
            }
        }
    }
    return $startupPath
}



# Utility: Add Ctrl+A support to textbox for select all
function Add-CtrlASupport {
    param(
        [System.Windows.Forms.Control]$TextBox,
        [System.Windows.Forms.Control]$NextControl = $null
    )
    
    # Capture the NextControl in a local variable for the closure
    $next = $NextControl
    
    $TextBox.Add_KeyDown({
        param($s, $e)
        if ($e.Control -and $e.KeyCode -eq 'A') {
            $s.SelectAll()
            $e.SuppressKeyPress = $true
            $e.Handled = $true
        }
        elseif ($e.KeyCode -eq 'Enter') {
            if ($next) {
                # If the next control is a button, click it instead of just focusing
                if ($next -is [System.Windows.Forms.Button]) {
                    $next.PerformClick()
                } else {
                    $next.Focus()
                }
            }
            $e.SuppressKeyPress = $true
            $e.Handled = $true
        }
    }.GetNewClosure())
}

function Import-SavedCredential {
    # Legacy single credential import (backward compatibility)
    if (Test-Path $credentialPath) {
        try {
            $lines       = Get-Content -Path $credentialPath -Encoding UTF8
            if ($lines.Count -lt 2) { return $null }
            $user        = $lines[0]
            $encryptedPW = $lines[1]
            $aesKey      = Get-Key
            $securePW    = $encryptedPW | ConvertTo-SecureString -Key $aesKey
            return New-Object System.Management.Automation.PSCredential($user, $securePW)
        }
        catch {
            if (-not $UseGUI) {
                Write-Host "Warning: Legacy credential invalid or cannot be decrypted." -ForegroundColor Yellow
            }
            return $null
        }
    }
    return $null
}

function Import-CredentialStore {
    # Prefer JSON store; migrate from legacy file if needed
    if (Test-Path $credentialsStorePath) {
        try {
            $json = Get-Content -Path $credentialsStorePath -Raw -Encoding UTF8
            $obj  = $json | ConvertFrom-Json
            if (-not $obj) { return [PSCustomObject]@{ Entries = @() } }
            if (-not $obj.PSObject.Properties['Entries']) {
                $obj | Add-Member -MemberType NoteProperty -Name Entries -Value @()
            }
            return $obj
        } catch {
            Write-ActionLog -Message "Failed to read creds store: $_" -Level WARN -Category 'Credentials' -Data @{ error = ("$_") }
            return [PSCustomObject]@{ Entries = @() }
        }
    }
    # Migrate single cred if exists
    $legacy = Import-SavedCredential
    if ($legacy) {
        try {
            # Migrate to DPAPI encryption
            $encryptedPW = $legacy.Password | ConvertFrom-SecureString
            $store = [PSCustomObject]@{
                Entries = @(
                    [PSCustomObject]@{
                        Username = $legacy.UserName
                        Encrypted = $encryptedPW
                        EncryptionType = "DPAPI"
                    }
                )
            }
            $store | ConvertTo-Json -Depth 5 | Set-Content -Path $credentialsStorePath -Encoding UTF8 -Force
            Write-ActionLog -Message "Migrated legacy credential to DPAPI store" -Category 'Migration'
            # Clean up old credential file after successful migration
            if (Test-Path $credentialPath) {
                $backupPath = "$credentialPath.v1.backup"
                Copy-Item $credentialPath $backupPath -Force -ErrorAction SilentlyContinue
                Remove-Item $credentialPath -Force -ErrorAction SilentlyContinue
                Write-ActionLog -Message "Legacy cred.txt backed up and removed" -Category 'Migration'
            }
            return $store
        } catch {
            Write-ActionLog -Message "Failed to migrate legacy credential: $_" -Level WARN -Category 'Migration'
            return [PSCustomObject]@{ Entries = @() }
        }
    }
    return [PSCustomObject]@{ Entries = @() }
}

function ConvertTo-DpapiCredentialEntries {
    <# .SYNOPSIS
        Re-encrypts credential entries that are not DPAPI yet (legacy AES with key.bin, or old DPAPI
        entries without a marker). Returns Entries, Converted and Unreadable. Entries that cannot be
        read are kept unchanged.
    #>
    param([object[]]$Entries = @(), [byte[]]$AesKey)
    $converted = 0
    $unreadable = 0
    foreach ($entry in @($Entries)) {
        if (-not $entry) { continue }
        if ($entry.PSObject.Properties['EncryptionType'] -and $entry.EncryptionType -eq 'DPAPI') { continue }
        $secure = $null
        if ($AesKey) {
            try { $secure = $entry.Encrypted | ConvertTo-SecureString -Key $AesKey -ErrorAction Stop } catch { $secure = $null }
        }
        if (-not $secure) {
            # Old DPAPI entries were stored without a marker.
            try { $secure = $entry.Encrypted | ConvertTo-SecureString -ErrorAction Stop } catch { $secure = $null }
        }
        if (-not $secure) { $unreadable++; continue }
        $entry.Encrypted = $secure | ConvertFrom-SecureString
        if ($entry.PSObject.Properties['EncryptionType']) { $entry.EncryptionType = 'DPAPI' }
        else { $entry | Add-Member -MemberType NoteProperty -Name EncryptionType -Value 'DPAPI' }
        $converted++
    }
    return [PSCustomObject]@{ Entries = @($Entries); Converted = $converted; Unreadable = $unreadable }
}

function Convert-CredentialStoreFile {
    <# .SYNOPSIS
        Converts the legacy entries of one credential file (the store or a backup) to DPAPI in place.
        Returns Converted and Unreadable counts.
    #>
    param([Parameter(Mandatory = $true)][string]$Path, [byte[]]$AesKey)
    $result = [PSCustomObject]@{ Converted = 0; Unreadable = 0 }
    if (-not (Test-Path -LiteralPath $Path)) { return $result }
    try {
        $store = (Get-Content -LiteralPath $Path -Raw -Encoding UTF8) | ConvertFrom-Json
    } catch {
        Write-ActionLog -Message "Skipped unreadable credential file $Path - $_" -Level WARN -Category 'Migration'
        return $result
    }
    if (-not $store -or -not $store.PSObject.Properties['Entries']) { return $result }
    $conversion = ConvertTo-DpapiCredentialEntries -Entries @($store.Entries) -AesKey $AesKey
    $result.Converted = $conversion.Converted
    $result.Unreadable = $conversion.Unreadable
    if ($conversion.Converted -gt 0) {
        $store.Entries = @($conversion.Entries)
        $store | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $Path -Encoding UTF8 -Force
    }
    return $result
}

function Invoke-CredentialStorageMigration {
    <# .SYNOPSIS
        Finishes the move from pre-2.0 credential storage. Converts AES entries in creds.json and in
        credential backups in the data folder to DPAPI, recovers the password from cred.txt (or the
        cred.txt.v1.backup left by the 2.0 upgrade), then removes key.bin and those files once nothing
        needs them. Does nothing when no legacy files exist.
    #>
    $legacyCredFiles = @(@($credentialPath, "$credentialPath.v1.backup") | Where-Object { Test-Path -LiteralPath $_ })
    if (-not (Test-Path -LiteralPath $keyPath) -and $legacyCredFiles.Count -eq 0) { return $null }

    $aesKey = Get-Key
    $summary = [PSCustomObject]@{ Converted = 0; Recovered = 0; Unreadable = 0; Removed = @() }

    # 1. A single legacy credential that never reached the store.
    $store = Import-CredentialStore
    if (-not $store) { $store = [PSCustomObject]@{ Entries = @() } }
    $known = @($store.Entries | ForEach-Object { [string]$_.Username })
    $storeChanged = $false
    foreach ($file in $legacyCredFiles) {
        try {
            $lines = @(Get-Content -LiteralPath $file -Encoding UTF8)
            if ($lines.Count -lt 2 -or -not $aesKey) { continue }
            $user = [string]$lines[0]
            if (-not $user -or $known -contains $user) { continue }
            $secure = $lines[1] | ConvertTo-SecureString -Key $aesKey -ErrorAction Stop
            $store.Entries = @($store.Entries) + [PSCustomObject]@{ Username = $user; Encrypted = ($secure | ConvertFrom-SecureString); EncryptionType = 'DPAPI' }
            $known += $user
            $storeChanged = $true
            $summary.Recovered++
        } catch {
            Write-ActionLog -Message "Could not recover legacy credential from $file - $_" -Level WARN -Category 'Migration'
            $summary.Unreadable++
        }
    }
    if ($storeChanged) { $store | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $credentialsStorePath -Encoding UTF8 -Force }

    # 2. AES entries in the store and in backups kept in the data folder.
    $files = @($credentialsStorePath) + @(Get-ChildItem -LiteralPath $baseFolder -Filter 'creds_backup_*.json' -File -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    foreach ($file in $files) {
        $result = Convert-CredentialStoreFile -Path $file -AesKey $aesKey
        $summary.Converted += $result.Converted
        $summary.Unreadable += $result.Unreadable
    }

    # 3. Remove the key and old files only when nothing still depends on them.
    if ($summary.Unreadable -eq 0) {
        foreach ($file in @($legacyCredFiles) + @($keyPath)) {
            if (-not (Test-Path -LiteralPath $file)) { continue }
            try { Remove-Item -LiteralPath $file -Force -ErrorAction Stop; $summary.Removed += (Split-Path -Leaf $file) }
            catch { Write-ActionLog -Message "Could not remove $file - $_" -Level WARN -Category 'Migration' }
        }
    }
    Write-ActionLog -Message "Credential storage migration: converted $($summary.Converted), recovered $($summary.Recovered), unreadable $($summary.Unreadable), removed $($summary.Removed -join ', ')" -Category 'Migration'
    return $summary
}

function Get-AllCredentials {
    <#
    .SYNOPSIS
        Gets all stored credentials (usernames only, no passwords)
    #>
    $store = Import-CredentialStore
    if ($store -and $store.Entries) {
        return @($store.Entries | Select-Object Username)
    }
    return @()
}

function Remove-Credential {
    <#
    .SYNOPSIS
        Removes stored credentials with validation
    .DESCRIPTION
        Safely removes credentials from the store with proper error handling.
        Supports removing single credential by username or all credentials.
    #>
    param([string]$Username)

    $removed = $false

    # Validate credential store exists before attempting removal
    if (-not (Test-Path $credentialsStorePath) -and -not (Test-Path $credentialPath)) {
        if (-not $UseGUI) {
            Write-Host "No credentials stored." -ForegroundColor Yellow
        }
        Write-ActionLog -Message "No credential files found to remove" -Level DEBUG -Category 'Credentials'
        return $false
    }

    # Prefer removing from JSON store
    if (Test-Path $credentialsStorePath) {
        try {
            $store = Import-CredentialStore
            if ($store -and $store.Entries) {
                if ([string]::IsNullOrWhiteSpace($Username)) {
                    # Prompt for username selection in CLI mode
                    if (-not $UseGUI) {
                        $names = ($store.Entries | Select-Object -ExpandProperty Username) | Sort-Object -Unique
                        if ($names.Count -eq 0) { }
                        elseif ($names.Count -eq 1) { $Username = $names[0] }
                        else {
                            Write-Host "Available usernames:" -ForegroundColor Cyan
                            $i = 1; foreach ($n in $names) { Write-Host "  $i. $n"; $i++ }
                            $sel = Read-CliPrompt "Remove which username (number), or 'ALL'"
                            if ($sel -match '^(all|ALL)$') { $Username = '__ALL__' }
                            else {
                                $num = 0
                                if ([int]::TryParse($sel, [ref]$num) -and $num -ge 1 -and $num -le $names.Count) { $Username = $names[$num-1] }
                            }
                        }
                    }
                }
                if ($Username -eq '__ALL__') {
                    $store.Entries = @()
                    $removed = $true
                }
                elseif ($Username) {
                    $before = $store.Entries.Count
                    $store.Entries = @($store.Entries | Where-Object { $_.Username -ne $Username })
                    $removed = ($store.Entries.Count -lt $before)
                }
                else {
                    # If no username specified and no prompt (GUI), remove all
                    $store.Entries = @()
                    $removed = $true
                }
                $store | ConvertTo-Json -Depth 5 | Set-Content -Path $credentialsStorePath -Encoding UTF8 -Force
            }
        } catch { Write-ActionLog "Failed to update creds store during removal: $_" }
    }

    # Cleanup legacy file too
    if (Test-Path $credentialPath) { Remove-Item -Path $credentialPath -Force; $removed = $true }

    if ($removed) {
        # GUI callers (Credentials Manager) handle their own success messaging
        # CLI callers also handle their own success messaging
        Write-ActionLog -Message "Removed stored credentials" -Category 'Credentials'
        Write-ActionLog -Message "Removed stored credentials for: $Username" -Level DEBUG -Category 'Credentials'
        return $true
    }
    else {
        # GUI callers handle their own messaging
        # CLI callers also handle their own messaging
        Write-ActionLog -Message "No credentials found to remove" -Level WARN -Category 'Credentials'
        Write-ActionLog -Message "No credentials found to remove for: $Username" -Level DEBUG -Category 'Credentials'
        return $false
    }
}

function Export-Credentials {
    <#
    .SYNOPSIS
        Export encrypted credentials to a backup file (DPAPI-protected, machine/user-specific).
    .DESCRIPTION
        Creates a timestamped backup of creds.json. The export remains DPAPI-encrypted,
        so it can only be restored on the same machine by the same user account.
    .PARAMETER ExportPath
        Optional custom export path. If not specified, creates backup in the base folder.
    #>
    param([string]$ExportPath)

    if (-not (Test-Path $credentialsStorePath)) {
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("No credentials to export.") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Information')
        } else {
            Write-Host "No credentials to export." -ForegroundColor Yellow
        }
        return
    }

    try {
        if ([string]::IsNullOrWhiteSpace($ExportPath)) {
            $timestamp = (Get-Date).ToString("yyyy-MM-dd_HHmmss")
            $ExportPath = Join-Path $baseFolder "creds_backup_$timestamp.json"
        }

        Copy-Item -Path $credentialsStorePath -Destination $ExportPath -Force
        
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("Credentials exported to:`n$ExportPath`n`nNote: This file is DPAPI-encrypted and can only be restored on this machine by your user account.") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Information')
        } else {
            Write-Host "  [OK] Credentials exported to: $ExportPath" -ForegroundColor Green
            Write-Host "  [i] Note: DPAPI-encrypted, machine/user-specific" -ForegroundColor Gray
        }
        
        Write-ActionLog -Message "Exported credentials backup" -Category 'BackupRestore' -Data @{ path = $ExportPath }
    }
    catch {
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("Failed to export credentials:`n$_") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
        } else {
            Write-Host "Error: Failed to export credentials: $_" -ForegroundColor Red
        }
        Write-ActionLog -Message "Failed to export credentials: $_" -Level ERROR -Category 'BackupRestore' -Data @{ error = ("$_") }
    }
}

function Get-CredentialImportLegacyNote {
    <# .SYNOPSIS
        Converts pre-2.0 entries of a just-imported store to DPAPI. Returns a note for the user when
        some can no longer be read (key.bin is gone), otherwise an empty string.
    #>
    $conversion = Convert-CredentialStoreFile -Path $credentialsStorePath -AesKey (Get-Key)
    if ($conversion.Unreadable -gt 0) {
        return "`n`n$($conversion.Unreadable) password(s) in this backup use the encryption from before version 2.0 and can no longer be read. Enter them again in the Credential Center."
    }
    return ''
}

function Import-Credentials {
    <#
    .SYNOPSIS
        Import encrypted credentials from a backup file (DPAPI-protected).
    .DESCRIPTION
        Restores credentials from a backup. Can only import files created on this machine
        by the same user account (DPAPI restriction).
    .PARAMETER ImportPath
        Path to the backup file to import.
    .PARAMETER Merge
        If specified, merges with existing credentials. Otherwise replaces all credentials.
    #>
    param(
        [Parameter(Mandatory)] [string]$ImportPath,
        [switch]$Merge
    )

    if (-not (Test-Path $ImportPath)) {
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("Import file not found:`n$ImportPath") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
        } else {
            Write-Host "Error: Import file not found: $ImportPath" -ForegroundColor Red
        }
        return
    }

    try {
        $importedStore = (Get-Content -Path $ImportPath -Raw -Encoding UTF8) | ConvertFrom-Json
        
        if (-not $importedStore -or -not $importedStore.Entries) {
            throw "Invalid credentials backup file format"
        }

        if ($Merge -and (Test-Path $credentialsStorePath)) {
            # Merge with existing
            $existingStore = Import-CredentialStore
            $usernames = @()
            if ($existingStore.Entries) {
                $usernames = $existingStore.Entries | Select-Object -ExpandProperty Username
            }
            
            $added = 0
            $skipped = 0
            foreach ($entry in $importedStore.Entries) {
                if ($usernames -contains $entry.Username) {
                    $skipped++
                } else {
                    $existingStore.Entries += $entry
                    $added++
                }
            }
            
            $existingStore | ConvertTo-Json -Depth 5 | Set-Content -Path $credentialsStorePath -Encoding UTF8 -Force
            $legacyNote = Get-CredentialImportLegacyNote
            
            if ($UseGUI) {
                [void](Show-GuiMessage -Message ("Credentials merged:`n- Added: $added`n- Skipped (duplicates): $skipped$legacyNote") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Information')
            } else {
                Write-Host "  [OK] Credentials merged: $added added, $skipped duplicates skipped" -ForegroundColor Green
                if ($legacyNote) { Write-Host ("  [!] " + $legacyNote.Trim()) -ForegroundColor Yellow }
            }
            
            Write-ActionLog -Message "Imported credentials (merge)" -Category 'BackupRestore' -Data @{ path = $ImportPath; added = $added; skipped = $skipped }
        }
        else {
            # Replace all
            Copy-Item -Path $ImportPath -Destination $credentialsStorePath -Force
            $legacyNote = Get-CredentialImportLegacyNote
            
            $count = $importedStore.Entries.Count
            if ($UseGUI) {
                [void](Show-GuiMessage -Message ("Credentials imported: $count entries$legacyNote") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Information')
            } else {
                Write-Host "  [OK] Credentials imported: $count entries" -ForegroundColor Green
                if ($legacyNote) { Write-Host ("  [!] " + $legacyNote.Trim()) -ForegroundColor Yellow }
            }
            
            Write-ActionLog -Message "Imported credentials (replace)" -Category 'BackupRestore' -Data @{ path = $ImportPath; count = $count }
        }
    }
    catch {
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("Failed to import credentials:`n$_`n`nNote: Credentials can only be imported on the same machine/user that created them.") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
        } else {
            Write-Host "Error: Failed to import credentials: $_" -ForegroundColor Red
            Write-Host "  [i] Note: DPAPI-encrypted files can only be restored on the same machine/user" -ForegroundColor Gray
        }
        Write-ActionLog -Message "Failed to import credentials: $_" -Level ERROR -Category 'BackupRestore' -Data @{ path = $ImportPath; error = ("$_") }
    }
}

# --- Read-Password (CLI, masked with asterisks) ---

function Read-Password {
    param (
        [string]$Prompt = "Password: "
    )
    Write-Host -NoNewline $Prompt
    $secureString = New-Object Security.SecureString
    while ($true) {
        $key = Read-CliKey
        if ($key.VirtualKeyCode -eq 13) {
            break
        }
        elseif ($key.VirtualKeyCode -eq 27) {
            Write-Host ''
            $secureString.Dispose()
            throw [System.OperationCanceledException]::new('Password entry cancelled with Escape')
        }
        elseif ($key.VirtualKeyCode -eq 8) {
            if ($secureString.Length -gt 0) {
                $secureString.RemoveAt($secureString.Length - 1)
                $cursorLeft = [System.Console]::CursorLeft
                if ($cursorLeft -gt ($Prompt.Length)) {
                    [System.Console]::SetCursorPosition($cursorLeft - 1, [System.Console]::CursorTop)
                    Write-Host -NoNewline ' '
                    [System.Console]::SetCursorPosition($cursorLeft - 1, [System.Console]::CursorTop)
                }
            }
        }
        elseif (-not [char]::IsControl($key.Character)) {
            $secureString.AppendChar($key.Character)
            Write-Host -NoNewline '*'
        }
    }
    Write-Host ""
    $secureString.MakeReadOnly()
    return $secureString
}

#endregion

#region Desktop Shortcut

function Get-DesktopShortcutPath {
    return (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Share Manager.lnk')
}

function Get-ShortcutScriptPath {
    <# .SYNOPSIS
        Returns the script path from shortcut arguments such as -File "C:\Tools\Share_Manager.ps1".
    #>
    param([string]$Arguments)
    if ($Arguments -match '-File\s+"([^"]+)"') { return $Matches[1] }
    if ($Arguments -match '-File\s+(\S+)') { return $Matches[1] }
    return $null
}

function Get-ShortcutHostPath {
    <# .SYNOPSIS
        Returns the PowerShell a shortcut runs: its target, or for conhost --headless the program
        named after --headless.
    #>
    param([string]$TargetPath, [string]$Arguments)
    if ((Split-Path -Leaf ([string]$TargetPath)) -ieq 'conhost.exe') {
        if ($Arguments -match '--headless\s+"([^"]+)"') { return $Matches[1] }
        if ($Arguments -match '--headless\s+(\S+)') { return $Matches[1] }
        return $null
    }
    return $TargetPath
}

function Test-HeadlessShortcutSupported {
    <# .SYNOPSIS
        conhost --headless starts a program without a console window. Windows 10 version 2004
        (build 19041) and later have it.
    #>
    return ((Get-WindowsBuildNumber) -ge 19041 -and (Test-Path -LiteralPath (Join-Path $env:SystemRoot 'System32\conhost.exe')))
}

function Get-DesktopShortcutStatus {
    <# .SYNOPSIS
        Describes the desktop shortcut. State is Missing, Current (opens this copy), Other (opens
        another copy that still exists), Broken (its script or PowerShell is gone) or Unreadable.
    #>
    param([string]$ShortcutPath = (Get-DesktopShortcutPath), [string]$ScriptPath = $script:ApplicationPath)
    $status = [PSCustomObject]@{ State = 'Missing'; Path = $ShortcutPath; TargetScript = $null; NoConsole = $false }
    if (-not (Test-Path -LiteralPath $ShortcutPath)) { return $status }
    try {
        $shell = New-Object -ComObject WScript.Shell
        $link = $shell.CreateShortcut($ShortcutPath)
        $status.TargetScript = Get-ShortcutScriptPath -Arguments $link.Arguments
        $hostPath = Get-ShortcutHostPath -TargetPath $link.TargetPath -Arguments $link.Arguments
        $status.NoConsole = $link.Arguments -match '(^|\s)-NoConsole(\s|$)'
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
        if (-not $status.TargetScript -or -not (Test-Path -LiteralPath $status.TargetScript) -or -not $hostPath -or -not (Test-Path -LiteralPath $hostPath)) {
            $status.State = 'Broken'
        } elseif ([string]::Equals([IO.Path]::GetFullPath($status.TargetScript), [IO.Path]::GetFullPath($ScriptPath), [StringComparison]::OrdinalIgnoreCase)) {
            $status.State = 'Current'
        } else {
            $status.State = 'Other'
        }
    } catch {
        Write-ActionLog -Message "Could not read desktop shortcut: $_" -Level DEBUG -Category 'Shortcut'
        $status.State = 'Unreadable'
    }
    return $status
}

function Get-DesktopShortcutView {
    <# .SYNOPSIS
        Text and action for the desktop shortcut setting, shared by the GUI and the CLI.
    #>
    param([Parameter(Mandatory = $true)]$Status)
    switch ($Status.State) {
        'Current' { return [PSCustomObject]@{ Text = 'On your desktop. It opens this copy of Share Manager.'; Action = 'Remove'; ButtonText = 'Remove' } }
        'Other' { return [PSCustomObject]@{ Text = "It opens another copy: $($Status.TargetScript)"; Action = 'Update'; ButtonText = 'Use this copy' } }
        'Broken' { return [PSCustomObject]@{ Text = "It points to a location that no longer exists: $($Status.TargetScript)"; Action = 'Update'; ButtonText = 'Update' } }
        'Unreadable' { return [PSCustomObject]@{ Text = 'A shortcut named Share Manager exists but could not be read.'; Action = 'Update'; ButtonText = 'Replace' } }
        default { return [PSCustomObject]@{ Text = 'Start Share Manager from your desktop.'; Action = 'Create'; ButtonText = 'Create' } }
    }
}

function Get-DesktopShortcutHostPath {
    <# .SYNOPSIS
        PowerShell 7.5+ when installed: it runs both interfaces, so switching to the Windows 11 style
        later needs no restart in another host. Otherwise Windows PowerShell, which every supported
        system has. If PowerShell 7 is removed, the shortcut shows as broken and can be updated.
    #>
    $pwsh = Get-PowerShell7Installation
    if ($pwsh -and [version]$pwsh.Version -ge (Get-FluentRequirement).PowerShell) { return $pwsh.Path }
    $windowsPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path -LiteralPath $windowsPowerShell) { return $windowsPowerShell }
    return (Get-PowerShellHostPath)
}

function Set-DesktopShortcut {
    <# .SYNOPSIS
        Creates or replaces the desktop shortcut so it opens this copy. Returns $true on success.
    #>
    param([string]$ShortcutPath = (Get-DesktopShortcutPath), [string]$ScriptPath = $script:ApplicationPath)
    try {
        $shell = New-Object -ComObject WScript.Shell
        $link = $shell.CreateShortcut($ShortcutPath)
        # No startup mode: the shortcut follows the Preferences setting.
        $arguments = '-NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $ScriptPath
        if (Test-HeadlessShortcutSupported) {
            # Without a console window, so no terminal shows before the GUI. The CLI opens its own.
            $link.TargetPath = Join-Path $env:SystemRoot 'System32\conhost.exe'
            $link.Arguments = '--headless "{0}" {1} -NoConsole' -f (Get-DesktopShortcutHostPath), $arguments
        } else {
            $link.TargetPath = Get-DesktopShortcutHostPath
            $link.Arguments = $arguments
        }
        $link.WorkingDirectory = Split-Path -Parent $ScriptPath
        $link.IconLocation = (Join-Path $env:SystemRoot 'System32\shell32.dll') + ',9'
        $link.Description = 'Share Manager - connect and manage network shares'
        $link.WindowStyle = 1
        $link.Save()
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
        Write-ActionLog -Message "Desktop shortcut saved: $ShortcutPath -> $ScriptPath" -Category 'Shortcut'
        return $true
    } catch {
        Write-ActionLog -Message "Could not save desktop shortcut: $_" -Level WARN -Category 'Shortcut'
        return $false
    }
}

function Remove-DesktopShortcut {
    param([string]$ShortcutPath = (Get-DesktopShortcutPath))
    try {
        if (Test-Path -LiteralPath $ShortcutPath) { Remove-Item -LiteralPath $ShortcutPath -Force -ErrorAction Stop }
        Write-ActionLog -Message "Desktop shortcut removed: $ShortcutPath" -Category 'Shortcut'
        return $true
    } catch {
        Write-ActionLog -Message "Could not remove desktop shortcut: $_" -Level WARN -Category 'Shortcut'
        return $false
    }
}

function Invoke-DesktopShortcutAction {
    <# .SYNOPSIS
        Runs Create, Update or Remove and returns a short message for the user.
    #>
    param([Parameter(Mandatory = $true)][ValidateSet('Create', 'Update', 'Remove')][string]$Action)
    if ($Action -eq 'Remove') {
        if (Remove-DesktopShortcut) { return 'Desktop shortcut removed.' }
        return 'The desktop shortcut could not be removed. See the log for details.'
    }
    if (Set-DesktopShortcut) {
        if ($Action -eq 'Update') { return 'Desktop shortcut updated. It now opens this copy.' }
        return 'Desktop shortcut created.'
    }
    return 'The desktop shortcut could not be saved. See the log for details.'
}

function Get-DesktopShortcutHint {
    <# .SYNOPSIS
        A startup hint when the desktop shortcut no longer works; otherwise $null.
    #>
    try {
        $status = Get-DesktopShortcutStatus
        if ($status.State -eq 'Broken') {
            return 'Your desktop shortcut points to an old location. Update it in Preferences.'
        }
        # Shortcuts from earlier versions showed a terminal window first: update them to start without one.
        if ($status.State -eq 'Current' -and -not $status.NoConsole -and (Test-HeadlessShortcutSupported)) {
            if (Set-DesktopShortcut) { Write-ActionLog -Message 'Desktop shortcut updated to start without a terminal window' -Category 'Shortcut' }
        }
    } catch { Write-ActionLog -Message "Desktop shortcut check failed: $_" -Level DEBUG -Category 'Shortcut' }
    return $null
}

#endregion

#region Network Checks and Mapping

function ConvertTo-UncPathInput {
    <# .SYNOPSIS
        Turns what people type or paste into \\server\share form. Repairs only what has one meaning:
        quotes, smb:// and file:// links, forward slashes, missing or extra backslashes and a trailing
        backslash. Path is the result; Suggestion is offered for a stray backtick before the server.
    #>
    param([string]$Path)
    $value = ([string]$Path).Trim()
    if ($value.Length -ge 2 -and (($value[0] -eq '"' -and $value[$value.Length - 1] -eq '"') -or
        ($value[0] -eq "'" -and $value[$value.Length - 1] -eq "'"))) {
        $value = $value.Substring(1, $value.Length - 2).Trim()
    }
    if ($value) {
        # smb://nas/share (macOS, Linux, NAS web pages) and file://nas/share (browsers).
        $value = $value -replace '^(?i)(smb|cifs|file):(?=[\\/])', ''
        $value = $value.Replace('/', '\')
        # Exactly two backslashes before the server, single ones between parts, none at the end.
        $value = '\\' + (($value.TrimStart('\') -replace '\\{2,}', '\').TrimEnd('\'))
        if ($value -eq '\\') { $value = '' }
    }
    $suggestion = $null
    # Only repair the accidental backtick/separator before the server, never path components.
    if ($value.StartsWith('\\`\')) { $suggestion = '\\' + $value.Substring(4) }
    [PSCustomObject]@{ Path = $value; Suggestion = $suggestion }
}

function Resolve-GuiUncPathInput {
    param([string]$Path)
    $inputPath = ConvertTo-UncPathInput -Path $Path
    if ($inputPath.Suggestion) {
        $answer = (Show-GuiMessage -Message ("There is a stray backtick and separator before the server name. Use this path instead?`n`n$($inputPath.Suggestion)") -Title ('Confirm Network Path') -Buttons 'YesNo' -Icon 'Question')
        if ($answer -ne [System.Windows.Forms.DialogResult]::Yes) { return $null }
        $inputPath.Path = $inputPath.Suggestion
    }
    $validation = Get-UncPathValidation -Path $inputPath.Path
    if (-not $validation.Valid -and $validation.Suggestion) {
        $answer = (Show-GuiMessage -Message ("$($validation.Message) Use this path instead?`n`n$($validation.Suggestion)") -Title ('Confirm Network Path') -Buttons 'YesNo' -Icon 'Question')
        if ($answer -eq [System.Windows.Forms.DialogResult]::Yes) { return $validation.Suggestion }
        return $null
    }
    if (-not $validation.Valid) {
        [void](Show-GuiMessage -Message ($validation.Message) -Title ('Invalid Network Path') -Buttons 'OK' -Icon 'Warning')
        return $null
    }
    return $inputPath.Path
}

function Test-ValidUncPath {
    <#
    .SYNOPSIS
        Validates UNC path format
    .DESCRIPTION
        Checks if path is a valid UNC format: \\server\share
        Server name must be at least 2 characters, share name at least 1 character
    #>
    param ([string]$Path)
    
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    
    # Valid UNC: \\servername\sharename with optional subfolders
    # Server: 2+ chars, Share: 1+ chars
    if ($Path -notmatch '^\\\\([^\\]{2,})\\[^\\]+(\\[^\\]+)*\\?$') { return $false }
    $server = $Matches[1]
    if ($server -match '[\s/:*?"<>|]') { return $false }
    if ($server.Contains('..')) { return $false }
    if ($server -match '^[0-9.]+$' -and $server.Contains('.')) {
        if ($server -notmatch '^(\d{1,3}\.){3}\d{1,3}$') { return $false }
        foreach ($octet in $server.Split('.')) {
            if ([int]$octet -gt 255) { return $false }
        }
    }
    return $true
}

function Resolve-ShareHostAddress {
    <# .SYNOPSIS
        The IP addresses of the server in a share path, or the address itself. Empty when the name is
        not found or the lookup takes too long.
    #>
    param([Parameter(Mandatory = $true)][string]$HostName, [int]$TimeoutMs = 5000)
    # Windows writes IPv6 addresses in paths as fe80--1.ipv6-literal.net (s before a scope number).
    $literal = if ($HostName -match '^(.+)\.ipv6-literal\.net$') { $Matches[1] -replace 's(?=\d+$)', '%' -replace '-', ':' } else { $HostName }
    $parsed = $null
    # TryParse also reads a plain number as an address, but a server can be named 123.
    if ($literal -match '^(\d{1,3}\.){3}\d{1,3}$|:' -and [System.Net.IPAddress]::TryParse($literal, [ref]$parsed)) { return $parsed }
    try {
        $lookup = [System.Net.Dns]::GetHostAddressesAsync($HostName)
        if ($lookup.Wait($TimeoutMs)) { return @($lookup.Result) }
        Write-ActionLog -Message "Name lookup took longer than $TimeoutMs ms: $HostName" -Level DEBUG -Category 'Network'
    } catch {
        Write-ActionLog -Message "Name lookup failed for ${HostName}: $($_.Exception.GetBaseException().Message)" -Level DEBUG -Category 'Network'
    }
}

function Test-ShareHostPort {
    <# .SYNOPSIS
        Whether one of the addresses accepts a connection on one of the ports. Tries all of them at
        the same time, so an address that does not answer does not hold up the others.
    #>
    param([Parameter(Mandatory = $true)][System.Net.IPAddress[]]$Address, [int[]]$Port = @(445, 139), [int]$TimeoutMs = 3000)
    $clients = New-Object System.Collections.Generic.List[System.Net.Sockets.TcpClient]
    $pending = New-Object System.Collections.Generic.List[System.Threading.Tasks.Task]
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        foreach ($ip in @($Address | Select-Object -First 8)) {
            foreach ($number in $Port) {
                try {
                    $client = New-Object System.Net.Sockets.TcpClient -ArgumentList $ip.AddressFamily
                    $clients.Add($client)
                    $pending.Add($client.ConnectAsync($ip, $number))
                } catch {
                    Write-ActionLog -Message "Port check could not start: $($_.Exception.Message)" -Level DEBUG -Category 'Network'
                }
            }
        }
        while ($pending.Count -gt 0) {
            $remaining = $TimeoutMs - [int]$timer.ElapsedMilliseconds
            if ($remaining -le 0) { return $false }
            $index = [System.Threading.Tasks.Task]::WaitAny($pending.ToArray(), $remaining)
            if ($index -lt 0) { return $false }
            if ($pending[$index].Status -eq [System.Threading.Tasks.TaskStatus]::RanToCompletion) { return $true }
            $pending.RemoveAt($index)
        }
        return $false
    } finally {
        foreach ($client in $clients) { $client.Close() }
    }
}

function Test-ShareFolder {
    <# .SYNOPSIS
        Whether Windows can open a share path, asked in a separate process that is stopped after the
        timeout. For paths that do not use Windows file sharing, such as WebDAV and Remote Desktop drives.
    #>
    param([Parameter(Mandatory = $true)][string]$SharePath, [int]$TimeoutSeconds = 3)
    $job = $null
    try {
        $job = Start-Job -ScriptBlock { param($Path) Test-Path -LiteralPath $Path } -ArgumentList $SharePath
        if (Wait-Job -Job $job -Timeout $TimeoutSeconds) { return [bool](Receive-Job -Job $job -ErrorAction SilentlyContinue) }
    } catch {
        Write-ActionLog -Message "Share folder check failed: $_" -Level DEBUG -Category 'Network'
    } finally {
        if ($job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
    }
    return $false
}

function Get-ShareHostState {
    <#
    .SYNOPSIS
        Whether the server of a share can be reached, and if not, why. Returns State, Reachable (a
        connection attempt makes sense) and Message (for the user; $null when online).
    .DESCRIPTION
        Online: the server accepts file sharing connections (TCP port 445, or 139 on old devices).
        NoFileSharing: the server answers a ping but not those ports. Windows can still have another
        way in, such as SMB over QUIC, so one attempt is worthwhile.
        Unreachable: nothing answers. NameNotFound: the server name has no address.
    #>
    param([string]$SharePath)
    $newState = { param($State, $Reachable, $Message) [PSCustomObject]@{ State = $State; Reachable = $Reachable; Message = $Message } }
    if (-not (Test-ValidUncPath -Path $SharePath) -or $SharePath -notmatch '^\\\\([^\\]+)\\') {
        return (& $newState 'InvalidPath' $false 'The share path is not valid. Use \\server\share.')
    }
    $shareHost = $Matches[1]
    $timeout = [Math]::Min(30, [Math]::Max(1, (Get-PreferenceValue -Name 'UncProbeTimeoutSeconds' -Default 3 -AsInteger)))

    # \\server@SSL\share is WebDAV, which uses web ports.
    $addresses = @(if (-not $shareHost.Contains('@')) { Resolve-ShareHostAddress -HostName $shareHost -TimeoutMs ([Math]::Max(5, $timeout) * 1000) })
    if ($addresses.Count -eq 0) {
        # Names such as \\tsclient (Remote Desktop) belong to Windows itself and have no address.
        if (Test-ShareFolder -SharePath $SharePath -TimeoutSeconds $timeout) { return (& $newState 'Online' $true $null) }
        if ($shareHost.Contains('@')) { return (& $newState 'Unreachable' $false 'The server does not answer. Check that it is on, and that you are on the right network or VPN.') }
        return (& $newState 'NameNotFound' $false 'The server name was not found. Check the spelling, and that you are on the right network or VPN.')
    }

    # The ping runs at the same time as the port check, and only explains a failure.
    $ping = New-Object System.Net.NetworkInformation.Ping
    try {
        $reply = $null
        # Windows PowerShell hands the reply to the window of this thread, if there is one, which cannot
        # take it while this function waits. Without a context the reply comes in on its own.
        $context = [System.Threading.SynchronizationContext]::Current
        [System.Threading.SynchronizationContext]::SetSynchronizationContext($null)
        try { $reply = $ping.SendPingAsync($addresses[0], $timeout * 1000) }
        catch { Write-ActionLog -Message "Ping could not start: $($_.Exception.Message)" -Level DEBUG -Category 'Network' }
        finally { [System.Threading.SynchronizationContext]::SetSynchronizationContext($context) }
        if (Test-ShareHostPort -Address $addresses -TimeoutMs ($timeout * 1000)) { return (& $newState 'Online' $true $null) }
        $answers = $false
        try { $answers = $reply -and $reply.Wait($timeout * 1000) -and $reply.Result.Status -eq [System.Net.NetworkInformation.IPStatus]::Success }
        catch { Write-ActionLog -Message "Ping failed: $($_.Exception.GetBaseException().Message)" -Level DEBUG -Category 'Network' }
    } finally { $ping.Dispose() }
    if ($answers) {
        return (& $newState 'NoFileSharing' $true 'The server is on, but does not accept file sharing connections (port 445). Check that file sharing is on and that no firewall blocks it.')
    }
    return (& $newState 'Unreachable' $false 'The server does not answer. Check that it is on, and that you are on the right network or VPN.')
}

function Test-DrivePath {
    param([string]$DriveLetter)

    return (Test-Path "$DriveLetter`:")
}

function Invoke-NetUseDelete {
    param([string]$DriveLetter)

    $output = cmd /c "net use `"${DriveLetter}:`" /delete /y" 2>&1
    return [PSCustomObject]@{
        Output = ($output | Out-String)
        ExitCode = $LASTEXITCODE
    }
}

function Invoke-NetUseQuery {
    param([string]$DriveLetter)

    return (net use "$DriveLetter`:" 2>&1 | Out-String)
}

function Get-NativeNetworkSource {
    <# .SYNOPSIS
        C# for mapping drives and saving Windows credentials through the Windows API. Programs such as
        net use and cmdkey take the password as a command-line argument, which other programs of the
        same user (and process auditing) can read; these calls keep it in memory. The AutoMap logon
        script embeds the same source.
    #>
    return @"
using System;
using System.Runtime.InteropServices;
public static class ShareManagerNetwork {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private class NetResource {
        public int Scope; public int Type; public int DisplayType; public int Usage;
        public string LocalName; public string RemoteName; public string Comment; public string Provider;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct Credential {
        public int Flags; public int Type; public string TargetName; public string Comment;
        public int LastWrittenLow; public int LastWrittenHigh; public int CredentialBlobSize; public IntPtr CredentialBlob;
        public int Persist; public int AttributeCount; public IntPtr Attributes;
        public string TargetAlias; public string UserName;
    }
    [DllImport("mpr.dll", CharSet = CharSet.Unicode)]
    private static extern int WNetAddConnection2W(NetResource resource, string password, string userName, int flags);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredWriteW(ref Credential credential, int flags);

    // Maps a disk resource. Empty user name and password use the signed-in identity.
    // remember: CONNECT_UPDATE_PROFILE, so Windows restores the drive at logon.
    public static int AddConnection(string localName, string remoteName, string userName, string password, bool remember) {
        NetResource resource = new NetResource();
        resource.Type = 1;
        resource.LocalName = localName;
        resource.RemoteName = remoteName;
        return WNetAddConnection2W(resource,
            String.IsNullOrEmpty(password) ? null : password,
            String.IsNullOrEmpty(userName) ? null : userName,
            remember ? 1 : 0);
    }

    // Saves a domain password credential with enterprise persistence, as cmdkey /add does.
    public static int WriteDomainCredential(string target, string userName, string password) {
        IntPtr blob = Marshal.StringToCoTaskMemUni(password);
        try {
            Credential credential = new Credential();
            credential.Type = 2;
            credential.TargetName = target;
            credential.UserName = userName;
            credential.CredentialBlob = blob;
            credential.CredentialBlobSize = password.Length * 2;
            credential.Persist = 3;
            return CredWriteW(ref credential, 0) ? 0 : Marshal.GetLastWin32Error();
        } finally {
            Marshal.ZeroFreeCoTaskMemUnicode(blob);
        }
    }
}
"@
}

function Invoke-NativeDriveMapping {
    <# .SYNOPSIS
        Maps a drive through the Windows API, so the password is not on a command line. Mapping jobs
        run it in their own process, so it loads the API itself from -Source.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingUsernameAndPasswordParams', '',
        Justification='Internal mapping boundary; the password goes to the Windows API in memory.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '',
        Justification='Internal mapping boundary; the password goes to the Windows API in memory.')]
    param([string]$Drive, [string]$Share, [string]$Username, [string]$Password, [bool]$Remember, [string]$Source)
    try {
        if (-not ('ShareManagerNetwork' -as [type])) { Add-Type -TypeDefinition $Source -ErrorAction Stop }
    } catch {
        # Locked-down PowerShell (Constrained Language Mode, application control) cannot load the API.
        # Map with net use as before, so drives still connect there.
        $arguments = @($Drive, $Share)
        if ($Password) { $arguments += @("/USER:$Username", $Password) }
        $arguments += $(if ($Remember) { '/PERSISTENT:YES' } else { '/PERSISTENT:NO' })
        $netOutput = & net.exe use @arguments 2>&1
        return [PSCustomObject]@{ Output = ($netOutput | Out-String); ExitCode = $LASTEXITCODE; Fallback = $true }
    }
    $code = [ShareManagerNetwork]::AddConnection($Drive, $Share, $Username, $Password, $Remember)
    # The same wording as net use, so error classification keeps working.
    $output = if ($code -eq 0) { 'The command completed successfully.' } else { "System error $code has occurred. $((New-Object System.ComponentModel.Win32Exception($code)).Message)" }
    return [PSCustomObject]@{ Output = $output; ExitCode = $code }
}

function Invoke-NetUseWithCredential {
    <# .SYNOPSIS
        Maps a drive with explicit credentials in a separate process, so a hanging server cannot block
        Share Manager past the timeout.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingUsernameAndPasswordParams', '',
        Justification='Internal mapping boundary requires separate string arguments for explicit native credentials.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '',
        Justification='The password crosses into the mapping process as a job argument, not a command line.')]
    param(
        [string]$DriveLetter,
        [string]$SharePath,
        [string]$Username,
        [string]$Password,
        [string]$PersistentFlag,
        [int]$TimeoutSeconds
    )

    $job = $null
    try {
        # The job receives the mapping function as text: it runs in another process.
        $job = Start-Job -ScriptBlock {
            param($mapText, $source, $drive, $share, $username, $password, $remember)
            $map = [scriptblock]::Create($mapText)
            & $map -Drive "$drive`:" -Share $share -Username $username -Password $password -Remember $remember -Source $source
        } -ArgumentList (Get-Command Invoke-NativeDriveMapping).ScriptBlock.ToString(), (Get-NativeNetworkSource), $DriveLetter, $SharePath, $Username, $Password, ($PersistentFlag -eq '/PERSISTENT:YES')

        $completed = Wait-Job -Job $job -Timeout $TimeoutSeconds
        if ($completed) {
            $jobResult = Receive-Job -Job $job -ErrorAction SilentlyContinue
            if ($jobResult) {
                return [PSCustomObject]@{
                    Output = $jobResult.Output
                    ExitCode = [int]$jobResult.ExitCode
                }
            }
        }

        return [PSCustomObject]@{
            Output = "net use timed out after ${TimeoutSeconds}s"
            ExitCode = 1460
        }
    }
    catch {
        return [PSCustomObject]@{
            Output = "net use failed: $_"
            ExitCode = 1
        }
    }
    finally {
        if ($job) {
            try { Stop-Job -Job $job -ErrorAction Stop | Out-Null } catch { }
            try { Remove-Job -Job $job -Force | Out-Null } catch { }
        }
    }
}

function Invoke-CmdKeyDelete {
    param([string]$Target)

    cmdkey /delete:$Target 2>&1 | Out-Null
    return $LASTEXITCODE
}

function Save-WindowsCredential {
    <# .SYNOPSIS
        Saves a server password in Windows Credential Manager, as cmdkey /add does, without putting
        the password on a command line. Returns ExitCode (0 or the Windows error) and Output.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingUsernameAndPasswordParams', '',
        Justification='Internal credential boundary; the password goes to the Windows API in memory.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '',
        Justification='Internal credential boundary; the password goes to the Windows API in memory.')]
    param(
        [string]$Target,
        [string]$Username,
        [string]$Password
    )

    try {
        if (-not ('ShareManagerNetwork' -as [type])) { Add-Type -TypeDefinition (Get-NativeNetworkSource) }
        $code = [ShareManagerNetwork]::WriteDomainCredential($Target, $Username, $Password)
        $output = if ($code -eq 0) { 'Credential saved.' } else { (New-Object System.ComponentModel.Win32Exception($code)).Message }
        return [PSCustomObject]@{ Output = $output; ExitCode = $code }
    } catch {
        return [PSCustomObject]@{ Output = "Credential could not be saved: $($_.Exception.Message)"; ExitCode = 1 }
    }
}

function Get-CredentialTargetsForSharePath {
    <# .SYNOPSIS
        The Credential Manager target for a share: the bare server name, which Windows uses when it
        reconnects the drive. Windows rejects "\\server" as a target (error 87).
    #>
    param([string]$SharePath)

    if ($SharePath -match '^\\\\([^\\]+)') {
        return @($Matches[1])
    }
    return @($SharePath)
}

function Get-MappingFailure {
    <# .SYNOPSIS
        What a failed mapping means, from the Windows error code (or the code in net use output):
        ErrorType, a message for the user, and whether another attempt can help. A wrong password is
        not tried again: repeated failed sign-ins can lock the account.
    #>
    param([int]$ExitCode, [string]$Output)
    $code = $ExitCode
    if ($Output -match '(?:System error|error)\s+(\d+)') { $code = [int]$Matches[1] }
    switch ($code) {
        { $_ -in @(86, 1326) } { return [PSCustomObject]@{ ErrorType = 'Authentication'; Retry = $false; Message = 'Authentication failed. Verify username and password are correct.' } }
        { $_ -in @(1330, 1331, 1793, 1907, 1909) } {
            $reason = switch ($code) {
                1330 { 'its password has expired' }
                1331 { 'the account is disabled' }
                1793 { 'the account has expired' }
                1907 { 'its password must be changed first' }
                1909 { 'the account is locked out' }
            }
            return [PSCustomObject]@{ ErrorType = 'AccountProblem'; Retry = $false; Message = "The server refused this account: $reason. Check the account on the server, then try again." }
        }
        5 { return [PSCustomObject]@{ ErrorType = 'AccessDenied'; Retry = $false; Message = 'Access denied. This account has no permission for the share.' } }
        53 { return [PSCustomObject]@{ ErrorType = 'PathNotFound'; Retry = $true; Message = 'Network path not found. Verify the share path is correct and accessible.' } }
        67 { return [PSCustomObject]@{ ErrorType = 'InvalidPath'; Retry = $false; Message = 'The share was not found on the server. Check the share name in the path.' } }
        1219 { return [PSCustomObject]@{ ErrorType = 'MultipleConnections'; Retry = $false; Message = 'Multiple connections to server not allowed with different credentials. Disconnect other shares from this server first.' } }
        { $_ -in @(85, 1202) } { return [PSCustomObject]@{ ErrorType = 'DriveInUse'; Retry = $false; Message = 'Drive letter already in use by another resource.' } }
        { $_ -in @(121, 1203, 1231, 1460) } { return [PSCustomObject]@{ ErrorType = 'NetworkTimeout'; Retry = $true; Message = 'Network timeout or server busy. Verify server is online and try again.' } }
    }
    if ($Output -match 'Logon failure|password is not correct') { return [PSCustomObject]@{ ErrorType = 'Authentication'; Retry = $false; Message = 'Authentication failed. Verify username and password are correct.' } }
    if ($Output -match 'timed out') { return [PSCustomObject]@{ ErrorType = 'NetworkTimeout'; Retry = $true; Message = 'Network timeout or server busy. Verify server is online and try again.' } }
    return [PSCustomObject]@{ ErrorType = 'Unknown'; Retry = $true; Message = $null }
}

function Connect-NetworkShare {
    param (
        [string]$SharePath,
        [string]$DriveLetter,
        [System.Management.Automation.PSCredential]$Credential,
        [switch]$Silent,
        [switch]$ReturnStatus
    )

    # Get preferences using helper functions
    $persistent = Get-PreferenceValue -Name "PersistentMapping" -Default $false -AsBoolean
    $autoUnmap = Get-PreferenceValue -Name "UnmapOldMapping" -Default $false -AsBoolean
    $persistentFlag = if ($persistent) { "/PERSISTENT:YES" } else { "/PERSISTENT:NO" }

    if (Test-DrivePath -DriveLetter $DriveLetter) {
        # Auto-unmap if preference is set
        if ($autoUnmap) {
            try {
                Invoke-NetUseDelete -DriveLetter $DriveLetter | Out-Null
                if (-not $Silent -and -not $UseGUI) {
                    Write-Host "  Unmapped existing drive $DriveLetter" -ForegroundColor Gray
                }
            } catch {
                Write-ActionLog -Message "Auto-unmap failed for drive ${DriveLetter}: $($_)" -Level 'WARN' -Category 'Mapping' -OncePerSeconds 60
            }
        } else {
            if ($UseGUI -and -not $Silent) {
                [void](Show-GuiMessage -Message ("Drive $DriveLetter is already in use.") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Warning')
            }
            elseif (-not $UseGUI) {
                Write-Host "Drive $DriveLetter is already mapped. Unmap it first." -ForegroundColor Yellow
            }
            if ($ReturnStatus) {
                return @{ Success = $false; ErrorType = "DriveInUse"; ErrorMessage = "Drive already mapped" }
            }
            return
        }
    }

    $hostState = Get-ShareHostState -SharePath $SharePath
    if (-not $hostState.Reachable) {
        if ($UseGUI -and -not $Silent) {
            [void](Show-GuiMessage -Message $hostState.Message -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Warning')
        }
        elseif (-not $UseGUI) {
            Write-Host $hostState.Message -ForegroundColor Yellow
        }
        Write-ActionLog -Message "Skipped mapping $DriveLetter -> $SharePath ($($hostState.State))" -Level DEBUG
        if ($ReturnStatus) {
            return @{ Success = $false; ErrorType = $hostState.State; ErrorMessage = $hostState.Message }
        }
        return
    }

    $target = $null
    $plainPassword = $null
    try {
        $user = $Credential.UserName
        $bstrPtr = [IntPtr]::Zero

        try {
            # Securely extract password for mapping command.
            $bstrPtr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Credential.Password)
            $plainPassword = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstrPtr)
        }
        finally {
            # CRITICAL: Always zero and free the BSTR to prevent password leaks.
            if ($bstrPtr -ne [IntPtr]::Zero) {
                [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstrPtr)
            }
        }

        if ($persistent) {
            $credentialTargets = @(Get-CredentialTargetsForSharePath -SharePath $SharePath)

            foreach ($target in $credentialTargets) {
                # Matching usernames do not establish that the stored password is current.
                $cmdkeyResult = Save-WindowsCredential -Target $target -Username $user -Password $plainPassword
                if ($cmdkeyResult.ExitCode -ne 0) {
                    Write-ActionLog -Message "Credential Manager update failed (exit code: $($cmdkeyResult.ExitCode)); continuing with supplied mapping credentials" -Level WARN -Category 'Credentials'
                }
            }
        }
        
        $netUseTimeout = Get-PreferenceValue -Name "NetUseTimeoutSeconds" -Default 15 -AsInteger
        if ($netUseTimeout -lt 5) { $netUseTimeout = 5 }
        if ($netUseTimeout -gt 120) { $netUseTimeout = 120 }

        # Enhanced retry logic with exponential backoff
        # A server without file sharing gets one attempt: Windows may know another way in.
        $maxAttempts = if ($hostState.State -eq 'NoFileSharing') { 1 } else { $script:MAX_CONNECTION_RETRIES }
        $mapped = $false
        $lastError = $null
        
        for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
            if ($attempt -gt 1) {
                $backoff = [math]::Pow($script:CONNECTION_RETRY_BACKOFF_BASE, $attempt - 1)  # 2s, 4s, 8s
                Write-ActionLog -Message "Retry attempt $attempt/$maxAttempts after ${backoff}s delay" -Level DEBUG -Category 'Mapping'
                Start-Sleep -Seconds $backoff
            }
            
            $netResult = $null
            $netExitCode = 1

            $netUseResult = Invoke-NetUseWithCredential `
                -DriveLetter $DriveLetter `
                -SharePath $SharePath `
                -Username $user `
                -Password $plainPassword `
                -PersistentFlag $persistentFlag `
                -TimeoutSeconds $netUseTimeout
            $netResult = $netUseResult.Output
            $netExitCode = [int]$netUseResult.ExitCode

            if ($netExitCode -eq 0) {
                $mapped = $true
                break
            } else {
                $lastError = $netResult | Out-String
                $failure = Get-MappingFailure -ExitCode $netExitCode -Output $lastError
                $errorType = $failure.ErrorType

                Write-ActionLog -Message "Mapping attempt $attempt failed: $errorType" -Level WARN -Category 'Mapping' -Data @{ 
                    attempt = $attempt
                    errorType = $errorType
                    exitCode = $netExitCode
                }
                # Another attempt cannot fix these, and failed sign-ins can lock the account.
                if (-not $failure.Retry) { break }
            }
        }

        if ($mapped) {
            # Verify connection by checking net use output matches expected share path
            $verified = $false
            try {
                $netUseOutput = Invoke-NetUseQuery -DriveLetter $DriveLetter
                if ($netUseOutput -match "Remote name\s+(.+)") {
                    $remotePath = $Matches[1].Trim()
                    if ($remotePath -eq $SharePath) {
                        $verified = $true
                        Write-ActionLog -Message "Connection verified: $DriveLetter -> $SharePath" -Level DEBUG -Category 'Mapping'
                    } else {
                        Write-ActionLog -Message "Connection mismatch: Expected $SharePath, got $remotePath" -Level WARN -Category 'Mapping'
                    }
                }
            } catch {
                Write-ActionLog -Message "Connection verification failed: $_" -Level WARN -Category 'Mapping'
            }
            
            # Update connection statistics
            try {
                $config = Get-CachedConfig -Force
                $shareObj = $config.Shares | Where-Object { $_.DriveLetter -eq $DriveLetter }
                if ($shareObj) {
                    # Increment connection count
                    if (-not $shareObj.PSObject.Properties['ConnectionCount']) {
                        $shareObj | Add-Member -MemberType NoteProperty -Name ConnectionCount -Value 1
                    } else {
                        $shareObj.ConnectionCount++
                    }
                    
                    # Clear last error
                    if ($shareObj.PSObject.Properties['LastError']) {
                        $shareObj.LastError = $null
                    }
                    
                    Save-AllShares -Config $config | Out-Null
                    
                    # Record to history
                    Add-ConnectionHistory -ShareId $shareObj.Id -ShareName $shareObj.Name -Action "Connect" -Result "Success"
                }
            } catch {
                Write-ActionLog -Message "Failed to update connection stats: $_" -Level DEBUG -Category 'Mapping'
            }
            
            # Sync drive label
            try {
                $syncLabel = Get-PreferenceValue -Name "SyncShareNameToDriveLabel" -Default $true -AsBoolean
                if ($syncLabel) {
                    $cfg = Get-CachedConfig
                    $shareObj = $null
                    if ($cfg -and $cfg.Shares) {
                        $shareObj = $cfg.Shares | Where-Object { $_.DriveLetter -eq $DriveLetter }
                    }
                    $label = if ($shareObj -and $shareObj.Name) { $shareObj.Name } else { $null }
                    if ($label) {
                        Set-MappedDriveLabel -DriveLetter $DriveLetter -SharePath $SharePath -Label $label
                    }
                }
            } catch {
                Write-ActionLog -Message "Failed to sync drive label for $DriveLetter - $_" -Level WARN -Category 'Mapping'
            }

            Write-ActionLog -Message "Mapped $DriveLetter to $SharePath" -Level INFO -Category 'Mapping'
            
            if ($ReturnStatus) {
                return @{ Success = $true; ErrorType = $null; Verified = $verified }
            }
        }
        else {
            # Classify final error for user message
            if ($hostState.State -eq 'NoFileSharing' -and $failure.Retry) {
                # Windows only reports a missing path or a timeout; the server check knows why.
                $failure = [PSCustomObject]@{ ErrorType = $hostState.State; Retry = $true; Message = $hostState.Message }
            }
            $errorType = $failure.ErrorType
            $errorMsg = if ($failure.Message) { $failure.Message } else { "Connection failed after $([Math]::Min($attempt, $maxAttempts)) attempts. Check path and credentials." }

            if ($UseGUI -and -not $Silent) {
                [void](Show-GuiMessage -Message ($errorMsg) -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
            }
            elseif (-not $UseGUI -and -not $Silent) {
                Write-Host "Failed to map drive: $errorMsg" -ForegroundColor Red
            }
            Write-ActionLog -Message "Failed mapping $DriveLetter -> $SharePath after $([Math]::Min($attempt, $maxAttempts)) attempt(s)" -Level ERROR -Category 'Mapping' -Data @{ 
                drive = $DriveLetter
                share = $SharePath
                attempts = [Math]::Min($attempt, $maxAttempts)
                lastError = $lastError
                netUseOutput = $lastError
            }
            
            # Record failure in share metadata
            try {
                $config = Get-CachedConfig -Force
                $shareObj = $config.Shares | Where-Object { $_.DriveLetter -eq $DriveLetter }
                if ($shareObj) {
                    if (-not $shareObj.PSObject.Properties['LastError']) {
                        $shareObj | Add-Member -MemberType NoteProperty -Name LastError -Value $errorMsg
                    } else {
                        $shareObj.LastError = $errorMsg
                    }
                    Save-AllShares -Config $config | Out-Null
                    
                    # Record to history
                    Add-ConnectionHistory -ShareId $shareObj.Id -ShareName $shareObj.Name -Action "Connect" -Result "Failed" -ErrorMessage $errorMsg
                }
            } catch {
                Write-ActionLog -Message "Failed to update error status: $_" -Level DEBUG -Category 'Mapping'
            }
            
            if ($ReturnStatus) {
                return @{ Success = $false; ErrorType = $errorType; ErrorMessage = $errorMsg }
            }
        }
    }
    catch {
        if ($UseGUI -and -not $Silent) {
            [void](Show-GuiMessage -Message ("Error during mapping:`n$_") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
        }
        elseif (-not $UseGUI -and -not $Silent) {
            Write-Host "Error during mapping: $_" -ForegroundColor Red
        }
        Write-ActionLog -Message "Error during mapping: $_" -Level ERROR -Category 'Mapping' -Data @{ error = ("$_") }
        
        if ($ReturnStatus) {
            return @{ Success = $false; ErrorType = "Exception"; ErrorMessage = "$_" }
        }
    }
    finally {
        $plainPassword = $null
    }
}

function Disconnect-NetworkShare {
    param (
        [string]$DriveLetter,
        [switch]$Silent,
        [switch]$ReturnStatus
    )
    try {
        # Get preferences using helper function
        $persistent = Get-PreferenceValue -Name "PersistentMapping" -Default $false -AsBoolean
        $sharePath = $null
        
        # Try to get sharePath from multi-config
        $multiCfg = Get-CachedConfig
        if ($multiCfg) {
            $share = $multiCfg.Shares | Where-Object { $_.DriveLetter -eq $DriveLetter }
            if ($share) {
                $sharePath = $share.SharePath
            }
        } else {
            # Fallback to legacy config
            $cfg = Import-ShareConfig
            if ($cfg) {
                $persistent = [bool]$cfg.Preferences.PersistentMapping
                $sharePath = $cfg.SharePath
            }
        }
        $netUseResult = Invoke-NetUseDelete -DriveLetter $DriveLetter
        $netUseExitCode = if ($netUseResult.PSObject.Properties['ExitCode']) { [int]$netUseResult.ExitCode } else { [int]$netUseResult }
        $netUseOutput = if ($netUseResult.PSObject.Properties['Output']) { [string]$netUseResult.Output } else { "" }

        if ($netUseExitCode -eq 0) {
            # If persistent, remove the server's credential from Credential Manager, unless another
            # share on the same server still needs it to reconnect at logon.
            if ($persistent -and $sharePath) {
                foreach ($target in @(Get-CredentialTargetsForSharePath -SharePath $sharePath)) {
                    $sharedWith = @($multiCfg.Shares | Where-Object {
                        $_.DriveLetter -ne $DriveLetter -and $_.SharePath -and
                        @(Get-CredentialTargetsForSharePath -SharePath $_.SharePath) -contains $target
                    })
                    if ($sharedWith.Count -gt 0) {
                        Write-ActionLog -Message "Kept the server credential: $($sharedWith.Count) other share(s) use the same server" -Level DEBUG -Category 'Credentials'
                        continue
                    }
                    Invoke-CmdKeyDelete -Target $target | Out-Null
                }
            }
            # Regenerate or remove logon script based on current preference
            if ($persistent) { Install-LogonScript -Silent:$Silent } else { Remove-LogonScript -Silent:$Silent }
            if ($UseGUI -and -not $Silent) {
                [void](Show-GuiMessage -Message ("Drive $DriveLetter unmapped.") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Information')
            }
            elseif (-not $UseGUI -and -not $Silent) {
                Write-Host "Drive $DriveLetter unmapped." -ForegroundColor Green
            }
            Write-ActionLog -Message "Unmapped $DriveLetter" -Category 'Mapping'
            if ($ReturnStatus) {
                return @{ Success = $true; ErrorType = $null; ErrorMessage = $null }
            }
        }
        elseif (-not (Test-ShareConnection -DriveLetter $DriveLetter)) {
            if ($UseGUI -and -not $Silent) {
                [void](Show-GuiMessage -Message ("Drive $DriveLetter not mapped.") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Information')
            }
            elseif (-not $UseGUI -and -not $Silent) {
                Write-Host "Drive $DriveLetter not mapped." -ForegroundColor Yellow
            }
            if ($ReturnStatus) {
                return @{ Success = $false; ErrorType = "NotMapped"; ErrorMessage = "Drive not mapped" }
            }
        }
        else {
            if ($UseGUI -and -not $Silent) {
                [void](Show-GuiMessage -Message ("Failed to unmap drive.") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
            }
            elseif (-not $UseGUI -and -not $Silent) {
                Write-Host "Failed to unmap drive." -ForegroundColor Red
            }
            Write-ActionLog -Message "Failed unmapping $DriveLetter" -Level ERROR -Category 'Mapping' -Data @{ exitCode = $netUseExitCode; output = $netUseOutput }
            if ($ReturnStatus) {
                return @{ Success = $false; ErrorType = "NetUseFailed"; ErrorMessage = "net use delete failed with exit code $netUseExitCode"; Output = $netUseOutput }
            }
        }
    }
    catch {
        if ($UseGUI -and -not $Silent) {
            [void](Show-GuiMessage -Message ("Error during unmapping:`n$_") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
        }
        elseif (-not $UseGUI -and -not $Silent) {
            Write-Host "Error during unmapping: $_" -ForegroundColor Red
        }
        Write-ActionLog -Message "Error during unmapping: $_" -Level ERROR -Category 'Mapping' -Data @{ error = ("$_") }
        if ($ReturnStatus) {
            return @{ Success = $false; ErrorType = "Exception"; ErrorMessage = "$_" }
        }
    }
}

function Set-MappedDriveLabel {
    <#
    .SYNOPSIS
        Sets the Explorer display label for a mapped network drive.
    .DESCRIPTION
        Updates HKCU MountPoints2 registry keys so that the mapped drive (and its
        underlying UNC path) display a friendly name matching the Share Name.
        Safe, user-scope only. Errors are logged as WARN and do not interrupt flow.
    .PARAMETER DriveLetter
        The drive letter (single character) without colon, e.g., 'Z'
    .PARAMETER SharePath
        The UNC path, e.g., \\server\share
    .PARAMETER Label
        The desired display label (typically the Share Name)
    #>
    param(
        [Parameter(Mandatory)][ValidatePattern('^[A-Za-z]$')][string]$DriveLetter,
        [Parameter()][string]$SharePath,
        [Parameter(Mandatory)][string]$Label
    )
    try {
        if ([string]::IsNullOrWhiteSpace($Label)) { return }
        $baseKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2'

        # Set label on UNC mount key if possible
        $uncKeyName = $null
        if ($SharePath -and $SharePath -match '^\\\\([^\\]+)\\([^\\]+)') {
            $server = $Matches[1]; $share = $Matches[2]
            $uncKeyName = "##$server#$share"
        }
        if ($uncKeyName) {
            $uncKey = Join-Path $baseKey $uncKeyName
            if (-not (Test-Path $uncKey)) { New-Item -Path $uncKey -Force | Out-Null }
            New-ItemProperty -Path $uncKey -Name '_LabelFromReg' -Value $Label -PropertyType String -Force | Out-Null
        }

        # Also set per-letter key to improve reliability
        $dl = $DriveLetter.ToUpper()
        $driveKey = Join-Path $baseKey $dl
        if (-not (Test-Path $driveKey)) { New-Item -Path $driveKey -Force | Out-Null }
        New-ItemProperty -Path $driveKey -Name '_LabelFromReg' -Value $Label -PropertyType String -Force | Out-Null

        Write-ActionLog -Message "Set Explorer label for drive $dl to '$Label'" -Level DEBUG -Category 'Mapping'
    } catch {
        Write-ActionLog -Message "Failed to set Explorer label for drive $DriveLetter - $_" -Level WARN -Category 'Mapping'
    }
}

function Invoke-LogFileOpen {
    param(
        [ValidateSet('text','events','folder')] [string]$Target = 'text',
        [switch]$Prompt
    )

    # If CLI and no explicit target, offer a quick choice
    if (-not $UseGUI -and ($Prompt -or -not $PSBoundParameters.ContainsKey('Target'))) {
        Write-Host "Open which log?" -ForegroundColor Cyan
        Write-Host "  1) Human-readable log (Share_Manager.log)" -ForegroundColor Gray
        Write-Host "  2) Structured events (Share_Manager.events.jsonl)" -ForegroundColor Gray
        Write-Host "  3) Logs folder" -ForegroundColor Gray
        $sel = Read-CliPrompt "Choose (1-3) [1]"
        if ([string]::IsNullOrWhiteSpace($sel)) { $Target = 'text' }
        elseif ($sel -eq '2') { $Target = 'events' }
        elseif ($sel -eq '3') { $Target = 'folder' }
        else { $Target = 'text' }
    }

    if ($Target -eq 'folder') {
        try {
            if (-not (Test-Path $baseFolder)) { New-Item -Path $baseFolder -ItemType Directory -Force | Out-Null }
            Start-Process -FilePath $baseFolder -ErrorAction Stop
            Write-ActionLog -Message "Opened logs folder" -Level DEBUG -Category 'Log'
        } catch {
            if ($UseGUI) {
                [void](Show-GuiMessage -Message ("Unable to open logs folder:`n$_") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
            } else {
                Write-Host "Unable to open logs folder: $_" -ForegroundColor Red
            }
            Write-ActionLog -Message "Failed to open logs folder: $_" -Level ERROR -Category 'Log' -Data @{ error = ("$_") }
        }
        return
    }

    $pathToOpen = if ($Target -eq 'events') { $eventsPath } else { $logPath }

    if (-not (Test-Path $pathToOpen)) {
        try {
            New-Item -Path $pathToOpen -ItemType File -Force | Out-Null
        }
        catch {
            if ($UseGUI) {
                [void](Show-GuiMessage -Message ("Failed to create log file:`n$_") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
            }
            else {
                Write-Host "Failed to create log file: $_" -ForegroundColor Red
            }
            return
        }
    }
    try {
        Start-Process -FilePath $pathToOpen -ErrorAction Stop
        $what = (Split-Path $pathToOpen -Leaf)
        Write-ActionLog -Message "Opened log file: $what" -Level DEBUG -Category 'Log'
    }
    catch {
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("Unable to open log file:`n$_") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
        }
        else {
            Write-Host "Unable to open log file: $_" -ForegroundColor Red
        }
        Write-ActionLog -Message "Failed to open log file: $_" -Level ERROR -Category 'Log' -Data @{ error = ("$_") }
    }
}

function Get-LogEvents {
    <#
    .SYNOPSIS
        Query and filter JSONL structured log events.
    .DESCRIPTION
        Reads Share_Manager.events.jsonl and filters events by category, level, time range, or session.
        Returns PowerShell objects for further processing or formatted display.
    .PARAMETER Category
        Filter by category (Config, Credentials, BackupRestore, Migration, Mapping, Log, Startup, AutoMap).
    .PARAMETER Level
        Filter by severity level (DEBUG, INFO, WARN, ERROR).
    .PARAMETER Last
        Return only the last N events (after other filters applied).
    .PARAMETER Since
        Return events since this DateTime.
    .PARAMETER SessionId
        Filter by specific session ID (GUID).
    .PARAMETER Format
        Display format: 'Table' (default), 'List', or 'Raw' (JSON objects).
    .EXAMPLE
        Get-LogEvents -Category Mapping -Level ERROR -Last 10
        Get-LogEvents -Since (Get-Date).AddHours(-1) -Format List
    #>
    param(
        [string]$Category,
        [ValidateSet('DEBUG','INFO','WARN','ERROR')] [string]$Level,
        [int]$Last,
        [DateTime]$Since,
        [string]$SessionId,
        [ValidateSet('Table','List','Raw')] [string]$Format = 'Table'
    )

    if (-not (Test-Path $eventsPath)) {
        Write-Host "No events log found at: $eventsPath" -ForegroundColor Yellow
        return
    }

    try {
        $events = Get-Content -Path $eventsPath -Encoding UTF8 | ForEach-Object {
            try { $_ | ConvertFrom-Json } catch { $null }
        } | Where-Object { $_ -ne $null }

        if ($Category) {
            $events = $events | Where-Object { $_.category -eq $Category }
        }
        if ($Level) {
            $events = $events | Where-Object { $_.level -eq $Level }
        }
        if ($SessionId) {
            $events = $events | Where-Object { $_.sessionId -eq $SessionId }
        }
        if ($Since) {
            $events = $events | Where-Object { 
                try { [DateTime]::Parse($_.ts) -ge $Since } catch { $false }
            }
        }
        if ($Last -gt 0) {
            $events = $events | Select-Object -Last $Last
        }

        if ($events.Count -eq 0) {
            Write-Host "No events matched the filters." -ForegroundColor Yellow
            return
        }

        switch ($Format) {
            'Raw' { 
                return $events 
            }
            'List' {
                $events | Format-List ts, level, category, msg, sessionId, data
            }
            'Table' {
                $events | Select-Object @{N='Time';E={$_.ts}}, level, category, @{N='Message';E={$_.msg}} | Format-Table -AutoSize
            }
        }
    }
    catch {
        Write-Host "Error reading events log: $_" -ForegroundColor Red
        Write-ActionLog -Message "Failed to query log events: $_" -Level ERROR -Category 'Log' -Data @{ error = ("$_") }
    }
}

#endregion

#region First-Run Setup

function Test-FirstRunNeeded {
    param($Config)
    if (-not $Config) { return $true }
    if ($Config.PSObject.Properties['SetupCompleted']) {
        return -not (ConvertTo-SafeBoolean -Value $Config.SetupCompleted -Default $false)
    }
    if ($null -eq $Config.Shares) { return $true }
    return @($Config.Shares).Count -eq 0
}

function Start-FirstRunSetup {
    $config = Get-CachedConfig -Force
    if (-not $config.PSObject.Properties['SetupCompleted']) {
        $config | Add-Member -MemberType NoteProperty -Name SetupCompleted -Value $false
    } else {
        $config.SetupCompleted = $false
    }
    return (Save-AllShares -Config $config)
}

function Complete-FirstRunSetup {
    param([PSCustomObject]$Preferences)
    $config = Get-CachedConfig -Force
    foreach ($property in $Preferences.PSObject.Properties) {
        if ($config.Preferences.PSObject.Properties[$property.Name]) {
            $config.Preferences.($property.Name) = $property.Value
        } else {
            $config.Preferences | Add-Member -MemberType NoteProperty -Name $property.Name -Value $property.Value
        }
    }
    if (-not $config.PSObject.Properties['SetupCompleted']) {
        $config | Add-Member -MemberType NoteProperty -Name SetupCompleted -Value $true
    } else {
        $config.SetupCompleted = $true
    }
    return (Save-AllShares -Config $config)
}

function Initialize-Config-CLI {
    try {
        Set-TerminalBlackBackground -Refresh
        Write-Host ''
        Write-Host "  SHARE MANAGER v$version - FIRST SETUP" -ForegroundColor Cyan
        Write-Host '  Add a share, restore a backup, or start with an empty list.' -ForegroundColor Gray
        Write-Host ''
        if (-not (Start-FirstRunSetup)) {
            Clear-ConfigCache
            Write-Host '  Setup could not be started. Check folder permissions and disk space.' -ForegroundColor Red
            return $false
        }

        $preferences = (New-DefaultSharesConfig).Preferences
        $preferences.PreferredMode = 'CLI'
        do {
            $advanced = Read-CliPrompt '  Customize preferences now? (Y/N) [N]'
            if ($advanced -match '^(|[YyNn])$') { break }
            Write-Host '  Enter Y or N.' -ForegroundColor Yellow
        } while ($true)
        if ($advanced -match '^[Yy]$') {
            Write-Host ''
            Write-Host '  PREFERENCES' -ForegroundColor Cyan
            Write-CliMenuOption -Key '1' -Label 'CLI at startup'
            Write-CliMenuOption -Key '2' -Label 'GUI at startup'
            Write-CliMenuOption -Key '3' -Label 'Ask each time'
            do {
                $mode = Read-CliPrompt '  Startup mode (1-3) [1]'
                if ($mode -in @('', '1', '2', '3')) { break }
                Write-Host '  Enter 1, 2, or 3.' -ForegroundColor Yellow
            } while ($true)
            $preferences.PreferredMode = switch ($mode) {
                '2' { 'GUI' }
                '3' { 'Prompt' }
                default { 'CLI' }
            }
            foreach ($setting in @(
                @{ Name = 'PersistentMapping'; Prompt = 'Reconnect at logon' },
                @{ Name = 'UnmapOldMapping'; Prompt = 'Auto-unmap after a drive-letter change' },
                @{ Name = 'SyncShareNameToDriveLabel'; Prompt = 'Sync share name to Explorer drive label' }
            )) {
                $current = [bool]$preferences.($setting.Name)
                $defaultText = if ($current) { 'Y' } else { 'N' }
                do {
                    $answer = Read-CliPrompt "  $($setting.Prompt)? (Y/N) [$defaultText]"
                    if ($answer -match '^(|[YyNn])$') { break }
                    Write-Host '  Enter Y or N.' -ForegroundColor Yellow
                } while ($true)
                if ($answer) { $preferences.($setting.Name) = $answer -match '^[Yy]$' }
            }
            Write-CliMenuOption -Key '1' -Label 'Classic GUI theme'
            Write-CliMenuOption -Key '2' -Label 'Modern GUI theme'
            do {
                $theme = Read-CliPrompt '  GUI theme (1-2) [1]'
                if ($theme -in @('', '1', '2')) { break }
                Write-Host '  Enter 1 or 2.' -ForegroundColor Yellow
            } while ($true)
            if ($theme -eq '2') { $preferences.Theme = 'Modern' }
            foreach ($timeout in @(
                @{ Name = 'UncProbeTimeoutSeconds'; Prompt = 'UNC probe timeout (seconds)'; Min = 1; Max = 30 },
                @{ Name = 'NetUseTimeoutSeconds'; Prompt = 'Net use timeout (seconds)'; Min = 5; Max = 120 }
            )) {
                $current = [int]$preferences.($timeout.Name)
                do {
                    $value = Read-CliPrompt "  $($timeout.Prompt) ($($timeout.Min)-$($timeout.Max)) [$current]"
                    if ($value -eq '') { break }
                    $parsed = 0
                    if ([int]::TryParse($value, [ref]$parsed) -and $parsed -ge $timeout.Min -and $parsed -le $timeout.Max) {
                        $preferences.($timeout.Name) = $parsed
                        break
                    }
                    Write-Host "  Enter a number from $($timeout.Min) to $($timeout.Max)." -ForegroundColor Yellow
                } while ($true)
            }
        }

        while ($true) {
            $actionComplete = $false
            $existingCount = @(Get-ShareConfiguration).Count
            Write-Host ''
            Write-Host '  FIRST SHARE' -ForegroundColor Cyan
            Write-CliMenuOption -Key '1' -Label 'Add a network share'
            Write-CliMenuOption -Key '2' -Label 'Restore a backup'
            if ($existingCount -gt 0) { Write-CliMenuOption -Key '3' -Label "Use $existingCount saved share(s)" }
            else { Write-CliMenuOption -Key '3' -Label 'Start with no shares' }
            Write-CliMenuOption -Key '0' -Label 'Cancel setup'
            $choice = Read-CliPrompt '  Choose (0-3)'
            switch ($choice) {
                '0' { Write-Host '  Setup remains unfinished and will resume next time.' -ForegroundColor Yellow; return $false }
                '1' {
                    $before = @(Get-ShareConfiguration).Count
                    Add-NewShareCli
                    if (@(Get-ShareConfiguration).Count -le $before) {
                        Write-Host '  No share was saved. Choose another option or try again.' -ForegroundColor Yellow
                        continue
                    }
                    $actionComplete = $true
                    break
                }
                '2' {
                    $path = Read-CliPrompt '  Backup JSON path'
                    if ([string]::IsNullOrWhiteSpace($path)) {
                        Write-Host '  No backup selected.' -ForegroundColor Yellow
                        continue
                    }
                    $result = Import-ShareConfiguration -ImportPath $path -Merge:$true
                    if (-not $result -or -not $result.Success -or @(Get-ShareConfiguration).Count -eq 0) {
                        Write-Host '  No usable shares were restored. Check the file and try again.' -ForegroundColor Yellow
                        continue
                    }
                    Write-Host '  Shares restored. Their passwords are not included in the backup.' -ForegroundColor Yellow
                    $actionComplete = $true
                    break
                }
                '3' { $actionComplete = $true; break }
                default { Write-Host '  Enter 0, 1, 2, or 3.' -ForegroundColor Yellow; continue }
            }
            if ($actionComplete) { break }
        }

        if (-not (Complete-FirstRunSetup -Preferences $preferences)) {
            Clear-ConfigCache
            Write-Host '  Setup could not be completed. Your shares remain saved; setup will resume next time.' -ForegroundColor Red
            return $false
        }
        $shares = @(Get-ShareConfiguration)
        Write-Host ''
        Write-Host "  Setup complete: $($shares.Count) share(s) configured." -ForegroundColor Green
        if ($shares.Count -eq 0) { Write-Host '  Add a share anytime from the main menu.' -ForegroundColor Gray }
        elseif ($choice -eq '2') { Write-Host '  Add saved credentials before connecting restored shares.' -ForegroundColor Yellow }
        return $true
    }
    catch [System.OperationCanceledException] {
        Write-Host '  Setup cancelled. It will resume next time.' -ForegroundColor Yellow
        return $false
    }
}

function Set-GuiVisualStyle {
    param([string]$Theme)
    Add-Type -AssemblyName System.Windows.Forms
    try {
        if ($Theme -eq 'Modern') {
            [System.Windows.Forms.Application]::EnableVisualStyles()
            [System.Windows.Forms.Application]::VisualStyleState = [System.Windows.Forms.VisualStyles.VisualStyleState]::ClientAndNonClientAreasEnabled
        } else {
            [System.Windows.Forms.Application]::VisualStyleState = [System.Windows.Forms.VisualStyles.VisualStyleState]::NoneEnabled
        }
    } catch {
        Write-Verbose "Could not apply GUI theme '$Theme': $_"
    }
}

function Set-ExplorerControlTheme {
    <# .SYNOPSIS
        Gives a list or tree control the native Explorer look (hover, selection, flat header).
        Has no effect where the theme is unavailable.
    #>
    param([Parameter(Mandatory = $true)][System.Windows.Forms.Control]$Control)
    try {
        if (-not ('ShareManagerUxTheme' -as [type])) {
            Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class ShareManagerUxTheme {
    [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)]
    public static extern int SetWindowTheme(IntPtr hWnd, string appName, string idList);
}
"@
        }
        [void][ShareManagerUxTheme]::SetWindowTheme($Control.Handle, 'Explorer', $null)
    } catch {
        Write-ActionLog -Message "Explorer control theme unavailable: $_" -Level DEBUG -Category 'GUI' -OncePerSeconds 60
    }
}


function Show-FirstRunChoiceGUI {
    param([PSCustomObject]$Preferences, [string]$PreferredShareId)
    if ($script:GuiFlavor -eq 'Fluent') {
        return (Show-FluentFirstRunChoice -Preferences $Preferences -PreferredShareId $PreferredShareId)
    }
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    $form = New-Object System.Windows.Forms.Form
    $form.Text = "Share Manager v$version - First Setup"
    $form.ClientSize = New-Object System.Drawing.Size(440, 306)
    $form.FormBorderStyle = 'FixedDialog'
    $form.StartPosition = 'CenterScreen'
    $form.MaximizeBox = $false
    $form.MinimizeBox = $false
    $form.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $form.AutoScaleMode = [System.Windows.Forms.AutoScaleMode]::Font
    $shares = @(Get-ShareConfiguration)
    $existingCount = $shares.Count
    $heading = New-Object System.Windows.Forms.Label
    $heading.Text = 'Set up Share Manager'
    $heading.Font = New-Object System.Drawing.Font('Segoe UI', 14, [System.Drawing.FontStyle]::Bold)
    $heading.SetBounds(20, 16, 400, 30)
    $form.Controls.Add($heading)
    $label = New-Object System.Windows.Forms.Label
    $label.Text = 'Choose what to set up now.'
    $label.ForeColor = [System.Drawing.Color]::DimGray
    $label.SetBounds(20, 50, 400, 20)
    $form.Controls.Add($label)
    foreach ($option in @(
        @{ Text = 'Add Share'; Action = 'Add'; Top = 80; Left = 20 },
        @{ Text = 'Restore Backup'; Action = 'Restore'; Top = 80; Left = 224 }
    )) {
        $button = New-Object System.Windows.Forms.Button
        $button.Text = $option.Text
        $button.Tag = $option.Action
        $button.SetBounds($option.Left, $option.Top, 196, 36)
        $button.Add_Click({
            $form.Tag = [PSCustomObject]@{ Action = [string]$this.Tag }
            $form.Close()
        })
        $form.Controls.Add($button)
        if ($option.Action -eq 'Add') { $addButton = $button }
    }
    $shareLabel = New-Object System.Windows.Forms.Label
    $shareLabel.Text = 'Your shares'
    $shareLabel.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
    $shareLabel.SetBounds(20, 134, 260, 20)
    $form.Controls.Add($shareLabel)
    $countLabel = New-Object System.Windows.Forms.Label
    $countLabel.Text = "$existingCount configured"
    $countLabel.TextAlign = [System.Drawing.ContentAlignment]::MiddleRight
    $countLabel.ForeColor = [System.Drawing.Color]::DimGray
    $countLabel.SetBounds(285, 134, 135, 20)
    $form.Controls.Add($countLabel)
    $sectionEnd = 204
    if ($existingCount -gt 0) {
        $sectionEnd = 310
        $shareList = New-Object System.Windows.Forms.ListView
        $shareList.SetBounds(20, 160, 400, 100)
        $shareList.View = [System.Windows.Forms.View]::Details
        $shareList.FullRowSelect = $true
        $shareList.MultiSelect = $false
        $shareList.HideSelection = $false
        $shareList.HeaderStyle = [System.Windows.Forms.ColumnHeaderStyle]::Nonclickable
        [void]$shareList.Columns.Add('Name', 125)
        [void]$shareList.Columns.Add('Drive', 55)
        [void]$shareList.Columns.Add('Network path', 200)
        foreach ($share in $shares) {
            $item = New-Object System.Windows.Forms.ListViewItem([string]$share.Name)
            [void]$item.SubItems.Add("$($share.DriveLetter):")
            [void]$item.SubItems.Add([string]$share.SharePath)
            $item.Tag = [string]$share.Id
            [void]$shareList.Items.Add($item)
        }
        $form.Controls.Add($shareList)
        $selectedIndex = $existingCount - 1
        if ($PreferredShareId) {
            for ($i = 0; $i -lt $existingCount; $i++) {
                if ($shares[$i].Id -eq $PreferredShareId) { $selectedIndex = $i; break }
            }
        }
        $editButton = New-Object System.Windows.Forms.Button
        $editButton.Text = 'Edit selected'
        $editButton.SetBounds(204, 268, 104, 30)
        $editButton.Add_Click({
            if ($shareList.SelectedItems.Count -eq 0) { return }
            $form.Tag = [PSCustomObject]@{ Action = 'Edit'; ShareId = [string]$shareList.SelectedItems[0].Tag }
            $form.Close()
        })
        $form.Controls.Add($editButton)
        $removeButton = New-Object System.Windows.Forms.Button
        $removeButton.Text = 'Remove selected'
        $removeButton.SetBounds(316, 268, 104, 30)
        $removeButton.Add_Click({
            if ($shareList.SelectedItems.Count -eq 0) { return }
            $form.Tag = [PSCustomObject]@{ Action = 'Remove'; ShareId = [string]$shareList.SelectedItems[0].Tag }
            $form.Close()
        })
        $form.Controls.Add($removeButton)
        $shareList.Add_SelectedIndexChanged({
            $editButton.Enabled = $shareList.SelectedItems.Count -gt 0
            $removeButton.Enabled = $shareList.SelectedItems.Count -gt 0
        })
        $shareList.Add_DoubleClick({ $editButton.PerformClick() })
        $shareList.Items[$selectedIndex].Selected = $true
        $shareList.Items[$selectedIndex].Focused = $true
    } else {
        $emptyLabel = New-Object System.Windows.Forms.Label
        $emptyLabel.Text = 'No shares yet. You can finish setup now and add them later.'
        $emptyLabel.ForeColor = [System.Drawing.Color]::DimGray
        $emptyLabel.SetBounds(20, 160, 400, 36)
        $form.Controls.Add($emptyLabel)
    }
    $separator = New-Object System.Windows.Forms.Label
    $separator.BorderStyle = 'Fixed3D'
    $separator.SetBounds(20, $sectionEnd, 400, 2)
    $form.Controls.Add($separator)
    $prefSummary = New-Object System.Windows.Forms.Label
    $prefSummary.Text = if ($Preferences) { "$($Preferences.PreferredMode) at startup  |  $($Preferences.Theme) theme" } else { 'GUI at startup  |  Modern theme' }
    $prefSummary.ForeColor = [System.Drawing.Color]::DimGray
    # Same row and height as the button beside it, text centred vertically.
    $prefSummary.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
    $prefSummary.AutoEllipsis = $true
    $prefSummary.SetBounds(20, ($sectionEnd + 12), 272, 30)
    $form.Controls.Add($prefSummary)
    $prefButton = New-Object System.Windows.Forms.Button
    $prefButton.Text = 'Preferences...'
    $prefButton.SetBounds(300, ($sectionEnd + 12), 120, 30)
    $prefButton.Add_Click({ $form.Tag = [PSCustomObject]@{ Action = 'Preferences' }; $form.Close() })
    $form.Controls.Add($prefButton)
    $finish = New-Object System.Windows.Forms.Button
    $finish.Text = 'Finish Setup'
    $finish.SetBounds(204, ($sectionEnd + 58), 104, 30)
    $finish.Add_Click({ $form.Tag = [PSCustomObject]@{ Action = 'Finish' }; $form.Close() })
    $form.Controls.Add($finish)
    $form.AcceptButton = if ($existingCount -eq 0) { $addButton } else { $finish }
    $cancel = New-Object System.Windows.Forms.Button
    $cancel.Text = 'Cancel'
    $cancel.SetBounds(316, ($sectionEnd + 58), 104, 30)
    $cancel.Add_Click({ $form.Tag = [PSCustomObject]@{ Action = 'Cancel' }; $form.Close() })
    $form.Controls.Add($cancel)
    $form.CancelButton = $cancel
    $form.ClientSize = New-Object System.Drawing.Size(440, ($sectionEnd + 58 + 30 + 18))
    $form.Add_FormClosing({
        if ((-not $form.Tag -or $form.Tag.Action -eq 'Cancel') -and $existingCount -gt 0) {
            $answer = (Show-GuiMessage -Message ('Shares you added are saved. Setup will resume the next time you open Share Manager. Close setup now?') -Title ('Close setup') -Buttons 'YesNo' -Icon 'Question')
            if ($answer -ne [System.Windows.Forms.DialogResult]::Yes) { $_.Cancel = $true; return }
        }
        if (-not $form.Tag) { $form.Tag = [PSCustomObject]@{ Action = 'Cancel' } }
    })
    # The first window after the startup window: take the front, then close that one.
    $form.Add_Shown({ [void](Set-GuiForeground -Handle $form.Handle); Complete-StartupSplash })
    Enable-GuiFormScaling -Form $form
    [void]$form.ShowDialog()
    $choice = $form.Tag
    $form.Dispose()
    return $choice
}

function Show-FirstRunMessageGUI {
    param([string]$Message, [string]$Title, [string]$Icon = 'Information')
    [void](Show-GuiMessage -Message ($Message) -Title ($Title) -Buttons 'OK' -Icon $Icon)
}

function Select-FirstRunBackupGUI {
    $dialog = New-Object System.Windows.Forms.OpenFileDialog
    $dialog.Title = 'Select Share Manager Backup'
    $dialog.Filter = 'JSON files (*.json)|*.json|All files (*.*)|*.*'
    $dialog.InitialDirectory = [Environment]::GetFolderPath('MyDocuments')
    try {
        if ($dialog.ShowDialog() -eq 'OK') { return $dialog.FileName }
        return $null
    } finally {
        $dialog.Dispose()
    }
}

function Remove-FirstRunShareGUI {
    param([string]$ShareId)
    if (-not $ShareId) { return $false }
    $share = Get-ShareConfiguration -ShareId $ShareId
    if (-not $share) { return $false }
    $message = "Remove '$($share.Name)' from Share Manager?"
    if (Test-ShareConnection -DriveLetter $share.DriveLetter) {
        $message += "`n`nThe existing drive mapping will remain connected."
    }
    $answer = (Show-GuiMessage -Message ($message) -Title ('Remove share') -Buttons 'YesNo' -Icon 'Warning')
    if ($answer -ne [System.Windows.Forms.DialogResult]::Yes) { return $false }
    if (Remove-ShareConfiguration -ShareId $ShareId) { return $true }
    Show-FirstRunMessageGUI -Message 'The share could not be removed. Check folder permissions and disk space.' -Title 'Share Manager - Setup Error' -Icon Error
    return $false
}

function Initialize-Config-GUI {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    if (-not (Start-FirstRunSetup)) {
        Clear-ConfigCache
        Show-FirstRunMessageGUI -Message 'Setup could not be started. Check folder permissions and disk space.' -Title 'Share Manager - Setup Error' -Icon Error
        return $false
    }

    $preferences = (New-DefaultSharesConfig).Preferences
    $preferences.PreferredMode = 'GUI'
    $preferences.Theme = 'Modern'
    Set-GuiVisualStyle -Theme $preferences.Theme
    $restoredBackup = $false
    $selectedShareId = $null
    while ($true) {
        $selection = Show-FirstRunChoiceGUI -Preferences $preferences -PreferredShareId $selectedShareId
        if (-not $selection -or $selection.Action -eq 'Cancel') { return $false }
        $choice = $selection.Action
        if ($choice -eq 'Preferences') {
            $custom = Show-PreferencesForm -CurrentPrefs $preferences -IsInitial $false
            if ($custom) {
                $preferences = $custom
                Set-GuiVisualStyle -Theme $preferences.Theme
            }
            continue
        }
        if ($choice -eq 'Finish') { break }
        if ($choice -eq 'Edit') {
            if ($selection.ShareId -and (Get-ShareConfiguration -ShareId $selection.ShareId)) {
                $selectedShareId = $selection.ShareId
                Show-ManageShareDialog -ShareId $selection.ShareId -FromSetup
            }
            continue
        }
        if ($choice -eq 'Remove') {
            if (Remove-FirstRunShareGUI -ShareId $selection.ShareId) { $selectedShareId = $null }
            continue
        }
        if ($choice -eq 'Add') {
            Show-AddShareDialog
            continue
        }
        if ($choice -eq 'Restore') {
            $backupPath = Select-FirstRunBackupGUI
            if (-not $backupPath) { continue }
            $result = Import-ShareConfiguration -ImportPath $backupPath -Merge:$true
            if ($result -and $result.Success -and @(Get-ShareConfiguration).Count -gt 0) {
                $restoredBackup = $true
                continue
            }
            Show-FirstRunMessageGUI -Message 'No usable shares were restored. Check the backup file and try again.' -Title 'Share Manager - Import' -Icon Warning
        }
    }

    if (-not (Complete-FirstRunSetup -Preferences $preferences)) {
        Clear-ConfigCache
        Show-FirstRunMessageGUI -Message 'Setup could not be completed. Your shares remain saved; setup will resume next time.' -Title 'Share Manager - Setup Error' -Icon Error
        return $false
    }
    $shares = @(Get-ShareConfiguration)
    $message = "Setup complete: $($shares.Count) share(s) configured."
    if ($shares.Count -eq 0) {
        $message += " You can add one later from the main window."
    } elseif ($restoredBackup) {
        $message += " Passwords are not included in share backups. Add saved credentials before connecting."
    }
    Show-FirstRunMessageGUI -Message $message -Title 'Share Manager - Ready'
    return $true
}

function Get-UncPathValidation {
    param([string]$Path)
    if (Test-ValidUncPath -Path $Path) {
        return [PSCustomObject]@{ Valid = $true; Message = ''; Suggestion = $null }
    }

    $message = 'Enter a path such as \\server\share.'
    $suggestion = $null
    if ($Path -match '^\\\\[A-Za-z]:') {
        $message = 'That is a folder on this PC. Enter a network path such as \\server\share.'
    } elseif ($Path -match '^\\\\([^\\]+)$') {
        $message = "Add the share name after the server, such as \\$($Matches[1])\share."
    } elseif ($Path -match '^\\\\([^\\]+)\\') {
        $server = $Matches[1]
        if ($server -match '[\s/:*?"<>|]') {
            $message = 'The server name contains a space or an invalid character.'
        } elseif ($server.Contains('..')) {
            $message = 'The server name contains consecutive dots.'
            if ($server -match '^[0-9.]+$') {
                $candidate = '\\' + ($server -replace '\.{2,}', '.') + $Path.Substring(2 + $server.Length)
                if (Test-ValidUncPath -Path $candidate) { $suggestion = $candidate }
            }
        } elseif ($server -match '^[0-9.]+$' -and $server.Contains('.')) {
            $message = 'IPv4 addresses need four numbers from 0 to 255, separated by single dots.'
        }
    }
    return [PSCustomObject]@{ Valid = $false; Message = $message; Suggestion = $suggestion }
}

#endregion

#region Interface Host (PowerShell 7 and Fluent)

function Get-FluentRequirement {
    <# .SYNOPSIS
        Minimum versions for the Fluent interface: WPF ThemeMode ships with .NET 9 (PowerShell 7.5).
    #>
    return [PSCustomObject]@{
        PowerShell = [version]'7.5.0'
        WindowsBuild = 17763
    }
}

function Get-WindowsBuildNumber {
    try {
        $value = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name CurrentBuildNumber -ErrorAction Stop).CurrentBuildNumber
        $build = 0
        if ([int]::TryParse([string]$value, [ref]$build) -and $build -gt 0) { return $build }
    } catch {
        Write-ActionLog -Message "Windows build lookup failed: $_" -Level DEBUG -Category 'Host' -OncePerSeconds 60
    }
    return [Environment]::OSVersion.Version.Build
}

function Get-PowerShellHostPath {
    <# .SYNOPSIS
        Returns the executable of the running PowerShell edition.
    #>
    param([string]$Edition = $PSVersionTable.PSEdition)
    $exe = if ($Edition -eq 'Core') { 'pwsh.exe' } else { 'powershell.exe' }
    return (Join-Path $PSHOME $exe)
}

function Get-WindowsPowerShellPath {
    <# .SYNOPSIS
        Windows PowerShell 5.1, where the standard (Classic and Modern) window runs. $null when missing.
    #>
    if ($PSVersionTable.PSEdition -ne 'Core') { return (Get-PowerShellHostPath) }
    $root = if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }
    $path = Join-Path $root 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path -LiteralPath $path -PathType Leaf) { return $path }
    return $null
}

function ConvertTo-PowerShellReleaseVersion {
    <# .SYNOPSIS
        Parses a stable pwsh ProductVersion such as '7.5.2 SHA: ...'. Previews return $null.
    #>
    param([string]$ProductVersion)
    if ($ProductVersion -notmatch '^(\d+)\.(\d+)\.(\d+)(?:\s|$)') { return $null }
    return [version]('{0}.{1}.{2}' -f $Matches[1], $Matches[2], $Matches[3])
}

function Get-PowerShell7RegisteredLocations {
    <# .SYNOPSIS
        Install folders that PowerShell 7 MSI installs recorded in the 64-bit and 32-bit registry views.
    #>
    $locations = New-Object System.Collections.Generic.List[string]
    foreach ($view in @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)) {
        $base = $null
        try {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
            $versions = $base.OpenSubKey('SOFTWARE\Microsoft\PowerShellCore\InstalledVersions')
            if (-not $versions) { continue }
            foreach ($name in $versions.GetSubKeyNames()) {
                $key = $versions.OpenSubKey($name)
                if (-not $key) { continue }
                $location = [string]$key.GetValue('InstallLocation')
                if (-not $location) { $location = [string]$key.GetValue('InstallDir') }
                if ($location -and -not $locations.Contains($location)) { $locations.Add($location) }
                $key.Close()
            }
            $versions.Close()
        } catch {
            Write-ActionLog -Message "Could not read PowerShell 7 install locations: $_" -Level DEBUG -Category 'Host' -OncePerSeconds 60
        } finally {
            if ($base) { $base.Close() }
        }
    }
    return $locations.ToArray()
}

function Get-WingetExitDescription {
    <# .SYNOPSIS
        Explains common winget and installer exit codes. Pure function.
    #>
    param($ExitCode)
    if ($null -eq $ExitCode -or "$ExitCode" -eq '') { return 'winget did not report a result.' }
    $code = [int64]$ExitCode
    # 0xFFFFFFFF is -1 in PowerShell; mask with the unsigned value as a 64-bit number instead.
    $hex = '0x{0:X8}' -f ([uint32]($code -band [int64]4294967295))
    $text = switch ($hex) {
        '0x00000000' { 'winget reported success' }
        '0x8A15002B' { 'no newer version was available' }
        '0x8A150061' { 'PowerShell 7 is already installed' }
        '0x8A150109' { 'Windows must restart to finish the installation' }
        '0x8A150011' { 'the installer failed' }
        '0x00000642' { 'the installation was cancelled' }
        '0x000004C7' { 'the installation was cancelled' }
        default { 'winget reported an error' }
    }
    return "$text (code $hex)."
}

function Wait-PowerShell7Installation {
    <# .SYNOPSIS
        Looks for a usable PowerShell 7 until it appears or the timeout ends; the GUI keeps responding.
        Installers can still be finishing when winget returns.
    #>
    param([int]$TimeoutSeconds = 20)
    $requirement = Get-FluentRequirement
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        $installation = Get-PowerShell7Installation
        if ($installation -and $installation.Version -ge $requirement.PowerShell) { return $installation }
        $until = (Get-Date).AddMilliseconds(1000)
        while ((Get-Date) -lt $until) {
            if ('System.Windows.Forms.Application' -as [type]) { [System.Windows.Forms.Application]::DoEvents() }
            Start-Sleep -Milliseconds 50
        }
    } while ((Get-Date) -lt $deadline)
    return (Get-PowerShell7Installation)
}

function Get-PowerShell7Package {
    <# .SYNOPSIS
        PowerShell 7 installed as an MSIX package, as winget installs it since 7.7. Returns Path (its
        app execution alias, which keeps working after updates) and Version, or $null.
    .DESCRIPTION
        The package files live in a versioned folder under WindowsApps, and the alias in WindowsApps
        is a zero-byte file without version data, so the version comes from the package name in the
        user's package repository.
    #>
    param(
        [string]$PackagesKey = 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages',
        [string]$AliasFolder = (Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps')
    )
    $alias = Join-Path $AliasFolder 'Microsoft.PowerShell_8wekyb3d8bbwe\pwsh.exe'
    if (-not (Test-Path -LiteralPath $alias)) { $alias = Join-Path $AliasFolder 'pwsh.exe' }
    if (-not (Test-Path -LiteralPath $alias)) { return $null }
    $best = $null
    try {
        foreach ($name in @(Get-ChildItem -LiteralPath $PackagesKey -ErrorAction Stop | ForEach-Object { $_.PSChildName })) {
            # Microsoft.PowerShell_7.7.0.0_x64__8wekyb3d8bbwe; the preview is Microsoft.PowerShellPreview.
            if ($name -notmatch '^Microsoft\.PowerShell_(\d+)\.(\d+)\.(\d+)\.\d+_[^_]+__8wekyb3d8bbwe$') { continue }
            $packageVersion = [version]('{0}.{1}.{2}' -f $Matches[1], $Matches[2], $Matches[3])
            if ($packageVersion.Major -ge 7 -and (-not $best -or $packageVersion -gt $best)) { $best = $packageVersion }
        }
    } catch {
        Write-ActionLog -Message "Could not read installed packages: $_" -Level DEBUG -Category 'Host' -OncePerSeconds 60
    }
    if (-not $best) { return $null }
    return [PSCustomObject]@{ Path = $alias; Version = $best }
}

function Get-PowerShell7Installation {
    <# .SYNOPSIS
        Finds the newest stable PowerShell 7 without starting it. Returns Path and Version, or $null.
        Finds MSI installs (Program Files, PATH, registry) and the MSIX package that winget installs.
    #>
    $paths = New-Object System.Collections.Generic.List[string]
    if ($PSVersionTable.PSEdition -eq 'Core') { $paths.Add((Join-Path $PSHOME 'pwsh.exe')) }
    foreach ($root in @($env:ProgramFiles, $env:ProgramW6432)) {
        if ($root) { $paths.Add((Join-Path $root 'PowerShell\7\pwsh.exe')) }
    }
    foreach ($command in @(Get-Command -Name 'pwsh.exe' -CommandType Application -All -ErrorAction SilentlyContinue)) {
        if ($command.Source) { $paths.Add($command.Source) }
    }
    # The MSI records its folder here. This also finds custom folders, and the 64-bit view works from
    # 32-bit PowerShell. PATH changes from a fresh install do not reach running processes.
    foreach ($location in @(Get-PowerShell7RegisteredLocations)) { $paths.Add((Join-Path $location 'pwsh.exe')) }

    $best = $null
    foreach ($path in @($paths | Select-Object -Unique)) {
        try {
            # MSIX package files and aliases: Get-PowerShell7Package reports those with a stable path.
            if ($path -like '*\WindowsApps\*') { continue }
            if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
            $item = Get-Item -LiteralPath $path -ErrorAction Stop
            # Store app execution aliases are zero-byte reparse points without version data.
            if ($item.Length -le 0) { continue }
            $itemVersion = ConvertTo-PowerShellReleaseVersion -ProductVersion ([string]$item.VersionInfo.ProductVersion)
            if (-not $itemVersion -or $itemVersion.Major -lt 7) { continue }
            if (-not $best -or $itemVersion -gt $best.Version) {
                $best = [PSCustomObject]@{ Path = $item.FullName; Version = $itemVersion }
            }
        } catch {
            Write-ActionLog -Message "Skipped PowerShell candidate: $_" -Level DEBUG -Category 'Host' -OncePerSeconds 60
        }
    }
    $package = Get-PowerShell7Package
    if ($package -and (-not $best -or $package.Version -gt $best.Version)) { $best = $package }
    return $best
}

function Get-GuiHostPlan {
    <# .SYNOPSIS
        Decides how the GUI should run. Pure function; callers gather the facts.
    .OUTPUTS
        Fluent       - run the Fluent (WPF) interface in this process
        Relaunch     - start the GUI in the installed PowerShell 7
        OfferInstall - suggest installing PowerShell 7
        OfferUpgrade - suggest updating an older PowerShell 7
        Standard     - run the WinForms interface in this process
    #>
    param(
        [string]$Theme,
        [string]$Edition,
        [version]$HostVersion,
        [int]$WindowsBuild,
        $PowerShell7,
        [string]$PromptState = 'Ask',
        [switch]$NoHostSwitch,
        # Modern without the Windows 11 style: the standard interface, no PowerShell 7 needed.
        [bool]$FluentStyle = $true
    )
    $requirement = Get-FluentRequirement
    if ($Theme -ne 'Modern' -or -not $FluentStyle) { return 'Standard' }
    if ($WindowsBuild -lt $requirement.WindowsBuild) { return 'Standard' }
    if ($Edition -eq 'Core' -and $HostVersion -ge $requirement.PowerShell) { return 'Fluent' }
    if ($PowerShell7 -and [version]$PowerShell7.Version -ge $requirement.PowerShell) {
        if ($NoHostSwitch) { return 'Standard' }
        return 'Relaunch'
    }
    if ($PromptState -eq 'Declined') { return 'Standard' }
    if ($PowerShell7) { return 'OfferUpgrade' }
    return 'OfferInstall'
}

function Test-FluentGuiRuntime {
    <# .SYNOPSIS
        Confirms WPF with ThemeMode (Fluent) can load in this process.
    #>
    try {
        if ($PSVersionTable.PSEdition -ne 'Core') { return $false }
        Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase -ErrorAction Stop
        return ($null -ne [System.Windows.Window].GetProperty('ThemeMode'))
    } catch {
        Write-ActionLog -Message "Fluent interface unavailable: $_" -Level WARN -Category 'Host'
        return $false
    }
}

function Initialize-FluentGuiRuntime {
    <# .SYNOPSIS
        Prepares WPF and lets WinForms dialogs follow the Windows light/dark setting.
    #>
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms, System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()
    try {
        [System.Windows.Forms.Application]::SetColorMode([System.Windows.Forms.SystemColorMode]::System)
    } catch {
        Write-ActionLog -Message "WinForms color mode unavailable: $_" -Level DEBUG -Category 'Host'
    }
    try {
        if (-not [System.Windows.Application]::Current) {
            $app = New-Object System.Windows.Application
            $app.ShutdownMode = [System.Windows.ShutdownMode]::OnExplicitShutdown
        }
        [System.Windows.Application]::Current.ThemeMode = [System.Windows.ThemeMode]::System
    } catch {
        Write-ActionLog -Message "Application-wide Fluent theme unavailable: $_" -Level DEBUG -Category 'Host'
    }
    $script:GuiFlavor = 'Fluent'
}

function Get-ShareManagerLaunchArguments {
    param(
        [ValidateSet('GUI', 'CLI')][string]$Mode = 'GUI',
        [Parameter(Mandatory = $true)][string]$ScriptPath,
        [switch]$NoHostSwitch,
        [switch]$PostUpdate
    )
    $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass')
    if ($Mode -eq 'GUI' -and -not $PostUpdate) { $arguments += '-STA' }
    $arguments += @('-File', ('"{0}"' -f $ScriptPath))
    if ($PostUpdate) { $arguments += '-PostUpdate' }
    else { $arguments += @('-StartupMode', $Mode) }
    if ($NoHostSwitch) { $arguments += '-NoHostSwitch' }
    return ($arguments -join ' ')
}

function Get-PreferredGuiHostPath {
    <# .SYNOPSIS
        PowerShell 7.5+ for the Windows 11 style when available; otherwise Windows PowerShell 5.1,
        where the standard window looks as designed (the running edition if 5.1 is missing).
    #>
    $theme = Get-PreferenceValue -Name 'Theme' -Default 'Classic'
    $fluentStyle = Get-PreferenceValue -Name 'FluentStyle' -Default $true -AsBoolean
    if ($theme -eq 'Modern' -and $fluentStyle -and (Get-WindowsBuildNumber) -ge (Get-FluentRequirement).WindowsBuild) {
        $pwsh = Get-PowerShell7Installation
        if ($pwsh -and $pwsh.Version -ge (Get-FluentRequirement).PowerShell) { return $pwsh.Path }
    }
    $windowsPowerShell = Get-WindowsPowerShellPath
    if ($windowsPowerShell) { return $windowsPowerShell }
    return (Get-PowerShellHostPath)
}

function Start-ShareManagerProcess {
    <# .SYNOPSIS
        Starts Share Manager in a new process. The GUI starts hidden-console in the preferred host;
        the CLI opens a new console window.
    #>
    param(
        [ValidateSet('GUI', 'CLI')][string]$Mode = 'GUI',
        [string]$HostPath,
        [switch]$NoHostSwitch
    )
    $scriptPath = $script:ApplicationPath
    if (-not $HostPath) {
        $HostPath = if ($Mode -eq 'GUI') { Get-PreferredGuiHostPath } else { Get-PowerShellHostPath }
    }
    $argumentLine = Get-ShareManagerLaunchArguments -Mode $Mode -ScriptPath $scriptPath -NoHostSwitch:$NoHostSwitch
    Write-ActionLog -Message "Starting Share Manager ($Mode) in $(Split-Path -Leaf $HostPath)" -Level INFO -Category 'Startup'
    Write-ActionLog -Message "Starting Share Manager ($Mode) with $HostPath" -Level DEBUG -Category 'Startup'
    if ($Mode -eq 'CLI') {
        Start-Process -FilePath 'cmd.exe' -ArgumentList ("/c start `"Share Manager CLI`" `"$HostPath`" $argumentLine") -WindowStyle Hidden
    } else {
        # PowerShell 7 hands its module folders to child processes. Windows PowerShell 5.1 then cannot
        # load ConvertTo-SecureString and no saved password decrypts; without the variable it uses its own.
        $modulePath = $env:PSModulePath
        $resetModulePath = $PSVersionTable.PSEdition -eq 'Core' -and (Split-Path -Leaf $HostPath) -ieq 'powershell.exe'
        try {
            if ($resetModulePath) { Remove-Item -Path Env:PSModulePath -ErrorAction SilentlyContinue }
            $script:LastStartedProcess = Start-Process -FilePath $HostPath -ArgumentList $argumentLine -WindowStyle Hidden -PassThru
        } finally {
            if ($resetModulePath) { $env:PSModulePath = $modulePath }
        }
        # The new process opens the window: let it come to the front.
        if ($script:LastStartedProcess) { Grant-ForegroundTo -ProcessId $script:LastStartedProcess.Id }
    }
}

function Get-NoConsoleStartMode {
    <# .SYNOPSIS
        For a start without a console window: $null when the GUI opens (no console needed), else
        the -StartupMode for a console window: 'CLI', or '' to ask CLI or GUI there.
    #>
    param($Config, [bool]$NeedsSetup, [string]$StartupMode)
    $plannedMode = if ($StartupMode -in @('CLI', 'GUI')) { $StartupMode }
        elseif (-not $NeedsSetup -and $Config -and $Config.Preferences) { [string]$Config.Preferences.PreferredMode }
        else { 'Prompt' }
    if ($plannedMode -eq 'GUI' -and (Test-GuiAvailability).Available) { return $null }
    if ($plannedMode -eq 'CLI') { return 'CLI' }
    # The GUI cannot open here, or the user chooses each time: ask in a console window.
    return ''
}

function Start-ShareManagerConsole {
    <# .SYNOPSIS
        Starts Share Manager again in a visible console window, for the CLI or the startup question,
        when this process has none (the desktop shortcut starts it without one).
    #>
    param([ValidateSet('', 'CLI')][string]$StartupMode = '')
    $hostPath = Get-PowerShellHostPath
    $argumentLine = '-NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $script:ApplicationPath
    if ($StartupMode) { $argumentLine += " -StartupMode $StartupMode" }
    Write-ActionLog -Message 'Opening a console window for the CLI' -Category 'Startup'
    Start-Process -FilePath 'cmd.exe' -ArgumentList ("/c start `"Share Manager`" `"$hostPath`" $argumentLine") -WindowStyle Hidden
}

function Set-PreferenceValue {
    param([Parameter(Mandatory = $true)][string]$Name, $Value)
    $config = Get-CachedConfig -Force
    if (-not $config.PSObject.Properties['Preferences'] -or -not $config.Preferences) {
        $config | Add-Member -MemberType NoteProperty -Name Preferences -Value ([PSCustomObject]@{}) -Force
    }
    if ($config.Preferences.PSObject.Properties[$Name]) { $config.Preferences.$Name = $Value }
    else { $config.Preferences | Add-Member -MemberType NoteProperty -Name $Name -Value $Value }
    return (Save-AllShares -Config $config)
}

function Enable-GuiFormScaling {
    <# .SYNOPSIS
        Windows Forms layouts use pixel positions designed at 96 DPI. PowerShell 7 is DPI aware, so at
        125% or 150% text grows while positions would not; this scales positions and sizes to match.
        Windows PowerShell 5.1 is not DPI aware: there the current DPI reads 96 and nothing changes.
    #>
    param([Parameter(Mandatory = $true)][System.Windows.Forms.Form]$Form)
    $Form.SuspendLayout()
    $Form.AutoScaleDimensions = New-Object System.Drawing.SizeF(96, 96)
    $Form.AutoScaleMode = [System.Windows.Forms.AutoScaleMode]::Dpi
    $Form.ResumeLayout($true)
}

function Show-GuiMessage {
    <# .SYNOPSIS
        Shows a message in the active GUI style. Returns OK, Yes, No or Cancel.
    .PARAMETER YesText
        Verb for the primary button in the Fluent interface, such as 'Delete'.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [string]$Title = 'Share Manager',
        [ValidateSet('OK', 'OKCancel', 'YesNo', 'YesNoCancel')][string]$Buttons = 'OK',
        [ValidateSet('None', 'Information', 'Warning', 'Error', 'Question')][string]$Icon = 'Information',
        [ValidateSet('First', 'Second')][string]$DefaultButton = 'First',
        [string]$YesText,
        [string]$NoText
    )
    if ($script:GuiFlavor -eq 'Fluent') {
        try { return (Show-FluentMessage @PSBoundParameters) }
        catch { Write-ActionLog -Message "Fluent message failed; using MessageBox: $_" -Level DEBUG -Category 'GUI' }
    }
    $default = if ($DefaultButton -eq 'Second') { 'Button2' } else { 'Button1' }
    # Windows message boxes cannot relabel buttons, so explain custom choices in the text.
    if ($Buttons -ne 'OK' -and ($YesText -or $NoText)) {
        $legend = @()
        if ($YesText) { $legend += "$(if ($Buttons -eq 'OKCancel') { 'OK' } else { 'Yes' }) = $YesText" }
        if ($NoText -and $Buttons -ne 'OKCancel') { $legend += "No = $NoText" }
        $Message = "$Message`n`n" + ($legend -join '   |   ')
    }
    return [string][System.Windows.Forms.MessageBox]::Show($Message, $Title, $Buttons, $Icon, $default)
}

function Invoke-GuiBackgroundTask {
    <# .SYNOPSIS
        Runs a script block in a separate runspace behind a small progress window and returns its output.
        Only the named functions enter the worker. Errors propagate to the caller.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Title,
        [Parameter(Mandatory = $true)][string]$Message,
        [Parameter(Mandatory = $true)][scriptblock]$ScriptBlock,
        [object[]]$ArgumentList = @(),
        [string[]]$FunctionName = @()
    )
    $definitions = foreach ($name in $FunctionName) {
        "function $name {`n$((Get-Command $name -CommandType Function).Definition)`n}"
    }
    $worker = [PowerShell]::Create()
    if ($script:GuiFlavor -eq 'Fluent') {
        try {
            if ($definitions) { $null = $worker.AddScript($definitions -join "`n") }
            $null = $worker.AddScript($ScriptBlock.ToString())
            foreach ($argument in $ArgumentList) { $null = $worker.AddArgument($argument) }
            $pending = $worker.BeginInvoke()
            Show-FluentProgress -Title $Title -Message $Message -AsyncResult $pending
            $result = $worker.EndInvoke($pending)
            if ($worker.HadErrors) { throw $worker.Streams.Error[0] }
            return $result
        }
        finally { $worker.Dispose() }
    }
    $dialog = New-Object System.Windows.Forms.Form
    $timer = New-Object System.Windows.Forms.Timer
    try {
        $dialog.Text = $Title
        $dialog.Font = New-Object System.Drawing.Font('Segoe UI', 9)
        $dialog.ClientSize = New-Object System.Drawing.Size(460, 95)
        $dialog.FormBorderStyle = 'FixedDialog'
        $dialog.StartPosition = 'CenterScreen'
        $dialog.ControlBox = $false
        $dialog.ShowInTaskbar = $false
        $label = New-Object System.Windows.Forms.Label
        $label.Dock = 'Top'
        $label.Height = 60
        $label.TextAlign = 'MiddleCenter'
        $label.Text = $Message
        $progress = New-Object System.Windows.Forms.ProgressBar
        $progress.Dock = 'Bottom'
        $progress.Style = 'Marquee'
        $dialog.Controls.AddRange([System.Windows.Forms.Control[]]@($label, $progress))
        if ($definitions) { $null = $worker.AddScript($definitions -join "`n") }
        $null = $worker.AddScript($ScriptBlock.ToString())
        foreach ($argument in $ArgumentList) { $null = $worker.AddArgument($argument) }
        $pending = $worker.BeginInvoke()
        $timer.Interval = 100
        $timer.Add_Tick({ if ($pending.IsCompleted) { $timer.Stop(); $dialog.Close() } })
        $timer.Start()
        Enable-GuiFormScaling -Form $dialog
        $null = $dialog.ShowDialog()
        $result = $worker.EndInvoke($pending)
        if ($worker.HadErrors) { throw $worker.Streams.Error[0] }
        return $result
    }
    finally {
        $timer.Stop()
        $timer.Dispose()
        $dialog.Dispose()
        $worker.Dispose()
    }
}

function Show-PowerShell7Offer {
    <# .SYNOPSIS
        Asks once whether to install (or update) PowerShell 7 for the Fluent interface. Returns Install or Decline.
    #>
    param([ValidateSet('Install', 'Upgrade')][string]$Kind = 'Install', [version]$InstalledVersion)
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    $form = New-Object System.Windows.Forms.Form
    $form.Text = 'Share Manager'
    $form.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $form.AutoScaleMode = [System.Windows.Forms.AutoScaleMode]::Font
    $form.ClientSize = New-Object System.Drawing.Size(460, 250)
    $form.FormBorderStyle = 'FixedDialog'
    $form.StartPosition = 'CenterScreen'
    $form.MaximizeBox = $false
    $form.MinimizeBox = $false

    $heading = New-Object System.Windows.Forms.Label
    $heading.Text = 'Try the new Windows 11 look'
    $heading.Font = New-Object System.Drawing.Font('Segoe UI Semibold', 14)
    $heading.SetBounds(24, 20, 412, 32)
    $body = New-Object System.Windows.Forms.Label
    $body.Text = if ($Kind -eq 'Upgrade') {
        "Share Manager has a modern interface with Windows 11 styling and automatic dark mode. It needs PowerShell $((Get-FluentRequirement).PowerShell.ToString(2)) or later; this PC has PowerShell $InstalledVersion.`n`nUpdating doesn't change your shares or saved credentials. Windows may ask for administrator approval."
    } else {
        "Share Manager has a modern interface with Windows 11 styling and automatic dark mode. It runs on PowerShell 7, Microsoft's free, current PowerShell. It installs next to Windows PowerShell and doesn't change your shares or saved credentials.`n`nWindows may ask for administrator approval."
    }
    $body.SetBounds(24, 60, 412, 110)
    $note = New-Object System.Windows.Forms.Label
    $note.Text = 'You can install it later from Preferences.'
    $note.ForeColor = [System.Drawing.SystemColors]::GrayText
    $note.SetBounds(24, 178, 412, 20)

    $install = New-Object System.Windows.Forms.Button
    $install.Text = if ($Kind -eq 'Upgrade') { 'Update PowerShell 7' } else { 'Install PowerShell 7' }
    $install.SetBounds(176, 206, 150, 30)
    $install.DialogResult = [System.Windows.Forms.DialogResult]::OK
    $later = New-Object System.Windows.Forms.Button
    $later.Text = 'No thanks'
    $later.SetBounds(336, 206, 100, 30)
    $later.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
    $form.Controls.AddRange([System.Windows.Forms.Control[]]@($heading, $body, $note, $install, $later))
    $form.AcceptButton = $install
    $form.CancelButton = $later
    # The first window after the startup window: take the front, then close that one.
    $form.Add_Shown({ [void](Set-GuiForeground -Handle $form.Handle); Complete-StartupSplash })
    Enable-GuiFormScaling -Form $form
    $answer = $form.ShowDialog()
    $form.Dispose()
    if ($answer -eq [System.Windows.Forms.DialogResult]::OK) { return 'Install' }
    return 'Decline'
}

function Install-PowerShell7 {
    <# .SYNOPSIS
        Installs or updates PowerShell 7 with winget. Returns Success, the installation found afterwards, and a message.
    #>
    param([switch]$Upgrade)
    $requirement = Get-FluentRequirement
    $winget = Get-Command -Name 'winget.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $winget) {
        return [PSCustomObject]@{ Success = $false; Installation = $null; Reason = 'NoWinget'; Message = 'winget (App Installer) is not available on this PC.' }
    }
    $verb = if ($Upgrade) { 'upgrade' } else { 'install' }
    $arguments = "$verb --id Microsoft.PowerShell --exact --source winget --accept-package-agreements --accept-source-agreements --disable-interactivity"
    Write-ActionLog -Message "PowerShell 7 $verb started" -Category 'Host'
    $exitCode = $null
    try {
        $exitCode = Invoke-GuiBackgroundTask -Title 'Share Manager' `
            -Message "Installing PowerShell 7 with winget...`nWindows may ask for permission." `
            -ScriptBlock {
                param($path, $argumentLine)
                $process = Start-Process -FilePath $path -ArgumentList $argumentLine -Wait -PassThru -WindowStyle Hidden
                $process.ExitCode
            } -ArgumentList @($winget.Source, $arguments)
    } catch {
        Write-ActionLog -Message "PowerShell 7 $verb failed to start: $_" -Level WARN -Category 'Host'
    }
    # Judge by what is installed, not by the exit code: winget can return an error while the
    # installer succeeded (or already had), and the new files can appear a moment later.
    $installation = Wait-PowerShell7Installation -TimeoutSeconds $(if ($null -eq $exitCode) { 3 } else { 20 })
    $success = [bool]($installation -and $installation.Version -ge $requirement.PowerShell)
    $level = if ($success) { 'INFO' } else { 'WARN' }
    $outcome = Get-WingetExitDescription -ExitCode $exitCode
    Write-ActionLog -Message "PowerShell 7 $verb finished (exit code: $exitCode, found: $($installation.Version), registered: $((Get-PowerShell7RegisteredLocations) -join '; '))" -Level $level -Category 'Host'
    Write-ActionLog -Message "PowerShell 7 found at: $($installation.Path)" -Level DEBUG -Category 'Host'
    $message = if ($success) { "PowerShell $($installation.Version) is installed." }
        elseif ($installation) { "PowerShell $($installation.Version) is installed, but the Windows 11 look needs $($requirement.PowerShell) or later: $outcome" }
        else { "PowerShell 7 could not be found after installing: $outcome" }
    return [PSCustomObject]@{ Success = $success; Installation = $installation; Reason = $(if ($success) { 'Installed' } else { 'Failed' }); Message = $message }
}

function Invoke-PowerShell7Setup {
    <# .SYNOPSIS
        Installs or updates PowerShell 7 after consent and explains the outcome. Returns $true when it is ready.
    #>
    param([switch]$Upgrade)
    $result = Install-PowerShell7 -Upgrade:$Upgrade
    if ($result.Success) { return $true }
    $helpUrl = 'https://learn.microsoft.com/powershell/scripting/install/installing-powershell-on-windows'
    $answer = Show-GuiMessage -Message "$($result.Message)`n`nOpen the Microsoft download page to install it manually?" `
        -Title 'PowerShell 7' -Buttons YesNo -Icon Warning
    if ($answer -eq 'Yes') { Start-Process $helpUrl }
    return $false
}

function Resolve-GuiHost {
    <# .SYNOPSIS
        Chooses the GUI host and acts on it. Returns Fluent, Standard or Relaunched.
    .DESCRIPTION
        The standard (Classic and Modern) window belongs in Windows PowerShell 5.1, as before 2.7:
        when PowerShell 7 would show it, for example after switching away from the Windows 11 style,
        the GUI moves to 5.1. -NoHostSwitch keeps it here, so a process started by a host switch
        never switches back.
    #>
    param([switch]$AllowOffer, [switch]$NoHostSwitch, [string]$Theme, [string]$Edition = $PSVersionTable.PSEdition)
    $choice = Select-GuiHost -AllowOffer:$AllowOffer -NoHostSwitch:$NoHostSwitch -Theme $Theme
    if ($choice -eq 'Standard' -and $Edition -eq 'Core' -and -not $NoHostSwitch) {
        $windowsPowerShell = Get-WindowsPowerShellPath
        if ($windowsPowerShell) {
            Write-ActionLog -Message 'Opening the standard window in Windows PowerShell 5.1' -Category 'Host'
            Write-StartupStep -Text 'Starting Windows PowerShell 5.1 for the standard window'
            Start-ShareManagerProcess -Mode GUI -HostPath $windowsPowerShell -NoHostSwitch
            return 'Relaunched'
        }
    }
    return $choice
}

function Select-GuiHost {
    <# .SYNOPSIS
        Resolve-GuiHost without the move to Windows PowerShell 5.1. Returns Fluent, Standard or Relaunched.
    .PARAMETER AllowOffer
        Ask once to install or update PowerShell 7 when it would enable the Fluent interface.
    .PARAMETER Theme
        Theme to plan for; defaults to the saved preference.
    #>
    param([switch]$AllowOffer, [switch]$NoHostSwitch, [string]$Theme)
    if (-not $Theme) { $Theme = Get-PreferenceValue -Name 'Theme' -Default 'Classic' }
    $pwsh = Get-PowerShell7Installation
    $plan = Get-GuiHostPlan -Theme $Theme -Edition $PSVersionTable.PSEdition -HostVersion $PSVersionTable.PSVersion `
        -WindowsBuild (Get-WindowsBuildNumber) -PowerShell7 $pwsh `
        -PromptState (Get-PreferenceValue -Name 'PowerShell7Prompt' -Default 'Ask') -NoHostSwitch:$NoHostSwitch `
        -FluentStyle (Get-PreferenceValue -Name 'FluentStyle' -Default $true -AsBoolean)
    Write-ActionLog -Message "GUI host plan: $plan" -Level DEBUG -Category 'Host'

    switch ($plan) {
        'Fluent' {
            if (Test-FluentGuiRuntime) { return 'Fluent' }
            return 'Standard'
        }
        'Relaunch' {
            Write-Host "Opening Share Manager in PowerShell $($pwsh.Version)..." -ForegroundColor Cyan
            Write-StartupStep -Text "Starting PowerShell $($pwsh.Version) for the Windows 11 style"
            Start-ShareManagerProcess -Mode GUI -HostPath $pwsh.Path -NoHostSwitch
            return 'Relaunched'
        }
        { $_ -in @('OfferInstall', 'OfferUpgrade') } {
            if (-not $AllowOffer) { return 'Standard' }
            Set-GuiVisualStyle -Theme 'Modern'
            $kind = if ($plan -eq 'OfferUpgrade') { 'Upgrade' } else { 'Install' }
            if ((Show-PowerShell7Offer -Kind $kind -InstalledVersion $(if ($pwsh) { $pwsh.Version })) -ne 'Install') {
                # Modern stays, in the standard look: Preferences then shows what the user sees, and
                # turning the Windows 11 style back on there offers PowerShell 7 again.
                [void](Set-PreferenceValue -Name 'PowerShell7Prompt' -Value 'Declined')
                [void](Set-PreferenceValue -Name 'FluentStyle' -Value $false)
                Write-ActionLog -Message 'PowerShell 7 offer declined; Windows 11 style turned off' -Category 'Host'
                return 'Standard'
            }
            if (-not (Invoke-PowerShell7Setup -Upgrade:($kind -eq 'Upgrade'))) { return 'Standard' }
            $ready = Get-PowerShell7Installation
            [void](Show-GuiMessage -Message 'PowerShell 7 is ready. Share Manager will reopen with the modern interface.' -Title 'Share Manager')
            Write-StartupStep -Text "Starting PowerShell $($ready.Version) for the Windows 11 style"
            Start-ShareManagerProcess -Mode GUI -HostPath $ready.Path -NoHostSwitch
            return 'Relaunched'
        }
        default { return 'Standard' }
    }
}

function Resolve-GuiHostWithHandoff {
    <# .SYNOPSIS
        Resolve-GuiHost, and when it moves the GUI to another process, keeps the startup window until
        that process shows its window. Returns what Resolve-GuiHost returned.
    #>
    param([switch]$AllowOffer, [switch]$NoHostSwitch, [string]$Theme)
    $name = 'Local\ShareManagerStartup_' + [guid]::NewGuid().ToString('N')
    $ready = New-Object System.Threading.EventWaitHandle($false, [System.Threading.EventResetMode]::ManualReset, $name)
    try {
        $env:SM_STARTUP_SIGNAL = $name
        try { $choice = Resolve-GuiHost -AllowOffer:$AllowOffer -NoHostSwitch:$NoHostSwitch -Theme $Theme }
        finally { $env:SM_STARTUP_SIGNAL = $null }
        if ($choice -eq 'Relaunched') { Wait-StartupHandoff -Ready $ready -StatusPath (Get-StartupStatusPath -SignalName $name) }
        return $choice
    } finally {
        $ready.Dispose()
    }
}

function Get-GuiEnvironment {
    <# .SYNOPSIS
        Facts that decide whether a window can be shown: Windows, a remote session, a visible desktop
        (false over SSH, PowerShell remoting, services and tasks that run without a logon) and Windows Forms.
    #>
    $isWindowsHost = ($PSVersionTable.PSEdition -ne 'Core') -or $IsWindows
    $formsError = $null
    if ($isWindowsHost) {
        try { Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop }
        catch { $formsError = $_.Exception.Message }
    }
    return [PSCustomObject]@{
        IsWindows = [bool]$isWindowsHost
        Remote = [bool]$PSSenderInfo
        UserInteractive = [Environment]::UserInteractive
        FormsError = $formsError
    }
}

function Test-GuiAvailability {
    <# .SYNOPSIS
        Whether the GUI can open here. Returns Available and, when it cannot, a Reason for the user.
    #>
    $environment = Get-GuiEnvironment
    $reason = if (-not $environment.IsWindows) { 'the GUI needs Windows' }
        elseif ($environment.Remote) { 'this is a remote PowerShell session' }
        elseif (-not $environment.UserInteractive) { 'this session has no desktop (for example SSH or a scheduled task)' }
        elseif ($environment.FormsError) { 'Windows Forms is not installed (for example Server Core)' }
        else { $null }
    if ($environment.FormsError) {
        Write-ActionLog -Message "Windows Forms could not load: $($environment.FormsError)" -Level DEBUG -Category 'Startup'
    }
    return [PSCustomObject]@{ Available = -not $reason; Reason = $reason }
}

function Start-CliFallback {
    <# .SYNOPSIS
        Starts the CLI when the GUI cannot open, and saves CLI as the startup mode so the next start
        goes there directly.
    #>
    param([Parameter(Mandatory = $true)][string]$Reason, [bool]$NeedsSetup)
    Write-ActionLog -Message "GUI not available ($Reason); starting the CLI" -Level WARN -Category 'Startup'
    $script:UseGUI = $false
    Write-Host ''
    Write-Host "  The GUI is not available: $Reason." -ForegroundColor Yellow
    Write-Host '  Share Manager starts in CLI mode, now and from now on. Change this under Preferences > Start in.' -ForegroundColor Gray
    if ($NeedsSetup) {
        # CLI setup saves CLI as the startup mode.
        if (-not (Initialize-Config-CLI)) { Write-Host 'Setup cancelled. Exiting...' -ForegroundColor Yellow; return }
    } elseif ([string](Get-PreferenceValue -Name 'PreferredMode' -Default 'Prompt') -ne 'CLI') {
        [void](Set-PreferenceValue -Name 'PreferredMode' -Value 'CLI')
    }
    Start-CliMode
}

function Start-GuiMode {
    <# .SYNOPSIS
        Runs setup if needed, then the Fluent interface (PowerShell 7.5+, Modern theme) or the WinForms interface.
        Starts the CLI instead when no window can be shown here.
    #>
    param([bool]$NeedsSetup, [switch]$NoHostSwitch)
    $availability = Test-GuiAvailability
    if (-not $availability.Available) {
        Start-CliFallback -Reason $availability.Reason -NeedsSetup $NeedsSetup
        return
    }
    $script:UseGUI = $true
    # A process that moved the GUI here keeps its startup window open until this one is ready.
    $script:StartupSignalName = $env:SM_STARTUP_SIGNAL
    $env:SM_STARTUP_SIGNAL = $null
    # Windows Terminal keeps its window when asked to hide the console, so open the GUI in a hidden
    # process instead. This one then ends and the terminal tab closes.
    if (Test-TerminalHostedConsole) {
        Write-ActionLog -Message 'Opening the GUI in a separate process so the terminal window closes' -Category 'Startup'
        if ($NoHostSwitch) { Start-ShareManagerProcess -Mode GUI -HostPath (Get-PowerShellHostPath) -NoHostSwitch }
        else { Start-ShareManagerProcess -Mode GUI }
        return
    }
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    if (-not $script:StartupSignalName) { Start-StartupSplash }

    try {
        # In a process started by another one, the first step also says that this one is running.
        Write-StartupStep -Text $(if ($script:StartupSignalName) { "PowerShell $($PSVersionTable.PSVersion) is running; choosing the window" } else { 'Choosing the window style' })
        # Move to PowerShell 7 before setup when it is installed. GUI setup defaults to Modern.
        $planTheme = if ($NeedsSetup) { 'Modern' } else { $null }
        $hostChoice = Resolve-GuiHostWithHandoff -NoHostSwitch:$NoHostSwitch -Theme $planTheme
        if ($hostChoice -eq 'Relaunched') { return }
        if ($hostChoice -eq 'Fluent') {
            Write-StartupStep -Text 'Loading WPF and the Windows 11 theme'
            Initialize-FluentGuiRuntime
        }
        # Load the background runner while setup or the main window is prepared.
        Write-StartupStep -Text 'Starting the background runner'
        Start-GuiRunner

        if ($NeedsSetup) {
            # The setup window closes the startup window once it is shown.
            if (-not (Initialize-Config-GUI)) {
                Write-Host "Setup cancelled. Exiting..." -ForegroundColor Yellow
                return
            }
        }
        if ($hostChoice -ne 'Fluent') {
            $hostChoice = Resolve-GuiHostWithHandoff -NoHostSwitch:$NoHostSwitch -AllowOffer
            if ($hostChoice -eq 'Relaunched') { return }
            if ($hostChoice -eq 'Fluent') { Initialize-FluentGuiRuntime }
        }
        # Ensure automap scripts exist and match this version when persistent mapping is enabled.
        if (Get-PreferenceValue -Name "PersistentMapping" -Default $false -AsBoolean) {
            Write-StartupStep -Text 'Checking reconnect at logon'
            Install-LogonScript -Silent
        }

        $theme = Get-PreferenceValue -Name 'Theme' -Default 'Classic'
        if ($hostChoice -eq 'Fluent' -and $theme -eq 'Modern') {
            if (Show-FluentGUI) { return }
            Write-ActionLog -Message "Using the standard interface because the Fluent interface could not load" -Level WARN -Category 'GUI'
        }
        # Classic theme or fallback: WinForms dialogs, with Windows message boxes.
        $script:GuiFlavor = 'WinForms'
        Show-GUI
    } catch {
        # The GUI runs in a hidden console: without this, a window that cannot open fails silently.
        Write-ActionLog -Message "The GUI could not open: $($_.Exception.Message)" -Level ERROR -Category 'GUI' -Data @{ line = $_.InvocationInfo.ScriptLineNumber }
        Complete-StartupSplash
        try {
            [void](Show-GuiMessage -Message "Share Manager could not open its window:`n`n$($_.Exception.Message)`n`nThe log has the details. You can still use the CLI: start Share Manager with -StartupMode CLI." -Title 'Share Manager' -Icon Error)
        } catch {
            Write-ActionLog -Message "Could not show the GUI error message: $_" -Level DEBUG -Category 'GUI'
        }
    } finally {
        # The main window closes it when shown; this covers setup, errors and early exits.
        Complete-StartupSplash
    }
}

function Open-ShareManagerDocumentation {
    <# .SYNOPSIS
        Opens the online documentation in the default browser. Returns $true when it was handed to
        the browser, $false otherwise (no browser, blocked by policy); the caller then shows the URL.
    #>
    try {
        Start-Process -FilePath $script:DocumentationUrl -ErrorAction Stop
        Write-ActionLog -Message 'Opened the documentation' -Level DEBUG -Category 'Help'
        return $true
    } catch {
        Write-ActionLog -Message "Could not open the documentation: $($_.Exception.Message)" -Level WARN -Category 'Help'
        return $false
    }
}

#endregion

#region Credential Form

function Confirm-ShareCredential {
    param([string]$Username, [switch]$Gui, [switch]$KeepExisting, [switch]$ReplaceExisting, [string]$ShareId, [switch]$ReturnToReview)
    $Username = $Username.Trim()
    if (-not $Username) { return $false }
    $existing = Get-CredentialForShare -Username $Username
    if ($existing -and $KeepExisting -and -not $ReplaceExisting) { return $true }
    $linked = @((Get-ShareConfiguration) | Where-Object { $_.Username -eq $Username -and (-not $ShareId -or $_.Id -ne $ShareId) } | ForEach-Object { $_.Name })
    $usage = if ($linked.Count) { "Used by: " + ($linked -join ', ') } else { 'No existing shares use this username.' }
    if ($existing -and $ReplaceExisting) {
        $question = "Replace the saved password for $Username ?`n`n$usage"
        if ($linked.Count -eq 0) {
            # The explicit change-password action is sufficient for an unshared credential.
        } elseif ($Gui) {
            if ((Show-GuiMessage -Message ($question) -Title ('Replace Shared Password') -Buttons 'YesNo' -Icon 'Warning') -ne 'Yes') { return $false }
        } else {
            Write-Host "  $usage" -ForegroundColor Yellow
            if ((Read-CliPrompt "  Replace the saved password for $Username for all linked shares? (Y/N) [N]") -ne 'Y') { return $false }
        }
    } elseif ($existing) {
        if ($Gui) {
            $answer = (Show-GuiMessage -Message ("A password is already saved for $Username. Use it for this share, or replace it for every share that uses $Username?`n`n$usage") -Title ('Saved password found') -Buttons 'YesNoCancel' -Icon 'Question' -YesText 'Use saved password' -NoText 'Replace password')
            if ($answer -eq 'Yes') { return $true }
            if ($answer -ne 'No') { return $false }
        } else {
            Write-Host "  $usage" -ForegroundColor Gray
            do { $answer = Read-CliPrompt "  Credential for $Username - reuse [R], replace for all linked shares [U], cancel [C] (default R)" } while ($answer -notmatch '^(|R|U|C)$')
            if ($answer -eq '' -or $answer -eq 'R') { return $true }
            if ($answer -eq 'C') { return $false }
        }
    } elseif ($linked.Count) {
        if ($Gui) {
            if ((Show-GuiMessage -Message ("Saving a password for $Username also affects these shares:`n$usage`n`nContinue?") -Title ('Shared Credential') -Buttons 'YesNo' -Icon 'Warning') -ne 'Yes') { return $false }
        } else {
            Write-Host "  $usage" -ForegroundColor Yellow
            if ((Read-CliPrompt '  Save a password for all these shares? (Y/N) [N]') -ne 'Y') { return $false }
        }
    }
    if ($Gui) {
        $credential = Show-CredentialForm -Username $Username -Message "Credential for $Username"
        if (-not $credential) { return $false }
        if ($credential.UserName -ne $Username) {
            [void](Show-GuiMessage -Message ('Change the username in the share dialog first, then save again.') -Title ('Username Changed') -Icon None)
            return $false
        }
    } else {
        $passwordPrompt = if ($existing) { '  New password (Enter keeps existing): ' } elseif ($ReturnToReview) { '  Password (Enter returns to review): ' } else { '  Password (empty cancels): ' }
        $password = Read-Password $passwordPrompt
        if (-not $password -or $password.Length -eq 0) {
            if ($existing) {
                Write-Host '  Password unchanged.' -ForegroundColor Gray
                return $true
            }
            return $false
        }
        $credential = New-Object System.Management.Automation.PSCredential($Username, $password)
    }
    return (Save-Credential -Credential $credential -PassThru)
}

function Get-RecentUsernames {
    <#
    .SYNOPSIS
        Gets list of recently used usernames from credential store
    #>
    $store = Import-CredentialStore
    if ($store -and $store.Entries) {
        return @($store.Entries | Select-Object -ExpandProperty Username | Sort-Object -Unique)
    }
    return @()
}

function Show-CredentialForm {
    param(
        [string]$Username = "",
        [string]$Message = "Enter credentials",
        [switch]$ShowUsernameDropdown
    )
    if ($script:GuiFlavor -eq 'Fluent') {
        return (Show-FluentCredentialPrompt -Username $Username -Message $Message -ShowUsernameDropdown:$ShowUsernameDropdown)
    }
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    $form = New-Object System.Windows.Forms.Form
    $form.Text = $Message
    $form.StartPosition = "CenterParent"
    $form.FormBorderStyle = "FixedDialog"
    $form.MaximizeBox = $false
    $form.MinimizeBox = $false
    $form.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $form.SuspendLayout()
    $layout = New-GuiDialogLayout -Form $form -MinimumWidth 320

    # Labels and fields in two columns; the fields take the remaining width.
    $fields = New-Object System.Windows.Forms.TableLayoutPanel
    $fields.ColumnCount = 2
    $fields.AutoSize = $true
    $fields.AutoSizeMode = [System.Windows.Forms.AutoSizeMode]::GrowAndShrink
    $fields.Dock = [System.Windows.Forms.DockStyle]::Fill
    [void]$fields.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::AutoSize)))
    [void]$fields.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 100)))

    $lblUser = New-Object System.Windows.Forms.Label
    $lblUser.Text = "Username:"
    $lblUser.AutoSize = $true
    $lblUser.Anchor = [System.Windows.Forms.AnchorStyles]::Left

    # Use ComboBox for smart username suggestions
    $txtUser = New-Object System.Windows.Forms.ComboBox
    $txtUser.Dock = [System.Windows.Forms.DockStyle]::Fill
    $txtUser.MinimumSize = New-Object System.Drawing.Size(220, 0)
    $txtUser.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDown
    $txtUser.AutoCompleteMode = [System.Windows.Forms.AutoCompleteMode]::SuggestAppend
    $txtUser.AutoCompleteSource = [System.Windows.Forms.AutoCompleteSource]::ListItems
    if ($ShowUsernameDropdown) {
        foreach ($user in @(Get-RecentUsernames)) { [void]$txtUser.Items.Add($user) }
    }
    if ($Username) { $txtUser.Text = $Username }

    $lblPass = New-Object System.Windows.Forms.Label
    $lblPass.Text = "Password:"
    $lblPass.AutoSize = $true
    $lblPass.Anchor = [System.Windows.Forms.AnchorStyles]::Left

    $txtPass = New-Object System.Windows.Forms.TextBox
    $txtPass.Dock = [System.Windows.Forms.DockStyle]::Fill
    $txtPass.UseSystemPasswordChar = $true

    $fields.Controls.Add($lblUser, 0, 0)
    $fields.Controls.Add($txtUser, 1, 0)
    $fields.Controls.Add($lblPass, 0, 1)
    $fields.Controls.Add($txtPass, 1, 1)
    $layout.Controls.Add($fields)

    $buttons = New-GuiFlowPanel -Direction RightToLeft
    $buttons.Dock = [System.Windows.Forms.DockStyle]::Fill
    $buttons.Margin = New-Object System.Windows.Forms.Padding(0, 12, 0, 0)
    $btnCancel = New-GuiDialogButton -Text 'Cancel'
    $btnCancel.Add_Click({ $form.Tag = $null; $form.Close() })
    $btnOK = New-GuiDialogButton -Text 'OK'
    $okHandler = {
        if ([string]::IsNullOrWhiteSpace($txtUser.Text) -or [string]::IsNullOrWhiteSpace($txtPass.Text)) {
            [void](Show-GuiMessage -Message ("Username and password cannot be blank.") -Title ($form.Text) -Buttons 'OK' -Icon 'Warning')
            return
        }
        $form.Tag = @($txtUser.Text, $txtPass.Text)
        $form.Close()
    }
    $btnOK.Add_Click($okHandler)
    $buttons.Controls.Add($btnCancel)
    $buttons.Controls.Add($btnOK)
    $layout.Controls.Add($buttons)
    $form.CancelButton = $btnCancel

    # Add Ctrl+A and Enter key support
    Add-CtrlASupport -TextBox $txtUser -NextControl $txtPass
    Add-CtrlASupport -TextBox $txtPass -NextControl $btnOK
    # Enter in the password box saves.
    $txtPass.Add_KeyDown({
        if ($_.KeyCode -eq 'Enter') {
            $btnOK.PerformClick()
        }
    })
    # Start in the password box when the username is known.
    if ($Username) { $form.Add_Shown({ $txtPass.Focus() }) }

    $form.ResumeLayout($true)
    Enable-GuiFormScaling -Form $form
    [void]$form.ShowDialog()
    $tag = $form.Tag
    $form.Dispose()
    if ($null -ne $tag) {
        $secure = ConvertTo-SecureString $tag[1] -AsPlainText -Force
        return New-Object System.Management.Automation.PSCredential($tag[0], $secure)
    }
    return $null
}

#endregion

#region CLI Interface

function Resolve-CliPrefix {
    param([string]$InputText, [hashtable]$Commands)
    if ([string]::IsNullOrWhiteSpace($InputText)) { return $null }
    $value = $InputText.Trim().ToLowerInvariant() -replace '\s+', '-'
    $matchingNames = @($Commands.Keys | Where-Object {
        if ($value -match '^[a-z]+-[a-z]+$' -and $_ -match '^[a-z]+-[a-z]+$') {
            $requestedParts = $value.Split('-')
            $parts = $_.Split('-')
            $requestedParts[0].Length -ge 3 -and $requestedParts[1].Length -ge 1 -and
                $parts[0].StartsWith($requestedParts[0]) -and $parts[1].StartsWith($requestedParts[1])
        } else {
            $value.Length -ge 2 -and $_ -notmatch '-all$' -and $_.StartsWith($value)
        }
    })
    if ($matchingNames.Count -eq 1) { return $Commands[$matchingNames[0]] }
    return $null
}

function Resolve-CliCommand {
    param([string]$InputText)
    if ($null -eq $InputText) { return $null }
    $value = $InputText.Trim().ToLowerInvariant()
    $commands = @{
        '1' = '1'; 'add' = '1'; 'add-share' = '1'
        '2' = '2'; 'manage' = '2'; 'shares' = '2'
        '3' = '3'; 'status' = '3'
        'c' = 'C'; 'connect-all' = 'C'
        'd' = 'D'; 'disconnect-all' = 'D'
        'n' = 'N'; 'reconnect-all' = 'N'
        'p' = 'P'; 'preferences' = 'P'
        'k' = 'K'; 'credentials' = 'K'
        'b' = 'B'; 'backup' = 'B'
        'l' = 'L'; 'logs' = 'L'
        'u' = 'U'; 'updates' = 'U'
        'g' = 'G'; 'gui' = 'G'
        'h' = 'H'; 'help' = 'H'; '?' = 'H'
        'o' = 'O'; 'docs' = 'O'; 'documentation' = 'O'
        'q' = 'Q'; 'quit' = 'Q'; 'exit' = 'Q'
    }
    if ($commands.ContainsKey($value)) { return $commands[$value] }
    return Resolve-CliPrefix -InputText $value -Commands @{
        'add' = '1'; 'manage' = '2'; 'status' = '3'
        'connect-all' = 'C'; 'disconnect-all' = 'D'; 'reconnect-all' = 'N'
        'preferences' = 'P'; 'credentials' = 'K'; 'backup' = 'B'
        'logs' = 'L'; 'updates' = 'U'; 'gui' = 'G'; 'help' = 'H'; 'documentation' = 'O'; 'quit' = 'Q'
    }
}

function Write-CliMenuOption {
    param(
        [string]$Key,
        [string]$Label,
        [string]$Value = '',
        [string]$Indent = '  '
    )
    Write-Host "$Indent$Key" -NoNewline -ForegroundColor Yellow
    Write-Host " $Label" -NoNewline -ForegroundColor Gray
    if ($Value) { Write-Host $Value -ForegroundColor White }
    else { Write-Host '' }
}

function Show-CliHelp {
    param([switch]$NoPause)
    Clear-Host
    Write-Host ''
    Write-Host '  SHARE MANAGER COMMANDS' -ForegroundColor Cyan
    Write-Host '  ----------------------' -ForegroundColor DarkGray
    Write-CliMenuOption -Key 'Shares' -Label '      add, manage, status'
    Write-CliMenuOption -Key 'Connections' -Label ' connect-all, disconnect-all, reconnect-all'
    Write-CliMenuOption -Key 'Settings' -Label '    preferences, credentials'
    Write-CliMenuOption -Key 'Data' -Label '        backup, logs, updates'
    Write-CliMenuOption -Key 'App' -Label '         gui, help, docs, quit'
    Write-Host ''
    Write-Host '  Shortcuts shown on the main screen continue to work.' -ForegroundColor DarkGray
    Write-Host '  Unique prefixes work (stat, pref); bulk commands need all (con a).' -ForegroundColor DarkGray
    Write-Host ''
    if (-not $NoPause) {
        Write-Host '  Press any key to return...' -ForegroundColor DarkGray
        Wait-CliKey
    }
}

function Resolve-CliManageCommand {
    param([string]$InputText)
    if ($null -eq $InputText) { return $null }
    $value = $InputText.Trim().ToLowerInvariant()
    $commands = @{
        's' = 'S'; 'status' = 'S'
        'e' = 'E'; 'edit' = 'E'
        'r' = 'R'; 'remove' = 'R'; 'delete' = 'R'
        'f' = 'F'; 'filter' = 'F'; 'search' = 'F'
        'x' = 'X'; 'batch' = 'X'
        'b' = 'B'; 'back' = 'B'; 'q' = 'B'; 'quit' = 'B'
    }
    if ($commands.ContainsKey($value)) { return $commands[$value] }
    if ($value -match '^\d+$') { return $value }
    return Resolve-CliPrefix -InputText $value -Commands @{
        'status' = 'S'; 'edit' = 'E'; 'remove' = 'R'
        'filter' = 'F'; 'batch' = 'X'; 'back' = 'B'
    }
}

function Select-CliSharesByFilter {
    param([array]$Shares, [string]$FilterText)
    if ([string]::IsNullOrWhiteSpace($FilterText)) { return $Shares }
    $escapedFilter = [WildcardPattern]::Escape($FilterText.Trim())
    return @($Shares | Where-Object {
        $_.Name -like "*$escapedFilter*" -or $_.SharePath -like "*$escapedFilter*" -or $_.DriveLetter -like "*$escapedFilter*"
    })
}

function Test-CliInteractiveInput {
    try {
        return ($Host.Name -eq 'ConsoleHost' -and -not [Console]::IsInputRedirected)
    } catch {
        return $false
    }
}

function Wait-CliKey {
    # Waits for any key; tests replace this function.
    $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')
}

function Read-CliKey {
    return $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')
}

function Write-CliPromptLine {
    param([string]$Text, [int]$CursorIndex, [int]$PreviousLength, [int]$StartLeft, [int]$StartTop, [int]$Width)
    try {
        [Console]::SetCursorPosition($StartLeft, $StartTop)
        Write-Host ($Text + (' ' * [Math]::Max(0, $PreviousLength - $Text.Length))) -NoNewline
        $position = $StartLeft + $CursorIndex
        [Console]::SetCursorPosition(($position % $Width), ($StartTop + [int][Math]::Floor($position / $Width)))
        return $true
    } catch {
        return $false
    }
}

function Read-CliPrompt {
    param([string]$Prompt)
    if (-not (Test-CliInteractiveInput)) {
        if ($PSBoundParameters.ContainsKey('Prompt')) { return Read-Host $Prompt }
        return Read-Host
    }
    if ($Prompt) { Write-Host "${Prompt}: " -NoNewline -ForegroundColor Cyan }
    $value = New-Object System.Text.StringBuilder
    $cursorIndex = 0
    $canPosition = $false
    try {
        $startLeft = [Console]::CursorLeft
        $startTop = [Console]::CursorTop
        $bufferWidth = [Console]::BufferWidth
        $canPosition = ($bufferWidth -gt 0)
    } catch { $canPosition = $false }
    while ($true) {
        $key = Read-CliKey
        switch ($key.VirtualKeyCode) {
            27 {
                Write-Host ''
                throw [System.OperationCanceledException]::new('Input cancelled with Escape')
            }
            13 {
                Write-Host ''
                return $value.ToString()
            }
            8 {
                if ($cursorIndex -gt 0) {
                    $previousLength = $value.Length
                    $null = $value.Remove($cursorIndex - 1, 1)
                    $cursorIndex--
                    if (-not $canPosition -or -not (Write-CliPromptLine -Text $value.ToString() -CursorIndex $cursorIndex -PreviousLength $previousLength -StartLeft $startLeft -StartTop $startTop -Width $bufferWidth)) {
                        Write-Host "`b `b" -NoNewline
                    }
                }
                continue
            }
            37 { if ($canPosition -and $cursorIndex -gt 0) { $cursorIndex--; $null = Write-CliPromptLine -Text $value.ToString() -CursorIndex $cursorIndex -PreviousLength $value.Length -StartLeft $startLeft -StartTop $startTop -Width $bufferWidth }; continue }
            39 { if ($canPosition -and $cursorIndex -lt $value.Length) { $cursorIndex++; $null = Write-CliPromptLine -Text $value.ToString() -CursorIndex $cursorIndex -PreviousLength $value.Length -StartLeft $startLeft -StartTop $startTop -Width $bufferWidth }; continue }
            36 { if ($canPosition) { $cursorIndex = 0; $null = Write-CliPromptLine -Text $value.ToString() -CursorIndex $cursorIndex -PreviousLength $value.Length -StartLeft $startLeft -StartTop $startTop -Width $bufferWidth }; continue }
            35 { if ($canPosition) { $cursorIndex = $value.Length; $null = Write-CliPromptLine -Text $value.ToString() -CursorIndex $cursorIndex -PreviousLength $value.Length -StartLeft $startLeft -StartTop $startTop -Width $bufferWidth }; continue }
            46 {
                if ($canPosition -and $cursorIndex -lt $value.Length) {
                    $previousLength = $value.Length
                    $null = $value.Remove($cursorIndex, 1)
                    $null = Write-CliPromptLine -Text $value.ToString() -CursorIndex $cursorIndex -PreviousLength $previousLength -StartLeft $startLeft -StartTop $startTop -Width $bufferWidth
                }
                continue
            }
        }
        if (-not [char]::IsControl($key.Character)) {
            $previousLength = $value.Length
            if ($canPosition) { $null = $value.Insert($cursorIndex, $key.Character) }
            else { $null = $value.Append($key.Character) }
            $cursorIndex++
            if (-not $canPosition -or -not (Write-CliPromptLine -Text $value.ToString() -CursorIndex $cursorIndex -PreviousLength $previousLength -StartLeft $startLeft -StartTop $startTop -Width $bufferWidth)) {
                Write-Host $key.Character -NoNewline
            }
        }
    }
}

function Get-CliManageTargets {
    param([array]$VisibleShares, [int]$FocusedIndex, [hashtable]$SelectedIds)
    $selected = @($VisibleShares | Where-Object { $SelectedIds.ContainsKey([string]$_.Id) })
    if ($selected.Count -gt 0) { return $selected }
    if ($FocusedIndex -ge 0 -and $FocusedIndex -lt $VisibleShares.Count) {
        return @($VisibleShares[$FocusedIndex])
    }
    return @()
}

function Invoke-CliManageAction {
    param([ValidateSet('C', 'D', 'E', 'R', 'Enable', 'Disable')][string]$Action, [array]$Targets)
    $ids = @($Targets | ForEach-Object { [string]$_.Id })
    $shares = @(Get-ShareConfiguration | Where-Object { $ids -contains [string]$_.Id })
    if ($shares.Count -eq 0) {
        Write-Host '  The selected shares no longer exist. Refresh Manage Shares.' -ForegroundColor Yellow
        return $true
    }
    if ($Action -in @('E', 'R')) {
        if ($shares.Count -ne 1) {
            Write-Host '  Select one share to edit or remove it.' -ForegroundColor Yellow
            return $true
        }
        if ($Action -eq 'E') { Edit-ShareCli -Shares $shares -Direct }
        else { Remove-ShareCli -Shares $shares -Direct }
        return $true
    }

    Write-Host ''
    Write-Host "  $Action $($shares.Count) share(s):" -ForegroundColor Cyan
    foreach ($share in $shares) { Write-Host "    $($share.Name) [$($share.DriveLetter):]" -ForegroundColor Gray }
    if ($shares.Count -gt 1 -or $Action -in @('Enable', 'Disable')) {
        $confirm = Read-CliPrompt '  Continue? (Y/N) [N]'
        if ($confirm -notmatch '^[Yy]$') {
            return $false
        }
    }

    if ($Action -in @('Enable', 'Disable')) {
        $config = Get-CachedConfig -Force
        $enabled = ($Action -eq 'Enable')
        $changed = 0
        foreach ($share in $config.Shares) {
            if ($ids -contains [string]$share.Id -and $share.Enabled -ne $enabled) {
                $share.Enabled = $enabled
                $changed++
            }
        }
        if ($changed -eq 0) { Write-Host '  No changes needed.' -ForegroundColor DarkGray }
        elseif (Save-AllShares -Config $config) {
            Write-Host "  [OK] Updated $changed share(s)." -ForegroundColor Green
        } else { Write-Host '  [X] Could not save changes.' -ForegroundColor Red }
        return $true
    }

    foreach ($share in $shares) {
        if ($Action -eq 'C') {
            if (-not $share.Enabled) {
                Write-Host "  [ ] $($share.Name): disabled" -ForegroundColor Yellow
                continue
            }
            if (Test-ShareConnection -DriveLetter $share.DriveLetter) {
                Write-Host "  [ ] $($share.Name): already connected" -ForegroundColor DarkGray
                continue
            }
            $cred = Get-CredentialForShare -Username $share.Username
            if (-not $cred) {
                Write-Host "  Password needed for $($share.Name) ($($share.Username))." -ForegroundColor Yellow
                $password = Read-Password '  Password: '
                if (-not $password -or $password.Length -eq 0) {
                    Write-Host "  [ ] $($share.Name): skipped" -ForegroundColor Yellow
                    continue
                }
                $cred = New-Object System.Management.Automation.PSCredential($share.Username, $password)
            }
            Write-Host "  Connecting $($share.Name) [$($share.DriveLetter):]..." -ForegroundColor Cyan
            $result = Connect-NetworkShare -SharePath $share.SharePath -DriveLetter $share.DriveLetter -Credential $cred -ReturnStatus -Silent
            if ($result.Success) { Write-Host '  [OK] Mapping succeeded.' -ForegroundColor Green }
            else { Write-Host "  [X] $($result.ErrorMessage)" -ForegroundColor Red }
        } else {
            Write-Host "  Disconnecting $($share.Name) [$($share.DriveLetter):]..." -ForegroundColor Cyan
            $result = Disconnect-NetworkShare -DriveLetter $share.DriveLetter -ReturnStatus -Silent
            if ($result.Success) { Write-Host '  [OK] Disconnected.' -ForegroundColor Green }
            elseif ($result.ErrorType -eq 'NotMapped') { Write-Host '  [ ] Not mapped.' -ForegroundColor DarkGray }
            else { Write-Host "  [X] $($result.ErrorMessage)" -ForegroundColor Red }
        }
    }
    return $true
}

function Show-CliShareDetails {
    param($Share, [bool]$Connected)
    Clear-Host
    Write-Host ''
    Write-Host "  ======[ $($Share.Name) ]======" -ForegroundColor Cyan
    Write-Host "  Drive       $($Share.DriveLetter):" -ForegroundColor White
    Write-Host "  Path        $($Share.SharePath)" -ForegroundColor Gray
    Write-Host "  Connection  $(if ($Connected) { 'Connected' } else { 'Disconnected' })" -ForegroundColor $(if ($Connected) { 'Green' } else { 'Yellow' })
    Write-Host "  Enabled     $($Share.Enabled)" -ForegroundColor Gray
    if ($Share.Description) { Write-Host "  Description $($Share.Description)" -ForegroundColor Gray }
    Write-Host ''
    if ($Share.Enabled -and -not $Connected) { Write-CliMenuOption -Key 'C' -Label 'Connect' }
    if ($Connected) { Write-CliMenuOption -Key 'D' -Label 'Disconnect' }
    Write-CliMenuOption -Key 'E' -Label 'Edit'
    Write-CliMenuOption -Key 'R' -Label 'Remove'
    Write-CliMenuOption -Key 'Esc' -Label 'Back'
    $key = Read-CliKey
    if ($key.VirtualKeyCode -eq 27) { return $null }
    $action = [string]$key.Character
    if ($action -match '^[cder]$') {
        if ($action -eq 'c' -and ($Connected -or -not $Share.Enabled)) { return $null }
        if ($action -eq 'd' -and -not $Connected) { return $null }
        return $action.ToUpperInvariant()
    }
    return $null
}

function Show-CliManageHelp {
    Clear-Host
    Write-Host ''
    Write-Host '  MANAGE SHARES - KEYS' -ForegroundColor Cyan
    Write-CliMenuOption -Key 'Up/Down' -Label '   Move focus'
    Write-CliMenuOption -Key 'Enter' -Label '     Open focused share'
    Write-CliMenuOption -Key 'Space' -Label '     Select or unselect focused share'
    Write-CliMenuOption -Key 'A / U' -Label '     Select all shown / clear selection'
    Write-CliMenuOption -Key 'C / D' -Label '     Connect / disconnect selected shares'
    Write-CliMenuOption -Key 'X' -Label '         Enable or disable selected shares'
    Write-CliMenuOption -Key 'E / R' -Label '     Edit or remove one selected share'
    Write-CliMenuOption -Key '/' -Label '         Search by name, path, or drive'
    Write-CliMenuOption -Key 'S / T' -Label '     Status / refresh connection states'
    Write-CliMenuOption -Key ':' -Label '         Switch to the numbered menu'
    Write-CliMenuOption -Key 'Esc' -Label '       Return to the main menu'
    Write-Host ''
    Write-Host '  Press any key to return...' -ForegroundColor DarkGray
    $null = Read-CliKey
}

function Show-CliInteractiveManageShares {
    $filterText = ''
    $selectedIds = @{}
    $focusedIndex = 0
    $statusCache = @{}
    while ($true) {
        $allShares = @(Get-ShareConfiguration)
        $shares = @(Select-CliSharesByFilter -Shares $allShares -FilterText $filterText)
        if ($shares.Count -eq 0 -and $allShares.Count -eq 0) {
            Write-Host '  No shares configured. Add one from the main menu.' -ForegroundColor Yellow
            Write-Host '  Press any key to return...' -ForegroundColor DarkGray
            $null = Read-CliKey
            return $true
        }
        if ($focusedIndex -ge $shares.Count) { $focusedIndex = [Math]::Max(0, $shares.Count - 1) }
        $windowHeight = 25
        try { $windowHeight = [Math]::Max(12, [Console]::WindowHeight) } catch { $windowHeight = 25 }
        $pageSize = [Math]::Max(1, [int][Math]::Floor(($windowHeight - 11) / 2))
        $pageStart = [int][Math]::Floor($focusedIndex / $pageSize) * $pageSize
        $pageEnd = [Math]::Min($shares.Count, $pageStart + $pageSize)
        for ($i = $pageStart; $i -lt $pageEnd; $i++) {
            $share = $shares[$i]
            $id = [string]$share.Id
            if (-not $statusCache.ContainsKey($id)) {
                $statusCache[$id] = [bool](Test-ShareConnection -DriveLetter $share.DriveLetter)
            }
        }
        $visibleIds = @($shares | ForEach-Object { [string]$_.Id })
        foreach ($id in @($selectedIds.Keys)) {
            if ($visibleIds -notcontains $id) { $selectedIds.Remove($id) }
        }
        $selectedShares = @($shares | Where-Object { $selectedIds.ContainsKey([string]$_.Id) })
        foreach ($share in $selectedShares) {
            $id = [string]$share.Id
            if (-not $statusCache.ContainsKey($id)) {
                $statusCache[$id] = [bool](Test-ShareConnection -DriveLetter $share.DriveLetter)
            }
        }
        $canConnect = @($selectedShares | Where-Object { $_.Enabled -and -not $statusCache[[string]$_.Id] }).Count -gt 0
        Clear-Host
        Write-Host ''
        Write-Host "  MANAGE SHARES  ($($shares.Count) shown)" -ForegroundColor Cyan
        if ($filterText) { Write-Host "  Search: $filterText" -ForegroundColor Yellow }
        if ($shares.Count -gt $pageSize) { Write-Host "  Rows $($pageStart + 1)-$pageEnd of $($shares.Count)" -ForegroundColor DarkGray }
        Write-Host ''
        if ($shares.Count -eq 0) { Write-Host '  No matching shares. Press / to search again.' -ForegroundColor Yellow }
        for ($i = $pageStart; $i -lt $pageEnd; $i++) {
            $share = $shares[$i]
            $id = [string]$share.Id
            $cursor = if ($i -eq $focusedIndex) { '>' } else { ' ' }
            $mark = if ($selectedIds.ContainsKey($id)) { '[x]' } else { '[ ]' }
            $state = if (-not $share.Enabled) { 'Disabled' } elseif ($statusCache[$id]) { 'Connected' } else { 'Disconnected' }
            $nameColor = if (-not $share.Enabled) { 'DarkGray' } elseif ($i -eq $focusedIndex) { 'White' } else { 'Gray' }
            $stateColor = if (-not $share.Enabled) { 'DarkGray' } elseif ($statusCache[$id]) { 'Green' } else { 'Yellow' }
            Write-Host "  $cursor " -NoNewline -ForegroundColor $(if ($i -eq $focusedIndex) { 'Cyan' } else { 'DarkGray' })
            Write-Host "$mark " -NoNewline -ForegroundColor $(if ($selectedIds.ContainsKey($id)) { 'Yellow' } else { 'DarkGray' })
            Write-Host "$($share.Name) [$($share.DriveLetter):]  " -NoNewline -ForegroundColor $nameColor
            Write-Host $state -ForegroundColor $stateColor
            Write-Host "          $($share.SharePath)" -ForegroundColor DarkGray
        }
        Write-Host ''
        if ($selectedIds.Count -gt 0) {
            Write-Host "  $($selectedIds.Count) selected" -ForegroundColor Cyan
            if ($canConnect) {
                Write-Host '  C' -NoNewline -ForegroundColor Yellow
                Write-Host ' Connect   ' -NoNewline -ForegroundColor Gray
            } else { Write-Host '  ' -NoNewline }
            Write-Host 'D' -NoNewline -ForegroundColor Yellow
            Write-Host ' Disconnect   ' -NoNewline -ForegroundColor Gray
            Write-Host 'X' -NoNewline -ForegroundColor Yellow
            Write-Host ' Enable/disable' -ForegroundColor Gray
            if ($selectedIds.Count -eq 1) {
                Write-Host '  E' -NoNewline -ForegroundColor Yellow
                Write-Host ' Edit   ' -NoNewline -ForegroundColor Gray
                Write-Host 'R' -NoNewline -ForegroundColor Yellow
                Write-Host ' Remove' -ForegroundColor Gray
            }
        }
        Write-Host '  Up/Down' -NoNewline -ForegroundColor Yellow
        Write-Host ' Move   ' -NoNewline -ForegroundColor Gray
        Write-Host 'Enter' -NoNewline -ForegroundColor Yellow
        Write-Host ' Open   ' -NoNewline -ForegroundColor Gray
        Write-Host 'Space' -NoNewline -ForegroundColor Yellow
        Write-Host ' Select   ' -NoNewline -ForegroundColor Gray
        Write-Host '/' -NoNewline -ForegroundColor Yellow
        Write-Host ' Search' -ForegroundColor Gray
        Write-Host '  Esc' -NoNewline -ForegroundColor Yellow
        Write-Host ' Back       ' -NoNewline -ForegroundColor Gray
        Write-Host '?' -NoNewline -ForegroundColor Yellow
        Write-Host ' More' -ForegroundColor Gray
        try { $key = Read-CliKey }
        catch { return $false }
        switch ($key.VirtualKeyCode) {
            38 { if ($focusedIndex -gt 0) { $focusedIndex-- }; continue }
            40 { if ($focusedIndex -lt $shares.Count - 1) { $focusedIndex++ }; continue }
            27 { return $true }
            13 {
                if ($shares.Count -eq 0) { continue }
                $share = $shares[$focusedIndex]
                $action = Show-CliShareDetails -Share $share -Connected $statusCache[[string]$share.Id]
                if ($action) {
                    try { $shouldPause = Invoke-CliManageAction -Action $action -Targets @($share) }
                    catch [System.OperationCanceledException] { continue }
                    if ($shouldPause) {
                        Write-Host '  Press any key to return...' -ForegroundColor DarkGray
                        $null = Read-CliKey
                    }
                    $statusCache = @{}
                }
                continue
            }
            32 {
                if ($shares.Count -gt 0) {
                    $id = [string]$shares[$focusedIndex].Id
                    if ($selectedIds.ContainsKey($id)) { $selectedIds.Remove($id) }
                    else { $selectedIds[$id] = $true }
                }
                continue
            }
        }
        $letter = ([string]$key.Character).ToUpperInvariant()
        if ($letter -eq 'B') { return $true }
        if ($letter -eq '?') { Show-CliManageHelp; continue }
        if ($letter -eq ':') { return $false }
        if ($letter -eq '/') {
            try { $filterText = (Read-CliPrompt '  Search by name, path, or drive (blank clears)').Trim() }
            catch [System.OperationCanceledException] { continue }
            $focusedIndex = 0
            $selectedIds = @{}
            continue
        }
        if ($letter -eq 'A') {
            foreach ($share in $shares) { $selectedIds[[string]$share.Id] = $true }
            continue
        }
        if ($letter -eq 'U') { $selectedIds = @{}; continue }
        if ($letter -eq 'T') { $statusCache = @{}; continue }
        if ($letter -eq 'S') {
            Show-ShareStatusCli
            Write-Host '  Press any key to return...' -ForegroundColor DarkGray
            $null = Read-CliKey
            continue
        }
        if ($letter -notin @('C', 'D', 'E', 'R', 'X')) { continue }
        if ($selectedIds.Count -eq 0) { continue }
        if ($letter -eq 'C' -and -not $canConnect) { continue }
        $targets = @(Get-CliManageTargets -VisibleShares $shares -FocusedIndex $focusedIndex -SelectedIds $selectedIds)
        if ($targets.Count -eq 0) { continue }
        if ($letter -eq 'X') {
            $hasDisabled = @($targets | Where-Object { -not $_.Enabled }).Count -gt 0
            $hasEnabled = @($targets | Where-Object { $_.Enabled }).Count -gt 0
            if ($hasDisabled) { Write-CliMenuOption -Key '1' -Label 'Enable selected' }
            if ($hasEnabled) { Write-CliMenuOption -Key '2' -Label 'Disable selected' }
            Write-CliMenuOption -Key 'Esc' -Label 'Cancel'
            $operation = Read-CliKey
            try {
                if ($operation.Character -eq '1' -and $hasDisabled) { $shouldPause = Invoke-CliManageAction -Action Enable -Targets $targets }
                elseif ($operation.Character -eq '2' -and $hasEnabled) { $shouldPause = Invoke-CliManageAction -Action Disable -Targets $targets }
                else { continue }
            } catch [System.OperationCanceledException] { continue }
        } else {
            try { $shouldPause = Invoke-CliManageAction -Action $letter -Targets $targets }
            catch [System.OperationCanceledException] { continue }
        }
        if ($shouldPause) {
            Write-Host '  Press any key to return...' -ForegroundColor DarkGray
            $null = Read-CliKey
        }
        $statusCache = @{}
        $selectedIds = @{}
    }
}

function Start-CliMode {
    Write-ActionLog -Message "Entering CLI mode" -Level INFO -Category 'Startup'
    Set-TerminalBlackBackground
    
    # Migrate legacy config if needed
    Convert-LegacyConfig
    
    # Ensure automap scripts exist if persistent mapping is enabled
    $persistent = Get-PreferenceValue -Name "PersistentMapping" -Default $false -AsBoolean
    if ($persistent) {
        # Always call Install-LogonScript to ensure scripts are up-to-date
        Install-LogonScript -Silent
    }
    
    do {
        Show-CLI-Menu
        Write-Host ''
        Write-Host '  Choice (Esc quits): ' -NoNewline -ForegroundColor Cyan
        try { $rawChoice = Read-CliPrompt }
        catch [System.OperationCanceledException] {
            Write-ActionLog -Message 'User exited CLI mode with Escape' -Level INFO -Category 'Startup'
            return
        }
        $choice = Resolve-CliCommand -InputText $rawChoice
        
        Write-Host ""
        
    # Auto-continue actions that don't need user confirmation
    $autoContinue = @("L","1","2","C","D","N")
        
        try {
        switch ($choice) {
            # Quick Actions
            "C" { 
                # Check if any shares are disconnected
                $shares = @(Get-ShareConfiguration | Where-Object { $_.Enabled })
                $hasDisconnected = $false
                foreach ($share in $shares) {
                    if (-not (Test-ShareConnection -DriveLetter $share.DriveLetter)) {
                        $hasDisconnected = $true
                        break
                    }
                }
                if ($hasDisconnected) {
                    Connect-AllSharesCli
                } else {
                    Write-Host "  All shares are already connected." -ForegroundColor DarkGray
                    Start-Sleep -Seconds 1
                }
            }
            "D" { 
                Disconnect-AllSharesCli
            }
            "N" { 
                # Check if any shares are connected or can be connected
                $shares = @(Get-ShareConfiguration | Where-Object { $_.Enabled })
                if ($shares.Count -gt 0) {
                        Reset-AllSharesCli
                } else {
                    Write-Host "  No enabled shares configured." -ForegroundColor DarkGray
                    Start-Sleep -Seconds 1
                }
            }
            
            # Manage Shares
            "1" { Add-NewShareCli }
            "2" { Show-ManageSharesMenu }
            "3" { 
                Show-ShareStatusCli
                Write-Host ""
                Write-Host "  Press any key..." -ForegroundColor DarkGray
                Wait-CliKey
            }
            
            # Settings & Tools
            "P" { Set-CliPreferences }
            "K" { Update-CliCredentialsMenu }
            "B" { Import-ExportConfigCli }
            "U" { Update-ShareManager }
            "L" { 
                Write-Host "`n=== Log Menu ===" -ForegroundColor Cyan
                Write-CliMenuOption -Key '1.' -Label 'Open Log File'
                Write-CliMenuOption -Key '2.' -Label 'Query Events'
                Write-CliMenuOption -Key '3.' -Label 'Back'
                $logChoice = Read-CliPrompt "Select (1-3)"
                switch ($logChoice) {
                    "1" { Invoke-LogFileOpen -Prompt; Start-Sleep -Seconds 1 }
                    "2" {
                        Write-Host "`n=== Query Log Events ===" -ForegroundColor Cyan
                        Write-Host "Category filter (leave blank for all):"
                        Write-Host "  Config, Credentials, BackupRestore, Migration, Mapping, Log, Startup, AutoMap" -ForegroundColor Gray
                        $cat = Read-CliPrompt "Category"
                        
                        Write-Host "`nLevel filter (leave blank for all):"
                        Write-Host "  DEBUG, INFO, WARN, ERROR" -ForegroundColor Gray
                        $lvl = Read-CliPrompt "Level"
                        
                        $lastN = Read-CliPrompt "Show last N events (leave blank for all)"
                        
                        $params = @{}
                        if (-not [string]::IsNullOrWhiteSpace($cat)) { $params['Category'] = $cat.Trim() }
                        if (-not [string]::IsNullOrWhiteSpace($lvl)) {
                            # Accept the start of a level name, such as warn, warning or err.
                            $levelMatch = @('DEBUG', 'INFO', 'WARN', 'ERROR') | Where-Object { $lvl.Trim().ToUpperInvariant().StartsWith($_) -or $_.StartsWith($lvl.Trim().ToUpperInvariant()) } | Select-Object -First 1
                            if ($levelMatch) { $params['Level'] = $levelMatch }
                            else { Write-Host "  Unknown level '$($lvl.Trim())'; showing all levels." -ForegroundColor Yellow }
                        }
                        if ($lastN -match '^\d+$') { $params['Last'] = [int]$lastN }
                        
                        Write-Host ""
                        Get-LogEvents @params
                        Write-Host ""
                        Write-Host "  Press any key to continue..." -ForegroundColor DarkGray
                        Wait-CliKey
                    }
                    default { }
                }
            }
            
            "H" { Show-CliHelp }
            "O" {
                Write-Host ''
                if (Open-ShareManagerDocumentation) {
                    Write-Host '  Opened the documentation in your web browser.' -ForegroundColor Green
                } else {
                    Write-Host '  Could not open a web browser. The documentation is at:' -ForegroundColor Yellow
                }
                Write-Host "  $($script:DocumentationUrl)" -ForegroundColor Cyan
                Write-Host '  Press any key to continue...' -ForegroundColor DarkGray
                Wait-CliKey
            }

            # Navigation
            "G" {
                Write-Host "  Switching to GUI mode..." -ForegroundColor Cyan
                Write-ActionLog -Message "Switching from CLI to GUI mode" -Level INFO -Category 'Startup'
                Start-ShareManagerProcess -Mode GUI
                exit
            }
            "Q" { 
                Write-ActionLog -Message "User exited CLI mode" -Level INFO -Category 'Startup'
                exit 
            }
            
            default { 
                if ([string]::IsNullOrWhiteSpace($rawChoice)) {
                    Write-Host "  Enter a command, or type 'help' to see available commands." -ForegroundColor Yellow
                } else {
                    Write-Host "  Unknown choice '$($rawChoice.Trim())'. Enter a shown key or type help." -ForegroundColor Red
                }
                Write-Host "  Press any key to continue..." -ForegroundColor DarkGray
                Wait-CliKey
            }
        }
        
        # Only pause for actions that need it (skip for actions with their own pause)
        if ($choice -and $choice -notin @("Q", "G", "H", "3", "B", "P", "K", "D", "C", "N") + $autoContinue) {
            Write-Host ""
            Write-Host "  Press any key..." -ForegroundColor DarkGray
            Wait-CliKey
        }
        } catch [System.OperationCanceledException] {
            continue
        } catch {
            # One failing action must not end the CLI: report it and return to the menu.
            Write-ActionLog -Message "CLI action '$choice' failed: $($_.Exception.Message)" -Level ERROR -Category 'CLI'
            Write-Host ''
            Write-Host "  [X] Something went wrong: $($_.Exception.Message)" -ForegroundColor Red
            Write-Host '  Press any key to return to the menu...' -ForegroundColor DarkGray
            try { Wait-CliKey } catch { return }
        }
    } while ($true)
}

function Show-ManageSharesMenu {
    <#
    .SYNOPSIS
        Shows submenu for managing existing shares with filtering and batch operations
    #>
    if (Test-CliInteractiveInput) {
        if (Show-CliInteractiveManageShares) { return }
    }
    $filterText = ""
    
    do {
        Clear-Host
        Write-Host ""
        Write-Host "  ======[ MANAGE SHARES ]======" -ForegroundColor Cyan
        
    $allShares = @(Get-ShareConfiguration)
        
        if ($allShares.Count -eq 0) {
            Write-Host "  No shares configured." -ForegroundColor Yellow
            Write-Host "  Add a share from the main menu to get started." -ForegroundColor DarkGray
            Write-Host "  Press any key to return..." -ForegroundColor DarkGray
            Wait-CliKey
            return
        }
        
        # Apply filter if set
        if ($filterText) {
            $shares = @(Select-CliSharesByFilter -Shares $allShares -FilterText $filterText)
            Write-Host ""
            Write-Host "  Filter: " -NoNewline -ForegroundColor Yellow
            Write-Host "'$filterText'" -ForegroundColor White
            Write-Host "  Showing $($shares.Count) of $($allShares.Count) shares" -ForegroundColor DarkGray
        } else {
            $shares = $allShares
        }
        
        if ($shares.Count -eq 0) {
            Write-Host ""
            Write-Host "  No shares match filter." -ForegroundColor Yellow
            Write-Host ""
            Write-Host "  F" -NoNewline -ForegroundColor Yellow
            Write-Host " - Clear Filter  " -NoNewline -ForegroundColor Gray
            Write-Host "B" -NoNewline -ForegroundColor Yellow
            Write-Host " - Back" -ForegroundColor Gray
            Write-Host ""
            Write-Host "  Manage choice: " -NoNewline -ForegroundColor Cyan
            $rawChoice = Read-CliPrompt
            $choice = Resolve-CliManageCommand -InputText $rawChoice
            
            if ($choice -eq "F") { $filterText = "" }
            elseif ($choice -eq "B") { return }
            continue
        }
        
        Write-Host ""
        Write-Host "  Status  #  Name" -ForegroundColor DarkGray
        Write-Host "  ------  -- ----" -ForegroundColor DarkGray
        # Show shares with quick actions
        $index = 1
        foreach ($share in $shares) {
            $connected = Test-ShareConnection -DriveLetter $share.DriveLetter
            $statusText = if ($connected) { "MAPPED" } else { " ---- " }
            $statusColor = if ($connected) { "Green" } else { "DarkGray" }
            $nameColor = if ($connected) { "White" } else { if ($share.Enabled) { "Gray" } else { "DarkGray" } }
            $enabledIndicator = if (-not $share.Enabled) { " [DISABLED]" } else { "" }
            
            # Format: [STATUS] # Name [X:] (\\path)
            Write-Host "  [" -NoNewline -ForegroundColor DarkGray
            Write-Host $statusText -NoNewline -ForegroundColor $statusColor
            Write-Host "] " -NoNewline -ForegroundColor DarkGray
            
            $idxStr = $index.ToString().PadLeft(2)
            Write-Host "$idxStr " -NoNewline -ForegroundColor Yellow
            
            Write-Host "$($share.Name)" -NoNewline -ForegroundColor $nameColor
            if ($enabledIndicator) {
                Write-Host $enabledIndicator -NoNewline -ForegroundColor DarkGray
            }
            Write-Host " " -NoNewline
            Write-Host "[$($share.DriveLetter):]" -NoNewline -ForegroundColor DarkGray
            Write-Host " " -NoNewline
            Write-Host "$($share.SharePath)" -ForegroundColor DarkGray
            
            $index++
        }
        
        Write-Host ""
        Write-Host "  Actions:" -ForegroundColor DarkGray
        Write-Host "    1-$($shares.Count)" -NoNewline -ForegroundColor Yellow
        Write-Host " - Toggle connect/disconnect  " -NoNewline -ForegroundColor Gray
        Write-Host "S" -NoNewline -ForegroundColor Yellow
        Write-Host " - Show status" -ForegroundColor Gray
        Write-Host "    E" -NoNewline -ForegroundColor Yellow
        Write-Host " - Edit share  " -NoNewline -ForegroundColor Gray
        Write-Host "R" -NoNewline -ForegroundColor Yellow
        Write-Host " - Remove share  " -NoNewline -ForegroundColor Gray
        Write-Host "F" -NoNewline -ForegroundColor Yellow
        Write-Host " - Filter shares" -ForegroundColor Gray
        Write-Host "    X" -NoNewline -ForegroundColor Yellow
        Write-Host " - Batch enable/disable  " -NoNewline -ForegroundColor Gray
        Write-Host "B" -NoNewline -ForegroundColor Yellow
        Write-Host " - Back to main menu" -ForegroundColor Gray
        Write-Host "    Type a share number or one of the action keys above." -ForegroundColor DarkGray
        Write-Host ""
        Write-Host "  Manage choice: " -NoNewline -ForegroundColor Cyan
        $rawChoice = Read-CliPrompt
        $choice = Resolve-CliManageCommand -InputText $rawChoice
        
        try {
        # Status command
        if ($choice -eq "S") {
            Clear-Host
            Write-Host ""
            Write-Host "  ======[ CONNECTION STATUS ]======" -ForegroundColor Cyan
            Write-Host ""
            
            $connected = @($shares | Where-Object { $_.Enabled -and (Test-ShareConnection -DriveLetter $_.DriveLetter) })
            $disconnected = @($shares | Where-Object { $_.Enabled -and -not (Test-ShareConnection -DriveLetter $_.DriveLetter) })
            $disabled = @($shares | Where-Object { -not $_.Enabled })
            
            Write-Host "  Connected: " -NoNewline -ForegroundColor Green
            Write-Host "$($connected.Count)" -ForegroundColor White
            if ($connected.Count -gt 0) {
                foreach ($s in $connected) {
                    Write-Host "    [$($s.DriveLetter):] " -NoNewline -ForegroundColor DarkGray
                    Write-Host "$($s.Name) " -NoNewline -ForegroundColor White
                    Write-Host "-> $($s.SharePath)" -ForegroundColor DarkGray
                }
            }
            
            Write-Host ""
            Write-Host "  Disconnected: " -NoNewline -ForegroundColor Yellow
            Write-Host "$($disconnected.Count)" -ForegroundColor White
            if ($disconnected.Count -gt 0) {
                foreach ($s in $disconnected) {
                    Write-Host "    [$($s.DriveLetter):] " -NoNewline -ForegroundColor DarkGray
                    Write-Host "$($s.Name)" -ForegroundColor Gray
                }
            }
            
            if ($disabled.Count -gt 0) {
                Write-Host ""
                Write-Host "  Disabled: " -NoNewline -ForegroundColor DarkGray
                Write-Host "$($disabled.Count)" -ForegroundColor White
                foreach ($s in $disabled) {
                    Write-Host "    [$($s.DriveLetter):] " -NoNewline -ForegroundColor DarkGray
                    Write-Host "$($s.Name)" -ForegroundColor DarkGray
                }
            }
            
            Write-Host ""
            Write-Host "  Press any key..." -ForegroundColor DarkGray
            Wait-CliKey
            continue
        }
        
        # Check if numeric choice
        $num = 0
        if ([int]::TryParse($choice, [ref]$num) -and $num -ge 1 -and $num -le $shares.Count) {
            $share = $shares[$num - 1]
            $connected = Test-ShareConnection -DriveLetter $share.DriveLetter
            
            if (-not $share.Enabled -and -not $connected) {
                Write-Host "  $($share.Name) is disabled. Use X - Batch enable/disable first." -ForegroundColor Yellow
                Write-Host "  Press any key to continue..." -ForegroundColor DarkGray
                Wait-CliKey
                continue
            }
            if ($connected) {
                Write-Host "  Disconnecting..." -ForegroundColor Yellow
                Disconnect-NetworkShare -DriveLetter $share.DriveLetter
            } else {
                Write-Host "  Connecting..." -ForegroundColor Green
                $cred = Get-CredentialForShare -Username $share.Username
                
                if (-not $cred) {
                    Write-Host "  No saved credentials" -ForegroundColor Yellow
                    $password = Read-Password "  Password: "
                    if ($password.Length -gt 0) {
                        $cred = New-Object System.Management.Automation.PSCredential($share.Username, $password)
                        Write-Host "  Save credentials? (Y/N) [Y]: " -NoNewline
                        $saveIt = Read-CliPrompt
                        if ($saveIt -eq "" -or $saveIt -match '^[Yy]$') {
                            Save-Credential -Credential $cred
                        }
                    }
                }
                
                if ($cred) {
                    $result = Connect-NetworkShare -SharePath $share.SharePath -DriveLetter $share.DriveLetter -Credential $cred -ReturnStatus

                    if ($result.Success) {
                        Write-Host "  [OK] $($share.Name) mapped to $($share.DriveLetter):" -ForegroundColor Green
                        $config = Get-CachedConfig
                        $shareObj = $config.Shares | Where-Object { $_.Id -eq $share.Id }
                        if ($shareObj) {
                            $shareObj.LastConnected = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
                            Save-AllShares -Config $config | Out-Null
                        }
                    }
                }
            }
            Write-Host "  Press any key to return to Manage..." -ForegroundColor DarkGray
            Wait-CliKey
        }
        elseif ($choice -eq "E") {
            Edit-ShareCli -Shares $shares
            $filterText = ""  # Clear filter after edit
        }
        elseif ($choice -eq "R") {
            Remove-ShareCli -Shares $shares
            $filterText = ""  # Clear filter after remove
        }
        elseif ($choice -eq "F") {
            Write-Host ""
            Write-Host "  ===[ FILTER SHARES ]===" -ForegroundColor Cyan
            Write-Host ""
            if ($filterText) {
                Write-Host "  Current filter: '$filterText'" -ForegroundColor Yellow
                Write-Host ""
            }
            Write-Host "  Enter search text to filter by:" -ForegroundColor White
            Write-Host "    - Share name (e.g., 'office', 'backup')" -ForegroundColor DarkGray
            Write-Host "    - Network path (e.g., 'nas', '192.168')" -ForegroundColor DarkGray
            Write-Host "    - Drive letter (e.g., 'Z', 'Y')" -ForegroundColor DarkGray
            Write-Host ""
            Write-Host "  Leave blank to clear any active filter" -ForegroundColor DarkGray
            Write-Host ""
            Write-Host "  > " -NoNewline -ForegroundColor Cyan
            $newFilter = Read-CliPrompt
            $filterText = $newFilter.Trim()
            if ($filterText) {
                Write-Host ""
                Write-Host "  Filter applied: '$filterText'" -ForegroundColor Green
                Start-Sleep -Milliseconds 600
            } elseif ($newFilter -eq "") {
                Write-Host ""
                Write-Host "  Filter cleared" -ForegroundColor Yellow
                Start-Sleep -Milliseconds 600
            }
        }
        elseif ($choice -eq "X") {
            Show-BatchOperationsMenu -CurrentFilter $filterText
            $filterText = ""  # Clear filter after batch ops
        }
        elseif ($choice -eq "B") {
            return
        }
        else {
            Write-Host "  Unknown command. Enter a share number or use status, edit, remove, filter, batch, or back." -ForegroundColor Red
            Write-Host "  Press any key to continue..." -ForegroundColor DarkGray
            Wait-CliKey
        }
        } catch [System.OperationCanceledException] {
            continue
        }
        
    } while ($true)
}

function Show-BatchOperationsMenu {
    <#
    .SYNOPSIS
        Batch operations menu for enabling/disabling multiple shares
    #>
    param([string]$CurrentFilter = "")
    
    do {
        Clear-Host
        Write-Host ""
        Write-Host "  ======[ BATCH OPERATIONS ]======" -ForegroundColor Cyan
        Write-Host ""
        Write-Host "  Quickly enable or disable multiple shares at once" -ForegroundColor DarkGray
        Write-Host ""
        
        # Always get fresh data to show current enabled/disabled states
        $allShares = @(Get-ShareConfiguration)
        Clear-ConfigCache
        $allShares = @(Get-CachedConfig -Force).Shares
        
        if ($allShares.Count -eq 0) {
            Write-Host "  No shares configured." -ForegroundColor Yellow
            Write-Host ""
            Write-Host "  Press any key..." -ForegroundColor DarkGray
            Wait-CliKey
            return
        }
        
        # Apply filter if provided
        if ($CurrentFilter) {
            $shares = @(Select-CliSharesByFilter -Shares $allShares -FilterText $CurrentFilter)
            Write-Host "  Active filter: " -NoNewline -ForegroundColor Yellow
            Write-Host "'$CurrentFilter'" -ForegroundColor White
            Write-Host "  Showing $($shares.Count) of $($allShares.Count) shares" -ForegroundColor DarkGray
        } else {
            Write-Host "  All $($allShares.Count) shares available" -ForegroundColor DarkGray
            $shares = $allShares
        }
        
        if ($shares.Count -eq 0) {
            Write-Host ""
            Write-Host "  No shares match current filter." -ForegroundColor Yellow
            Write-Host ""
            Write-Host "  Press any key..." -ForegroundColor DarkGray
            Wait-CliKey
            return
        }
        
        Write-Host ""
        Write-Host "  Choose an operation:" -ForegroundColor White
        Write-Host ""
        Write-Host "  1" -NoNewline -ForegroundColor Yellow
        Write-Host " - Pick shares to enable" -NoNewline -ForegroundColor Gray
        Write-Host "   (interactive selection)" -ForegroundColor DarkGray
        Write-Host "  2" -NoNewline -ForegroundColor Yellow
        Write-Host " - Pick shares to disable" -NoNewline -ForegroundColor Gray
        Write-Host "  (interactive selection)" -ForegroundColor DarkGray
        Write-Host ""
        Write-Host "  3" -NoNewline -ForegroundColor Yellow
        Write-Host " - Enable all $($shares.Count) $(if ($CurrentFilter) { '(filtered)' } else { '' })" -ForegroundColor Gray
        Write-Host "  4" -NoNewline -ForegroundColor Yellow
        Write-Host " - Disable all $($shares.Count) $(if ($CurrentFilter) { '(filtered)' } else { '' })" -ForegroundColor Gray
        Write-Host ""
        Write-Host "  B" -NoNewline -ForegroundColor Yellow
        Write-Host " - Back to manage menu" -ForegroundColor Gray
        Write-Host ""
        Write-Host "  > " -NoNewline -ForegroundColor Cyan
        $choice = Read-CliPrompt
        $choice = $choice.Trim().ToUpper()
        
        switch ($choice) {
            "1" {
                # Enable selected
                $selectedIndices = @(Select-SharesInteractive -Shares $shares -Title "SELECT SHARES TO ENABLE" -ShowStatus)
                if ($selectedIndices.Count -gt 0) {
                    # Force reload to get absolute latest state
                    Clear-ConfigCache
                    $config = Get-CachedConfig -Force
                    $enabled = 0
                    $shareNames = @()
                    foreach ($index in @($selectedIndices)) {
                        $selectedShare = $shares[$index]
                        $shareName = $selectedShare.Name
                        $configShare = $config.Shares | Where-Object { $_.Id -eq $selectedShare.Id } | Select-Object -First 1
                        if ($configShare -and -not $configShare.Enabled) {
                            $configShare.Enabled = $true
                            $shareNames += $shareName
                            $enabled++
                        }
                    }
                    if ($enabled -gt 0 -and (Save-AllShares -Config $config)) {
                        Write-Host ""
                        Write-Host "  [OK] Enabled $enabled share(s):" -ForegroundColor Green
                        foreach ($name in $shareNames) {
                            Write-Host "    - $name" -ForegroundColor Gray
                        }
                        Write-ActionLog -Message "Batch enabled $enabled shares" -Category 'Config'
                    } elseif ($enabled -eq 0) {
                        Write-Host ""
                        Write-Host "  [!] Selected shares are already enabled" -ForegroundColor Yellow
                    }
                } else {
                    Write-Host ""
                    Write-Host "  Operation cancelled - no changes made" -ForegroundColor Yellow
                }
                Write-Host ""
                Write-Host "  Press any key..." -ForegroundColor DarkGray
                Wait-CliKey
            }
            "2" {
                # Disable selected
                $selectedIndices = @(Select-SharesInteractive -Shares $shares -Title "SELECT SHARES TO DISABLE" -ShowStatus)
                if ($selectedIndices.Count -gt 0) {
                    # Force reload to get absolute latest state
                    Clear-ConfigCache
                    $config = Get-CachedConfig -Force
                    $disabled = 0
                    $shareNames = @()
                    # Ensure we iterate through individual indices, not arrays
                    foreach ($index in @($selectedIndices)) {
                        $selectedShare = $shares[$index]
                        $shareName = $selectedShare.Name
                        $configShare = $config.Shares | Where-Object { $_.Id -eq $selectedShare.Id } | Select-Object -First 1
                        if ($configShare -and $configShare.Enabled) {
                            $configShare.Enabled = $false
                            $shareNames += $shareName
                            $disabled++
                        }
                    }
                    if ($disabled -gt 0 -and (Save-AllShares -Config $config)) {
                        Write-Host ""
                        Write-Host "  [OK] Disabled $disabled share(s):" -ForegroundColor Green
                        foreach ($name in $shareNames) {
                            Write-Host "    - $name" -ForegroundColor Gray
                        }
                        Write-ActionLog -Message "Batch disabled $disabled shares" -Category 'Config'
                    } elseif ($disabled -eq 0) {
                        Write-Host ""
                        Write-Host "  [!] Selected shares are already disabled" -ForegroundColor Yellow
                    }
                } else {
                    Write-Host ""
                    Write-Host "  Operation cancelled - no changes made" -ForegroundColor Yellow
                }
                Write-Host ""
                Write-Host "  Press any key..." -ForegroundColor DarkGray
                Wait-CliKey
            }
            "3" {
                # Enable all
                Write-Host ""
                Write-Host "  Enable all $($shares.Count) share(s)? (Y/N) [N]: " -NoNewline
                $confirm = Read-CliPrompt
                if ($confirm -match '^[Yy]$') {
                    $config = Get-CachedConfig -Force
                    $enabled = 0
                    foreach ($share in $shares) {
                        $configShare = $config.Shares | Where-Object { $_.Id -eq $share.Id } | Select-Object -First 1
                        if ($configShare) {
                            $configShare.Enabled = $true
                            $enabled++
                        }
                    }
                    if (Save-AllShares -Config $config) {
                        Write-Host ""
                        Write-Host "  [OK] Enabled all $enabled share(s)" -ForegroundColor Green
                        Write-ActionLog -Message "Batch enabled all shares $(if ($CurrentFilter) { "(filtered: $CurrentFilter)" } else { '' })" -Category 'Config'
                    }
                } else {
                    Write-Host ""
                    Write-Host "  Cancelled" -ForegroundColor Yellow
                }
                Write-Host ""
                Write-Host "  Press any key..." -ForegroundColor DarkGray
                Wait-CliKey
            }
            "4" {
                # Disable all
                Write-Host ""
                Write-Host "  Disable all $($shares.Count) share(s)? (Y/N) [N]: " -NoNewline
                $confirm = Read-CliPrompt
                if ($confirm -match '^[Yy]$') {
                    $config = Get-CachedConfig -Force
                    $disabled = 0
                    foreach ($share in $shares) {
                        $configShare = $config.Shares | Where-Object { $_.Id -eq $share.Id } | Select-Object -First 1
                        if ($configShare) {
                            $configShare.Enabled = $false
                            $disabled++
                        }
                    }
                    if (Save-AllShares -Config $config) {
                        Write-Host ""
                        Write-Host "  [OK] Disabled all $disabled share(s)" -ForegroundColor Green
                        Write-ActionLog -Message "Batch disabled all shares $(if ($CurrentFilter) { "(filtered: $CurrentFilter)" } else { '' })" -Category 'Config'
                    }
                } else {
                    Write-Host ""
                    Write-Host "  Cancelled" -ForegroundColor Yellow
                }
                Write-Host ""
                Write-Host "  Press any key..." -ForegroundColor DarkGray
                Wait-CliKey
            }
            "B" { return }
            default {
                Write-Host "  Invalid choice" -ForegroundColor Red
                Start-Sleep -Milliseconds 800
            }
        }
    } while ($true)
}

function Select-SharesInteractive {
    <#
    .SYNOPSIS
        Interactive share selection with toggle interface - returns selected indices
    #>
    param(
        [Parameter(Mandatory)][array]$Shares,
        [string]$Title = "SELECT SHARES",
        [switch]$ShowStatus
    )
    
    $selection = @{}
    for ($i = 0; $i -lt $Shares.Count; $i++) {
        $selection[$i] = $false
    }
    
    do {
        Clear-Host
        Write-Host ""
        Write-Host "  ======[ $Title ]======" -ForegroundColor Cyan
        Write-Host ""
        Write-Host "  How to use:" -ForegroundColor White
        Write-Host "    - Type a number to toggle that share on/off" -ForegroundColor DarkGray
        Write-Host "    - Press " -NoNewline -ForegroundColor DarkGray
        Write-Host "A" -NoNewline -ForegroundColor Yellow
        Write-Host " when done to apply changes" -ForegroundColor DarkGray
        Write-Host "    - Press " -NoNewline -ForegroundColor DarkGray
        Write-Host "C" -NoNewline -ForegroundColor Yellow
        Write-Host " to cancel without changes" -ForegroundColor DarkGray
        Write-Host ""
        
        for ($i = 0; $i -lt $Shares.Count; $i++) {
            $share = $Shares[$i]
            $checkbox = if ($selection[$i]) { "[X]" } else { "[ ]" }
            $color = if ($selection[$i]) { "Green" } else { "DarkGray" }
            
            Write-Host "  $checkbox $($i + 1). " -ForegroundColor $color -NoNewline
            Write-Host "$($share.Name) " -ForegroundColor $(if ($selection[$i]) { "White" } else { "Gray" }) -NoNewline
            Write-Host "[$($share.DriveLetter):] " -NoNewline -ForegroundColor DarkGray
            
            if ($ShowStatus) {
                if ($share.Enabled) {
                    Write-Host "[ENABLED]" -ForegroundColor Green
                } else {
                    Write-Host "[DISABLED]" -ForegroundColor DarkGray
                }
            } else {
                Write-Host ""
            }
        }
        
        Write-Host ""
        $selectedCount = ($selection.Values | Where-Object { $_ }).Count
        if ($selectedCount -eq 0) {
            Write-Host "  No shares selected yet" -ForegroundColor Yellow
        } else {
            Write-Host "  Selected: " -NoNewline -ForegroundColor Cyan
            Write-Host "$selectedCount" -NoNewline -ForegroundColor White
            Write-Host " of $($Shares.Count)" -ForegroundColor Gray
        }
        Write-Host ""
        Write-Host "  > " -NoNewline -ForegroundColor Cyan
        $choice = Read-CliPrompt
        $choice = $choice.Trim().ToUpper()
        
        # Check for numeric toggle
        $num = 0
        if ([int]::TryParse($choice, [ref]$num) -and $num -ge 1 -and $num -le $Shares.Count) {
            $selection[$num - 1] = -not $selection[$num - 1]
        }
        elseif ($choice -eq "A") {
            # Apply - return selected share indices
            $result = @()
            for ($i = 0; $i -lt $Shares.Count; $i++) {
                if ($selection[$i]) {
                    $result += $i
                }
            }
            if ($result.Count -eq 0) {
                Write-Host ""
                Write-Host "  No shares selected. Press any key to continue..." -ForegroundColor Yellow
                Wait-CliKey
                continue
            }
            return $result
        }
        elseif ($choice -eq "C") {
            # Cancel
            return @()
        }
        else {
            Write-Host ""
            Write-Host "  Invalid choice. Enter a number (1-$($Shares.Count)), A to apply, or C to cancel" -ForegroundColor Red
            Start-Sleep -Milliseconds 800
        }
    } while ($true)
}

function Edit-ShareCli {
    <#
    .SYNOPSIS
        Edit an existing share with full property access
    #>
    param([array]$Shares, [switch]$Direct)
    Clear-Host
    Write-Host ""
    Write-Host "  ======[ EDIT SHARE ]======" -ForegroundColor Cyan
    Write-Host ""
    
    $shares = if ($PSBoundParameters.ContainsKey('Shares')) { @($Shares) } else { @(Get-ShareConfiguration) }
    if ($shares.Count -eq 0) {
        Write-Host "  No shares to edit" -ForegroundColor Yellow
        return
    }
    
    for ($i = 0; $i -lt $shares.Count; $i++) {
        Write-Host "  $($i + 1). $($shares[$i].Name)"
    }
    
    Write-Host ""
    if ($Direct -and $shares.Count -eq 1) { $choice = '1' }
    else {
        Write-Host "  Select share (or 0 to cancel): " -NoNewline -ForegroundColor White
        $choice = Read-CliPrompt
    }
    $num = 0
    
    if ([int]::TryParse($choice, [ref]$num) -and $num -gt 0 -and $num -le $shares.Count) {
        $share = $shares[$num - 1] | ConvertTo-Json -Depth 10 | ConvertFrom-Json
        
        Write-Host ""
        Write-Host "  Editing: $($share.Name)" -ForegroundColor Cyan
        Write-Host "  (Leave blank to keep current value)" -ForegroundColor DarkGray
        Write-Host ""
        
        # Name
        Write-Host "  Name [$($share.Name)]: " -NoNewline
        $newName = Read-CliPrompt
        if (-not [string]::IsNullOrWhiteSpace($newName)) {
            $share.Name = $newName
        }
        
        # SharePath
        Write-Host "  Share Path [$($share.SharePath)]: " -NoNewline
        $newPath = Read-CliPrompt
        if (-not [string]::IsNullOrWhiteSpace($newPath)) {
            # The same corrections and checks as when adding a share.
            $inputPath = ConvertTo-UncPathInput -Path $newPath
            $candidate = $inputPath.Path
            $suggestion = $inputPath.Suggestion
            $validation = Get-UncPathValidation -Path $candidate
            if (-not $suggestion -and -not $validation.Valid) { $suggestion = $validation.Suggestion }
            if ($suggestion) {
                if (-not $validation.Valid) { Write-Host "  $($validation.Message)" -ForegroundColor Yellow }
                $accept = Read-CliPrompt "  Use $suggestion instead? (Y/N) [Y]"
                if ($accept -eq '' -or $accept -match '^[Yy]$') { $candidate = $suggestion; $validation = Get-UncPathValidation -Path $candidate }
            }
            if ($validation.Valid) {
                $share.SharePath = $candidate
            } else {
                Write-Host "  $($validation.Message) Keeping the current path." -ForegroundColor Yellow
            }
        }
        
        # DriveLetter
        Write-Host "  Drive Letter [$($share.DriveLetter)]: " -NoNewline
        $newDrive = Read-CliPrompt
        if (-not [string]::IsNullOrWhiteSpace($newDrive)) {
            $newDrive = $newDrive.ToUpper() -replace '[^A-Z]', ''
            if ($newDrive.Length -eq 1) {
                $share.DriveLetter = $newDrive
            } else {
                Write-Host "  Invalid drive letter, keeping current." -ForegroundColor Yellow
            }
        }
        
        # Username
        Write-Host "  Saved credentials: $((@(Get-RecentUsernames)) -join ', ')" -ForegroundColor Gray
        Write-Host "  Enter keeps credentials; /password updates this share's saved password." -ForegroundColor DarkGray
        Write-Host "  Username [$($share.Username)]: " -NoNewline
        $newUser = Read-CliPrompt
        $changePassword = ($newUser.Trim() -eq '/password')
        $keepCredential = [string]::IsNullOrWhiteSpace($newUser) -or $newUser.Trim() -eq $share.Username
        if (-not $changePassword -and -not [string]::IsNullOrWhiteSpace($newUser)) {
            $share.Username = $newUser.Trim()
        }
        if (-not (Confirm-ShareCredential -Username $share.Username -KeepExisting:$keepCredential -ReplaceExisting:$changePassword -ShareId $share.Id)) { return }
        
        # Description
        Write-Host "  Description [$($share.Description)]: " -NoNewline
        $newDesc = Read-CliPrompt
        if (-not [string]::IsNullOrWhiteSpace($newDesc)) {
            $share.Description = $newDesc
        }
        
        # Category
        $currentCategory = if ($share.PSObject.Properties['Category']) { $share.Category } else { "General" }
        Write-Host "  Categories: $((Get-ShareCategories -IncludeSuggestions) -join ', ')" -ForegroundColor Gray
        Write-Host "  Category [$currentCategory]: " -NoNewline
        $newCategory = Read-CliPrompt
        
        # Enabled
        Write-Host "  Enabled [$($share.Enabled)] (Y/N/blank): " -NoNewline
        $toggle = Read-CliPrompt
        if ($toggle -match '^[Yy]$') {
            $share.Enabled = $true
        } elseif ($toggle -match '^[Nn]$') {
            $share.Enabled = $false
        }
        
        # Save changes using Update-ShareConfiguration for proper validation and auto-unmap
        $result = Update-ShareConfiguration `
            -ShareId $share.Id `
            -Name $share.Name `
            -SharePath $share.SharePath `
            -DriveLetter $share.DriveLetter `
            -Username $share.Username `
            -Description $share.Description `
            -Enabled $share.Enabled
        
        if ($result) {
            if (-not [string]::IsNullOrWhiteSpace($newCategory)) {
                Set-ShareCategory -ShareId $share.Id -Category $newCategory
            }
            Write-Host ""
            Write-Host "  [OK] Share updated!" -ForegroundColor Green
        } else {
            Write-Host ""
            Write-Host "  [X] Failed to save (check for conflicts)" -ForegroundColor Red
        }
    } else {
        Write-Host "  Cancelled" -ForegroundColor Gray
    }
}

function Read-ValidatedInput {
    <#
    .SYNOPSIS
        Prompts for input with validation and retry limit
    .PARAMETER Prompt
        The prompt message to display
    .PARAMETER ValidationScript
        Script block that returns $true if input is valid
    .PARAMETER ErrorMessage
        Message to show on validation failure
    .PARAMETER MaxAttempts
        Maximum failed attempts before offering quit option (default: 3)
    .PARAMETER AllowEmpty
        Whether empty input is acceptable (default: $false)
    .PARAMETER DefaultValue
        Value to use if input is empty and AllowEmpty is true
    #>
    param(
        [string]$Prompt,
        [scriptblock]$ValidationScript,
        [string]$ErrorMessage = "Invalid input",
        [int]$MaxAttempts = 3,
        [switch]$AllowEmpty,
        [string]$DefaultValue = ""
    )
    
    $attempts = 0
    $firstAttempt = $true
    
    do {
        if (-not $firstAttempt) {
            Write-Host "  $ErrorMessage. Try again: " -ForegroundColor Yellow -NoNewline
        } else {
            if ([string]::IsNullOrWhiteSpace($Prompt)) {
                Write-Host "  > " -ForegroundColor Cyan -NoNewline
            }
            $firstAttempt = $false
        }
        
        if ([string]::IsNullOrWhiteSpace($Prompt)) {
            $userInput = Read-CliPrompt
        } else {
            $userInput = Read-CliPrompt $Prompt
        }
        
        # Handle empty input
        if ([string]::IsNullOrWhiteSpace($userInput)) {
            if ($AllowEmpty) {
                return $DefaultValue
            }
            $attempts++
        } else {
            # Validate with script block
            if ($null -eq $ValidationScript -or (& $ValidationScript $userInput)) {
                return $userInput
            }
            $attempts++
        }
        
        # Check if max attempts reached
        if ($attempts -ge $MaxAttempts) {
            Write-Host ""
            Write-Host "  Too many invalid attempts. Press Q to quit or any key to continue..." -ForegroundColor Red
            $key = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
            if ($key.Character -match '[Qq]') {
                return $null
            }
            $attempts = 0
            Write-Host ""
            $firstAttempt = $true
        }
    } while ($true)
}

function Read-CliUncPath {
    while ($true) {
        Write-Host '  > ' -NoNewline -ForegroundColor Cyan
        $entered = Read-CliPrompt
        $inputPath = ConvertTo-UncPathInput -Path $entered
        if ($inputPath.Suggestion) {
            Write-Host "  Suggested path: $($inputPath.Suggestion)" -ForegroundColor Yellow
            $accept = Read-CliPrompt '  Use suggested path? (Y/N) [Y]'
            if ($accept -eq '' -or $accept -match '^[Yy]$') { $inputPath.Path = $inputPath.Suggestion }
            else { continue }
        }
        $validation = Get-UncPathValidation -Path $inputPath.Path
        if ($validation.Valid) { return $inputPath.Path }
        Write-Host "  $($validation.Message)" -ForegroundColor Yellow
        if ($validation.Suggestion) {
            Write-Host "  Suggested path: $($validation.Suggestion)" -ForegroundColor Yellow
            $accept = Read-CliPrompt '  Use suggested path? (Y/N) [Y]'
            if ($accept -eq '' -or $accept -match '^[Yy]$') { return $validation.Suggestion }
        }
        Write-Host '  Try again, or press Esc to cancel.' -ForegroundColor DarkGray
    }
}

function Add-NewShareCli {
    Clear-Host
    Write-Host ""
    Write-Host "  ======[ ADD NEW SHARE ]======" -ForegroundColor Cyan
    Write-Host ""
    
    # Collect all fields, then confirm
    $name = ""
    $sharePath = ""
    $driveLetter = ""
    $username = ""
    $description = ""
    
    do {
        # Step 1: Name
        if ([string]::IsNullOrWhiteSpace($name)) {
            Write-Host '  Share name' -ForegroundColor White
            Write-Host '  e.g., Office Files' -ForegroundColor DarkGray
            $name = Read-ValidatedInput -ErrorMessage "Name cannot be empty"
            if ($null -eq $name) {
                Write-Host ""
                Write-Host "  [!] Operation cancelled" -ForegroundColor Yellow
                return
            }
            Write-Host ""
        }
        
        # Step 2: Path
        if ([string]::IsNullOrWhiteSpace($sharePath)) {
            Write-Host '  Network path' -ForegroundColor White
            Write-Host '  e.g., \\server\share or \\192.168.1.100\share' -ForegroundColor DarkGray
            $sharePath = Read-CliUncPath
            Write-Host ""
        }
        
        # Step 3: Drive Letter
        if ([string]::IsNullOrWhiteSpace($driveLetter)) {
            $existingShares = Get-ShareConfiguration
            $usedLetters = $existingShares | ForEach-Object { $_.DriveLetter }
            # Build a descending list of letters Z..A, then filter out A, B, C and used letters
            $allLetters = @()
            for ($c = [byte][char]'Z'; $c -ge [byte][char]'A'; $c--) { $allLetters += [string][char]$c }
            $availableLetters = $allLetters | Where-Object { $_ -notin $usedLetters -and $_ -notin @('A','B','C') }
            
            if ($availableLetters.Count -eq 0) {
                Write-Host "  No drive letters available!" -ForegroundColor Red
                return
            }
            
            Write-Host "  Drive letter [$($availableLetters[0])]" -ForegroundColor White
            $driveLetter = Read-ValidatedInput `
                -ValidationScript { param($d) $d = $d.ToUpper().Trim(); $d.Length -eq 1 -and $d -match '^[A-Z]$' -and $d -notin $usedLetters } `
                -ErrorMessage "Invalid or in-use letter" `
                -AllowEmpty `
                -DefaultValue $availableLetters[0]
            if ($null -eq $driveLetter) {
                Write-Host ""
                Write-Host "  [!] Operation cancelled" -ForegroundColor Yellow
                return
            }
            $driveLetter = $driveLetter.ToUpper().Trim()
            Write-Host ""
        }
        
        # Step 4: Username
        if ([string]::IsNullOrWhiteSpace($username)) {
            $savedUsers = @(Get-RecentUsernames)
            if ($savedUsers.Count -gt 0) {
                Write-Host "  Saved usernames: $($savedUsers -join ', ')" -ForegroundColor Gray
            }
            Write-Host '  Username' -ForegroundColor White
            Write-Host '  e.g., DOMAIN\user or user' -ForegroundColor DarkGray
            $username = Read-ValidatedInput -ErrorMessage "Username required"
            if ($null -eq $username) {
                Write-Host ""
                Write-Host "  [!] Operation cancelled" -ForegroundColor Yellow
                return
            }
            Write-Host ""
        }
        
        # Step 5: Description (optional, only ask once)
        if ($description -eq "") {
            Write-Host '  Description (optional)' -ForegroundColor White
            Write-Host "  > " -ForegroundColor Cyan -NoNewline
            $description = Read-CliPrompt
            if ([string]::IsNullOrWhiteSpace($description)) { $description = " " }  # Mark as collected
            Write-Host ""
        }
        
        # Review and confirm
        Write-Host "  ======[ REVIEW ]======" -ForegroundColor Cyan
        Write-Host "  Name        : " -NoNewline -ForegroundColor DarkGray
        Write-Host "$name" -ForegroundColor White
        Write-Host "  Path        : " -NoNewline -ForegroundColor DarkGray
        Write-Host "$sharePath" -ForegroundColor White
        Write-Host "  Drive       : " -NoNewline -ForegroundColor DarkGray
        Write-Host "${driveLetter}:" -ForegroundColor White
        Write-Host "  Username    : " -NoNewline -ForegroundColor DarkGray
        Write-Host "$username" -ForegroundColor White
        $savedCredential = Get-CredentialForShare -Username $username.Trim()
        Write-Host "  Credentials : " -NoNewline -ForegroundColor DarkGray
        if ($savedCredential) { Write-Host 'Saved password available' -ForegroundColor Green }
        else { Write-Host 'Password needed before saving' -ForegroundColor Yellow }
        if ($description.Trim().Length -gt 0) {
            Write-Host "  Description : " -NoNewline -ForegroundColor DarkGray
            Write-Host "$($description.Trim())" -ForegroundColor White
        }
        Write-Host ""
        Write-Host "  Options:" -ForegroundColor Cyan
        if ($savedCredential) {
            Write-CliMenuOption -Indent '    ' -Key '1)' -Label 'Save and connect'
            Write-CliMenuOption -Indent '    ' -Key '2)' -Label 'Save only'
        } else {
            Write-CliMenuOption -Indent '    ' -Key '1)' -Label 'Enter password, save and connect'
            Write-CliMenuOption -Indent '    ' -Key '2)' -Label 'Enter password and save only'
        }
        Write-CliMenuOption -Indent '    ' -Key '3)' -Label 'Edit Name'
        Write-CliMenuOption -Indent '    ' -Key '4)' -Label 'Edit Path'
        Write-CliMenuOption -Indent '    ' -Key '5)' -Label 'Edit Drive Letter'
        Write-CliMenuOption -Indent '    ' -Key '6)' -Label 'Edit Username'
        Write-CliMenuOption -Indent '    ' -Key '7)' -Label 'Edit Description'
        Write-CliMenuOption -Indent '    ' -Key 'C)' -Label 'Cancel'
        Write-Host ""
        Write-Host "  Choose (1-7, C) [1]: " -ForegroundColor Cyan -NoNewline
        $choice = Read-CliPrompt

        if ($choice -eq "" -or $choice -eq "1" -or $choice -eq "2") {
            $connectAfterSave = $choice -ne '2'
            $preCheckConfig = Get-CachedConfig -Force
            $conflict = $preCheckConfig.Shares | Where-Object { $_.DriveLetter -eq $driveLetter } | Select-Object -First 1
            if ($conflict) {
                Write-Host "  [!] Drive ${driveLetter}: is now assigned to '$($conflict.Name)'. Edit the drive letter." -ForegroundColor Yellow
                continue
            }
            $pathConflict = $preCheckConfig.Shares | Where-Object { $_.SharePath -eq $sharePath } | Select-Object -First 1
            if ($pathConflict) {
                Write-Host "  [!] This path is already configured as '$($pathConflict.Name)'. Edit the path." -ForegroundColor Yellow
                continue
            }
            $username = $username.Trim()
            $credentialsReady = $false
            try { $credentialsReady = Confirm-ShareCredential -Username $username -ReturnToReview }
            catch [System.OperationCanceledException] { $credentialsReady = $false }
            if (-not $credentialsReady) {
                Write-Host '  No share was saved. Your entries are still here for review.' -ForegroundColor Yellow
                continue
            }
            $credential = Get-CredentialForShare -Username $username
            if (-not $credential) {
                Write-Host '  Saved credentials could not be loaded. Your share entries are unchanged.' -ForegroundColor Yellow
                continue
            }
            break
        } elseif ($choice -eq "3") {
            $name = ""
            Clear-Host
            Write-Host ""
            Write-Host "  ======[ EDIT NAME ]======" -ForegroundColor Cyan
            Write-Host ""
        } elseif ($choice -eq "4") {
            $sharePath = ""
            Clear-Host
            Write-Host ""
            Write-Host "  ======[ EDIT PATH ]======" -ForegroundColor Cyan
            Write-Host ""
        } elseif ($choice -eq "5") {
            $driveLetter = ""
            Clear-Host
            Write-Host ""
            Write-Host "  ======[ EDIT DRIVE LETTER ]======" -ForegroundColor Cyan
            Write-Host ""
        } elseif ($choice -eq "6") {
            $username = ""
            Clear-Host
            Write-Host ""
            Write-Host "  ======[ EDIT USERNAME ]======" -ForegroundColor Cyan
            Write-Host ""
        } elseif ($choice -eq "7") {
            $description = ""
            Clear-Host
            Write-Host ""
            Write-Host "  ======[ EDIT DESCRIPTION ]======" -ForegroundColor Cyan
            Write-Host ""
        } elseif ($choice -match '^[Cc]$') {
            Write-Host ""
            Write-Host "  [!] Add share canceled" -ForegroundColor Yellow
            return
        } else {
            Write-Host "  Invalid choice" -ForegroundColor Red
            Start-Sleep -Seconds 1
            Clear-Host
            Write-Host ""
            Write-Host "  ======[ ADD NEW SHARE ]======" -ForegroundColor Cyan
            Write-Host ""
        }
    } while ($true)
    
    Write-Host ""
    
    # Clean description (remove marker if it was optional and empty)
    if ($description.Trim().Length -eq 0) { $description = "" }
    
    # Add the share
    $result = Add-ShareConfiguration -Name $name -SharePath $sharePath -DriveLetter $driveLetter -Username $username -Description $description
    
    if (-not $result) {
        Write-Host '  [X] Failed to save share.' -ForegroundColor Red
        return
    }

    Write-Host "  [OK] Share '$name' saved as ${driveLetter}:." -ForegroundColor Green
    if (-not $connectAfterSave) { return }

    Write-Host "  Connecting ${driveLetter}: to $sharePath..." -ForegroundColor Cyan
    $connection = Connect-NetworkShare -SharePath $sharePath -DriveLetter $driveLetter -Credential $credential -ReturnStatus -Silent
    if (-not $connection -or -not $connection.Success) {
        $reason = if ($connection -and $connection.ErrorMessage) { $connection.ErrorMessage } else { 'Check the network path and credentials.' }
        Write-Host "  [!] Share saved, but connection failed: $reason" -ForegroundColor Yellow
        return
    }
    if (-not $connection.Verified) {
        Write-Host '  [!] Mapping command succeeded, but the drive target could not be verified. Check Status before using it.' -ForegroundColor Yellow
        return
    }
    Write-Host "  [OK] Drive ${driveLetter}: connected and verified." -ForegroundColor Green
    $config = Get-CachedConfig -Force
    $savedShare = $config.Shares | Where-Object { $_.Id -eq $result.Id } | Select-Object -First 1
    if ($savedShare) {
        $savedShare.LastConnected = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Save-AllShares -Config $config | Out-Null
    }
}

function Remove-ShareCli {
    param([array]$Shares, [switch]$Direct)
    Clear-Host
    Write-Host ""
    Write-Host "  ======[ REMOVE SHARE ]======" -ForegroundColor Cyan
    Write-Host ""
    
    $shares = if ($PSBoundParameters.ContainsKey('Shares')) { @($Shares) } else { @(Get-ShareConfiguration) }
    if ($shares.Count -eq 0) {
        Write-Host "  No shares configured." -ForegroundColor Yellow
        return
    }
    
    # Show numbered list
    for ($i = 0; $i -lt $shares.Count; $i++) {
        Write-Host "  $($i + 1). " -NoNewline -ForegroundColor White
        Write-Host "$($shares[$i].Name)" -NoNewline
        Write-Host " [$($shares[$i].DriveLetter):]" -ForegroundColor DarkGray
    }
    
    Write-Host ""
    if ($Direct -and $shares.Count -eq 1) { $choice = '1' }
    else {
        Write-Host "  Select share to remove (or 0 to cancel): " -NoNewline -ForegroundColor White
        $choice = Read-CliPrompt
    }
    $num = 0
    if ([int]::TryParse($choice, [ref]$num) -and $num -gt 0 -and $num -le $shares.Count) {
        $share = $shares[$num - 1]
        
        Write-Host ""
        Write-Host "  Remove '$($share.Name)'? This cannot be undone." -ForegroundColor Yellow
        Write-Host "  Confirm (Y/N): " -NoNewline
        $confirm = Read-CliPrompt
        
        if ($confirm -match '^[Yy]$') {
            # Disconnect if connected
            if (Test-ShareConnection -DriveLetter $share.DriveLetter) {
                Write-Host "  Disconnecting..." -ForegroundColor Yellow
                Disconnect-NetworkShare -DriveLetter $share.DriveLetter
            }
            
            if (Remove-ShareConfiguration -ShareId $share.Id) {
                Write-Host ""
                Write-Host "  [OK] Share removed!" -ForegroundColor Green
            } else {
                Write-Host ""
                Write-Host "  [X] Failed to remove" -ForegroundColor Red
            }
        } else {
            Write-Host ""
            Write-Host "  Cancelled" -ForegroundColor Gray
        }
    } else {
        Write-Host "  Cancelled" -ForegroundColor Gray
    }
}

function Connect-AllSharesCli {
    Clear-Host
    Write-Host ""
    Write-Host "  ======[ CONNECT ALL ]======" -ForegroundColor Cyan
    Write-Host ""
    
    # Force reload to ensure we have the latest shares (especially important after adding new shares)
    $config = Get-CachedConfig -Force
    $shares = @($config.Shares | Where-Object { $_.Enabled })
    if ($shares.Count -eq 0) {
        Write-Host "  No enabled shares configured." -ForegroundColor Yellow
        return
    }
    
    $success = 0
    $failed = 0
    $skipped = 0
    $netUseTimeout = Get-PreferenceValue -Name "NetUseTimeoutSeconds" -Default 15 -AsInteger
    if ($netUseTimeout -lt 5) { $netUseTimeout = 5 }
    if ($netUseTimeout -gt 120) { $netUseTimeout = 120 }
    $index = 0
    
    foreach ($share in $shares) {
        $index++
        $shareName = if ($share.Name) { $share.Name } else { "Unknown" }
        if (Test-ShareConnection -DriveLetter $share.DriveLetter) {
            Write-Host "  [ ] " -NoNewline -ForegroundColor DarkGray
            Write-Host "($index/$($shares.Count)) $shareName" -NoNewline -ForegroundColor Gray
            Write-Host " (already connected)" -ForegroundColor DarkGray
            $skipped++
            continue
        }
        
        Write-Host "  [*] " -NoNewline -ForegroundColor Cyan
        Write-Host "($index/$($shares.Count)) $shareName" -NoNewline
        Write-Host " -> $($share.DriveLetter): " -NoNewline -ForegroundColor DarkGray
        Write-Host "(timeout ${netUseTimeout}s)... " -NoNewline -ForegroundColor DarkGray
        
        $cred = Get-CredentialForShare -Username $share.Username
        if (-not $cred) {
            Write-Host "" # New line
            Write-Host "  [!] No saved credentials for $($share.Username)" -ForegroundColor Yellow
            $password = Read-Password "  Enter password: "
            if ($password.Length -eq 0) {
                Write-Host "  [X] Skipped (no password)" -ForegroundColor Red
                $failed++
                continue
            }
            $cred = New-Object System.Management.Automation.PSCredential($share.Username, $password)
            Write-Host "  [*] Connecting $shareName... " -NoNewline -ForegroundColor Cyan
        }
        
        try {
            $result = Connect-NetworkShare -SharePath $share.SharePath -DriveLetter $share.DriveLetter -Credential $cred -ReturnStatus -Silent
            if ($result.Success -or (Test-ShareConnection -DriveLetter $share.DriveLetter)) {
                Write-Host "[OK]" -ForegroundColor Green
                $success++
                
                # Offer to save credentials if they weren't saved
                if (-not (Get-CredentialForShare -Username $share.Username)) {
                    Write-Host "  Save credentials for $($share.Username)? (Y/N) [Y]: " -NoNewline
                    $save = Read-CliPrompt
                    if ($save -eq "" -or $save -match '^[Yy]$') {
                        Save-Credential -Credential $cred
                    }
                }
                
                # Update last connected
                $config = Get-CachedConfig
                $shareObj = $config.Shares | Where-Object { $_.Id -eq $share.Id }
                if ($shareObj) {
                    $shareObj.LastConnected = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
                    Save-AllShares -Config $config | Out-Null
                }
            } else {
                Write-Host "[X]" -ForegroundColor Red
                $errorText = if ($result.ErrorMessage) { $result.ErrorMessage } else { "connection did not verify" }
                Write-Host "      $errorText" -ForegroundColor DarkGray
                $failed++
            }
        }
        catch {
            Write-Host "[X]" -ForegroundColor Red
            Write-Host "      $_" -ForegroundColor DarkGray
            $failed++
        }
    }
    
    Write-Host ""
    Write-Host "  ------------------------------------------" -ForegroundColor DarkGray
    Write-Host "  Results: " -NoNewline
    Write-Host "$success connected" -NoNewline -ForegroundColor Green
    if ($failed -gt 0) {
        Write-Host ", " -NoNewline
        Write-Host "$failed failed" -NoNewline -ForegroundColor Red
    }
    if ($skipped -gt 0) {
        Write-Host ", " -NoNewline
        Write-Host "$skipped already connected" -NoNewline -ForegroundColor DarkGray
    }
    Write-Host ""
    Write-Host "  ------------------------------------------" -ForegroundColor DarkGray
    Write-Host ""
    
    Write-ActionLog -Message "Connect All completed: $success connected, $failed failed, $skipped skipped" -Level INFO -Category 'Mapping'
    
    Write-Host "  Press any key to continue..." -ForegroundColor DarkGray
    Wait-CliKey
}

function Reset-AllSharesCli {
    <#
    .SYNOPSIS
        Disconnects and reconnects all enabled shares (forces refresh)
    #>
    Clear-Host
    Write-Host ""
    Write-Host "  ======[ RECONNECT ALL SHARES ]======" -ForegroundColor Cyan
    Write-Host ""
    
    # Force reload to ensure we have the latest shares
    $config = Get-CachedConfig -Force
    $shares = @($config.Shares | Where-Object { $_.Enabled })
    if ($shares.Count -eq 0) {
        Write-Host "  No enabled shares configured." -ForegroundColor Yellow
        Write-Host ""
        Write-Host "  Press any key..." -ForegroundColor DarkGray
        Wait-CliKey
        return
    }
    
        Write-Host "  This will disconnect and reconnect " -NoNewline -ForegroundColor Yellow
    Write-Host "$($shares.Count)" -NoNewline -ForegroundColor White
    Write-Host " share(s)." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  Continue? (Y/N) [Y]: " -NoNewline
    $confirm = Read-CliPrompt
    
    if ($confirm -ne "" -and $confirm -notmatch '^[Yy]$') {
        Write-Host "  Cancelled" -ForegroundColor Gray
        return
    }
    
    Write-Host ""
    Write-Host "  Disconnecting..." -ForegroundColor Yellow
    $disconnected = 0
    foreach ($share in $shares) {
        if (Test-ShareConnection -DriveLetter $share.DriveLetter) {
            Disconnect-NetworkShare -DriveLetter $share.DriveLetter -Silent
            $disconnected++
        }
    }
    
    Write-Host "  Disconnected $disconnected share(s)" -ForegroundColor DarkGray
    Write-Host ""
        Write-Host "  Reconnecting shares..." -ForegroundColor Green
    
    $success = 0
    $failed = 0
    
    foreach ($share in $shares) {
        Write-Host "  [*] " -NoNewline -ForegroundColor Cyan
        Write-Host "$($share.Name)" -NoNewline
        Write-Host "... " -NoNewline -ForegroundColor DarkGray
        
        $cred = Get-CredentialForShare -Username $share.Username
        if (-not $cred) {
            Write-Host "" # New line
            Write-Host "  [!] No saved credentials for $($share.Username)" -ForegroundColor Yellow
            $password = Read-Password "  Enter password: "
            if ($password.Length -eq 0) {
                Write-Host "  [X] Skipped (no password)" -ForegroundColor Red
                $failed++
                continue
            }
            $cred = New-Object System.Management.Automation.PSCredential($share.Username, $password)
            Write-Host "  [*] Connecting $($share.Name)... " -NoNewline -ForegroundColor Cyan
        }
        
        try {
            Connect-NetworkShare -SharePath $share.SharePath -DriveLetter $share.DriveLetter -Credential $cred -Silent
            if (Test-ShareConnection -DriveLetter $share.DriveLetter) {
                Write-Host "[OK]" -ForegroundColor Green
                $success++
                
                # Offer to save credentials if they weren't saved
                if (-not (Get-CredentialForShare -Username $share.Username)) {
                    Write-Host "  Save credentials for $($share.Username)? (Y/N) [Y]: " -NoNewline
                    $save = Read-CliPrompt
                    if ($save -eq "" -or $save -match '^[Yy]$') {
                        Save-Credential -Credential $cred
                    }
                }
                
                # Update last connected
                $config = Get-CachedConfig
                $shareObj = $config.Shares | Where-Object { $_.Id -eq $share.Id }
                if ($shareObj) {
                    $shareObj.LastConnected = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
                    Save-AllShares -Config $config | Out-Null
                }
            } else {
                Write-Host "[X]" -ForegroundColor Red
                $failed++
            }
        }
        catch {
            Write-Host "[X]" -ForegroundColor Red
            $failed++
        }
    }
    
    Write-Host ""
    Write-Host "  ------------------------------------------" -ForegroundColor DarkGray
    Write-Host "  Results: " -NoNewline
    Write-Host "$success reconnected" -NoNewline -ForegroundColor Green
    if ($failed -gt 0) {
        Write-Host ", " -NoNewline
        Write-Host "$failed failed" -NoNewline -ForegroundColor Red
    }
    Write-Host ""
    Write-Host "  ------------------------------------------" -ForegroundColor DarkGray
    Write-Host ""
    Write-Host "  Press any key to continue..." -ForegroundColor DarkGray
    Wait-CliKey
}

function Disconnect-AllSharesCli {
    Clear-Host
    Write-Host ""
    Write-Host "  ======[ DISCONNECT ALL ]======" -ForegroundColor Cyan
    Write-Host ""
    
    # Force reload to ensure we have the latest shares
    $config = Get-CachedConfig -Force
    $shares = if ($config -and $config.Shares) { $config.Shares } else { @() }
    
    $targets = @($shares | Where-Object { $_.DriveLetter })
    
    if ($targets.Count -eq 0) {
        Write-Host "  No shares with drive letters are configured." -ForegroundColor Yellow
        return
    }
    
    Write-Host "  This will attempt to disconnect " -NoNewline -ForegroundColor Yellow
    Write-Host "$($targets.Count)" -NoNewline -ForegroundColor White
    Write-Host " configured share(s)." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  Are you sure? (Y/N) [N]: " -NoNewline
    $confirm = Read-CliPrompt
    
    if ($confirm -notmatch '^[Yy]$') {
        Write-Host "  Cancelled" -ForegroundColor Gray
        return
    }
    
    Write-Host ""
    $disconnected = 0
    $notMapped = 0
    $failed = 0
    foreach ($share in $targets) {
        Write-Host "  [*] " -NoNewline -ForegroundColor Yellow
        Write-Host "$($share.Name)" -NoNewline
        Write-Host "... " -NoNewline -ForegroundColor DarkGray
        $result = Disconnect-NetworkShare -DriveLetter $share.DriveLetter -Silent -ReturnStatus
        if ($result.Success) {
            Write-Host "[OK]" -ForegroundColor Green
            $disconnected++
        } elseif ($result.ErrorType -eq "NotMapped") {
            Write-Host "[ ]" -ForegroundColor DarkGray
            Write-Host "      Not mapped" -ForegroundColor DarkGray
            $notMapped++
        } else {
            Write-Host "[X]" -ForegroundColor Red
            if ($result.ErrorMessage) {
                Write-Host "      $($result.ErrorMessage)" -ForegroundColor DarkGray
            }
            $failed++
        }
    }
    
    Write-Host ""
    Write-Host "  ------------------------------------------" -ForegroundColor DarkGray
    Write-Host "  Disconnected " -NoNewline
    Write-Host "$disconnected" -NoNewline -ForegroundColor Yellow
    Write-Host " share(s)" -ForegroundColor Gray
    if ($notMapped -gt 0) {
        Write-Host "  Not mapped " -NoNewline
        Write-Host "$notMapped" -NoNewline -ForegroundColor DarkGray
        Write-Host " share(s)" -ForegroundColor Gray
    }
    if ($failed -gt 0) {
        Write-Host "  Failed " -NoNewline
        Write-Host "$failed" -NoNewline -ForegroundColor Red
        Write-Host " share(s)" -ForegroundColor Gray
    }
    Write-Host "  ------------------------------------------" -ForegroundColor DarkGray
    Write-Host ""
    
    Write-ActionLog -Message "Disconnect All completed: $disconnected disconnected, $notMapped not mapped, $failed failed" -Level INFO -Category 'Mapping'
    
    Write-Host "  Press any key to continue..." -ForegroundColor DarkGray
    Wait-CliKey
}

function Show-ShareStatusCli {
    Clear-Host
    Write-Host ""
    Write-Host "  ======[ STATUS ]======" -ForegroundColor Cyan
    
    $shares = @(Get-ShareConfiguration)
    if ($shares.Count -eq 0) {
        Write-Host "  No shares configured." -ForegroundColor Yellow
        return
    }
    
    Write-Host ""
    $connectedCount = 0
    $enabledCount = @($shares | Where-Object { $_.Enabled }).Count
    foreach ($share in $shares) {
        $status = Get-DetailedShareStatus -ShareId $share.Id
        
        $icon = if ($status.IsConnected) { "[*]" } else { "[ ]" }
        $iconColor = if (-not $share.Enabled) { 'DarkGray' } elseif ($status.IsConnected) { 'Green' } else { 'Yellow' }
        
        if ($status.IsConnected -and $share.Enabled) { $connectedCount++ }
        
        Write-Host "  $icon " -NoNewline -ForegroundColor $iconColor
        Write-Host "$($share.Name) " -ForegroundColor $(if ($share.Enabled) { 'White' } else { 'DarkGray' }) -NoNewline
        Write-Host "[$($share.DriveLetter):]" -ForegroundColor DarkGray
        
        $statusLine = @()
        if (-not $share.Enabled) { $statusLine += '[ ] Disabled' }
        if ($status.IsConnected) { $statusLine += "[OK] Connected" } else { $statusLine += "[X] Disconnected" }
        if (-not $status.HostOnline) { $statusLine += "[X] Host Offline" }
        if (-not $status.HasCredentials) { $statusLine += "[!] No Creds" }
        if ($status.Issue -ne "None") { $statusLine += "[!] $($status.Issue)" }
        
        if ($statusLine.Count -gt 0) {
            Write-Host "      $($statusLine -join ' | ')" -ForegroundColor $(if ($status.IsConnected) { "DarkGray" } else { "Yellow" })
        }
        Write-Host "      $($share.SharePath)" -ForegroundColor DarkGray
    }
    
    Write-Host ""
    Write-Host "  " -NoNewline
    Write-Host "-" -NoNewline -ForegroundColor DarkGray
    for ($i = 0; $i -lt 40; $i++) { Write-Host "-" -NoNewline -ForegroundColor DarkGray }
    Write-Host ""
    Write-Host "  Summary: " -NoNewline -ForegroundColor Gray
    Write-Host "$connectedCount/$enabledCount" -NoNewline -ForegroundColor $(if ($enabledCount -gt 0 -and $connectedCount -eq $enabledCount) { "Green" } elseif ($connectedCount -eq 0) { "Red" } else { "Yellow" })
    Write-Host " enabled shares connected" -ForegroundColor Gray
}

function Import-ExportConfigCli {
    Clear-Host
    Write-Host ""
    Write-Host "  ======[ BACKUP & RESTORE ]======" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  1. " -NoNewline -ForegroundColor Yellow
    Write-Host "Export Configuration" -ForegroundColor Gray -NoNewline
    Write-Host " (Create backup)" -ForegroundColor DarkGray
    Write-Host "  2. " -NoNewline -ForegroundColor Yellow
    Write-Host "Import & Replace" -ForegroundColor Gray -NoNewline
    Write-Host " (Overwrite current)" -ForegroundColor DarkGray
    Write-Host "  3. " -NoNewline -ForegroundColor Yellow
    Write-Host "Import & Merge" -ForegroundColor Gray -NoNewline
    Write-Host " (Add to current)" -ForegroundColor DarkGray
    Write-Host "  4. " -NoNewline -ForegroundColor Yellow
    Write-Host "Back to Main Menu" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  Enter choice: " -NoNewline -ForegroundColor Cyan
    $choice = Read-CliPrompt
    
    Write-Host ""
    
    switch ($choice) {
        "1" {
            Write-Host "  +- EXPORT CONFIGURATION -----------------+" -ForegroundColor Cyan
            Write-Host ""
            
            $defaultPath = Join-Path $env:USERPROFILE "Desktop\ShareManager_Backup_$(Get-Date -Format 'yyyyMMdd_HHmmss').json"
            Write-Host "  Default location:" -ForegroundColor DarkGray
            Write-Host "  $defaultPath" -ForegroundColor Gray
            Write-Host ""
            Write-Host "  Enter path (or press Enter for default): " -NoNewline
            $exportPath = Read-CliPrompt
            if ([string]::IsNullOrWhiteSpace($exportPath)) {
                $exportPath = $defaultPath
            }
            
            Write-Host ""
            Write-Host "  Exporting..." -ForegroundColor Cyan
            
            if (Export-ShareConfiguration -ExportPath $exportPath) {
                Write-Host ""
                Write-Host "  [OK] Configuration exported successfully!" -ForegroundColor Green
                Write-Host "  Location: " -NoNewline -ForegroundColor DarkGray
                Write-Host "$exportPath" -ForegroundColor White
            } else {
                Write-Host ""
                Write-Host "  [X] Export failed. Check log for details." -ForegroundColor Red
            }
            Write-Host ""
            Write-Host "  Press any key..." -ForegroundColor DarkGray
            Wait-CliKey
        }
        "2" {
            Write-Host "  +- IMPORT & REPLACE ---------------------+" -ForegroundColor Yellow
            Write-Host ""
            Write-Host "  [!] WARNING: This will DELETE all current shares" -ForegroundColor Yellow
            Write-Host "            and replace with the imported config." -ForegroundColor Yellow
            Write-Host ""
            Write-Host "  Enter backup file path: " -NoNewline
            $importPath = Read-CliPrompt
            
            if (-not [string]::IsNullOrWhiteSpace($importPath)) {
                if (-not (Test-Path $importPath)) {
                    Write-Host ""
                    Write-Host "  [X] File not found: $importPath" -ForegroundColor Red
                    return
                }
                
                Write-Host ""
                Write-Host "  Type 'REPLACE' to confirm: " -NoNewline
                $confirm = Read-CliPrompt
                
                if ($confirm -eq "REPLACE") {
                    Write-Host ""
                    Write-Host "  Importing..." -ForegroundColor Cyan
                    
                    $result = Import-ShareConfiguration -ImportPath $importPath -Merge $false
                    
                    if ($result.Success) {
                        Write-Host ""
                        Write-Host "  [OK] Configuration replaced successfully!" -ForegroundColor Green
                        Write-Host "  Imported: " -NoNewline -ForegroundColor DarkGray
                        Write-Host "$($result.Added)" -NoNewline -ForegroundColor White
                        Write-Host " share(s)" -ForegroundColor DarkGray
                    } else {
                        Write-Host ""
                        Write-Host "  [X] Import failed" -ForegroundColor Red
                    }
                } else {
                    Write-Host ""
                    Write-Host "  Cancelled" -ForegroundColor Gray
                }
                Write-Host ""
                Write-Host "  Press any key..." -ForegroundColor DarkGray
                Wait-CliKey
            }
        }
        "3" {
            Write-Host "  +- IMPORT & MERGE -----------------------+" -ForegroundColor Cyan
            Write-Host ""
            Write-Host "  This will add shares from the backup file" -ForegroundColor Gray
            Write-Host "  to your current configuration." -ForegroundColor Gray
            Write-Host "  (Duplicates will be automatically skipped)" -ForegroundColor DarkGray
            Write-Host ""
            Write-Host "  Enter backup file path: " -NoNewline
            $importPath = Read-CliPrompt
            
            if (-not [string]::IsNullOrWhiteSpace($importPath)) {
                if (-not (Test-Path $importPath)) {
                    Write-Host ""
                    Write-Host "  [X] File not found: $importPath" -ForegroundColor Red
                    return
                }
                
                Write-Host ""
                Write-Host "  Merging..." -ForegroundColor Cyan
                
                $result = Import-ShareConfiguration -ImportPath $importPath -Merge $true
                
                if ($result.Success) {
                    Write-Host ""
                    Write-Host "  [OK] Configuration merged successfully!" -ForegroundColor Green
                    Write-Host "  Added: " -NoNewline -ForegroundColor DarkGray
                    Write-Host "$($result.Added)" -NoNewline -ForegroundColor White
                    Write-Host " new share(s)" -ForegroundColor DarkGray
                    if ($result.Skipped -gt 0) {
                        Write-Host "  Updated: " -NoNewline -ForegroundColor DarkGray
                        Write-Host "$($result.Skipped)" -NoNewline -ForegroundColor Cyan
                        Write-Host " existing share(s)" -ForegroundColor DarkGray
                    }
                } else {
                    Write-Host ""
                    Write-Host "  [X] Merge failed" -ForegroundColor Red
                }
                Write-Host ""
                Write-Host "  Press any key..." -ForegroundColor DarkGray
                Wait-CliKey
            }
        }
    }
}
function Show-CLI-Menu {
    Clear-Host
    
    # Show quick status summary
    $shares = @(Get-ShareConfiguration)
    $total = $shares.Count
    
    # Count connected shares properly
    $connected = 0
    $disconnected = 0
    $enabledCount = @($shares | Where-Object { $_.Enabled }).Count
    foreach ($share in @($shares | Where-Object { $_.Enabled })) {
        if (Test-ShareConnection -DriveLetter $share.DriveLetter) {
            $connected++
        } else {
            $disconnected++
        }
    }
    
    Write-Host ''
    Write-Host "  SHARE MANAGER v$version" -NoNewline -ForegroundColor Cyan
    Write-Host "   by $author" -ForegroundColor DarkGray
    Write-Host "  Status: " -NoNewline -ForegroundColor Gray
    
    if ($total -eq 0) {
        Write-Host "No shares configured" -ForegroundColor Yellow
    } elseif ($enabledCount -eq 0) {
        Write-Host "No enabled shares ($total disabled)" -ForegroundColor Yellow
    } else {
        Write-Host "$connected/$enabledCount" -NoNewline -ForegroundColor $(if ($enabledCount -gt 0 -and $connected -eq $enabledCount) { "Green" } elseif ($connected -eq 0) { "Red" } else { "Yellow" })
        Write-Host " connected (enabled shares)" -NoNewline -ForegroundColor Gray
        $disabledCount = $total - $enabledCount
        if ($disabledCount -gt 0) { Write-Host " ($disabledCount disabled)" -ForegroundColor DarkGray }
        else { Write-Host '' }
    }
    Write-Host ''
    Write-Host '  SHARES' -ForegroundColor Cyan
    Write-Host '  1' -NoNewline -ForegroundColor Yellow
    Write-Host ' Add share      ' -NoNewline -ForegroundColor Gray
    Write-Host '2' -NoNewline -ForegroundColor Yellow
    Write-Host ' Manage shares      ' -NoNewline -ForegroundColor Gray
    Write-Host '3' -NoNewline -ForegroundColor Yellow
    Write-Host ' Status' -ForegroundColor Gray

    if ($total -eq 0) {
        Write-Host '  Try adding a network share to get started!' -ForegroundColor Yellow
    } else {
        Write-Host ''
        Write-Host '  CONNECTIONS' -ForegroundColor Cyan
        if ($disconnected -gt 0) {
            Write-Host '  C' -NoNewline -ForegroundColor Yellow
            Write-Host " Connect all ($disconnected remaining)" -ForegroundColor Gray
        }
        if ($enabledCount -gt 0) {
            Write-Host '  D' -NoNewline -ForegroundColor Yellow
            Write-Host ' Disconnect all     ' -NoNewline -ForegroundColor Gray
            Write-Host 'N' -NoNewline -ForegroundColor Yellow
            Write-Host ' Reconnect all' -ForegroundColor Gray
        } else {
            Write-Host '  D' -NoNewline -ForegroundColor Yellow
            Write-Host ' Disconnect all' -ForegroundColor Gray
        }
    }

    Write-Host ''
    Write-Host '  TOOLS & SETTINGS' -ForegroundColor Cyan
    Write-Host '  P' -NoNewline -ForegroundColor Yellow
    Write-Host ' Preferences     ' -NoNewline -ForegroundColor Gray
    Write-Host 'K' -NoNewline -ForegroundColor Yellow
    Write-Host ' Credentials       ' -NoNewline -ForegroundColor Gray
    Write-Host 'B' -NoNewline -ForegroundColor Yellow
    Write-Host ' Backup/restore' -ForegroundColor Gray
    Write-Host '  L' -NoNewline -ForegroundColor Yellow
    Write-Host ' Logs            ' -NoNewline -ForegroundColor Gray
    Write-Host 'U' -NoNewline -ForegroundColor Yellow
    Write-Host ' Updates           ' -NoNewline -ForegroundColor Gray
    Write-Host 'H' -NoNewline -ForegroundColor Yellow
    Write-Host ' Help' -ForegroundColor Gray
    Write-Host '  G' -NoNewline -ForegroundColor Yellow
    Write-Host ' GUI mode        ' -NoNewline -ForegroundColor Gray
    Write-Host 'O' -NoNewline -ForegroundColor Yellow
    Write-Host ' Open docs         ' -NoNewline -ForegroundColor Gray
    Write-Host 'Q' -NoNewline -ForegroundColor Yellow
    Write-Host ' Quit' -ForegroundColor Gray
}

function Read-CliMenuKey {
    <# .SYNOPSIS
        Reads one menu choice. In a console a single key press is enough (Esc returns 'B'); with
        redirected input a line is read instead. Returns the choice in upper case.
    #>
    param([string]$Prompt = 'Choice (Esc goes back)')
    if (Test-CliInteractiveInput) {
        Write-Host "  ${Prompt}: " -NoNewline -ForegroundColor Cyan
        $key = Read-CliKey
        if ($key.VirtualKeyCode -eq 27) { Write-Host ''; return 'B' }
        if ($key.VirtualKeyCode -eq 13) { Write-Host ''; return '' }
        $text = [string]$key.Character
        Write-Host $text
        return $text.Trim().ToUpperInvariant()
    }
    try { $line = Read-CliPrompt "  $Prompt" } catch [System.OperationCanceledException] { return 'B' }
    if ($null -eq $line) { return 'B' }
    return $line.Trim().ToUpperInvariant()
}

function Wait-CliKeyPress {
    param([string]$Message = 'Press any key to continue...')
    Write-Host ''
    Write-Host "  $Message" -ForegroundColor DarkGray
    if (Test-CliInteractiveInput) { $null = Read-CliKey }
}

function Write-CliToggleOption {
    param([string]$Key, [string]$Label, [bool]$Value, [string]$Note = '')
    Write-Host "  $Key" -NoNewline -ForegroundColor Yellow
    Write-Host (" {0,-28}" -f $Label) -NoNewline -ForegroundColor Gray
    if ($Value) { Write-Host 'On ' -NoNewline -ForegroundColor Green }
    else { Write-Host 'Off' -NoNewline -ForegroundColor DarkGray }
    if ($Note) { Write-Host "  $Note" -ForegroundColor DarkGray } else { Write-Host '' }
}

function Write-CliValueOption {
    param([string]$Key, [string]$Label, [string]$Value, [string]$Note = '')
    Write-Host "  $Key" -NoNewline -ForegroundColor Yellow
    Write-Host (" {0,-28}" -f $Label) -NoNewline -ForegroundColor Gray
    Write-Host $Value -NoNewline -ForegroundColor White
    if ($Note) { Write-Host "  $Note" -ForegroundColor DarkGray } else { Write-Host '' }
}

function Read-CliNumber {
    <# .SYNOPSIS
        Asks for a whole number in a range. Enter keeps the current value; Esc cancels ($null).
    #>
    param([string]$Prompt, [int]$Minimum, [int]$Maximum, [int]$Current)
    while ($true) {
        try { $text = Read-CliPrompt "  $Prompt ($Minimum-$Maximum, Enter keeps $Current)" }
        catch [System.OperationCanceledException] { return $null }
        if ([string]::IsNullOrWhiteSpace($text)) { return $Current }
        $parsed = 0
        if ([int]::TryParse($text.Trim(), [ref]$parsed) -and $parsed -ge $Minimum -and $parsed -le $Maximum) { return $parsed }
        Write-Host "  Enter a number between $Minimum and $Maximum." -ForegroundColor Yellow
    }
}

function Set-CliPersistentMapping {
    param([bool]$Enabled)
    $previous = Get-PreferenceValue -Name 'PersistentMapping' -Default $false -AsBoolean
    [void](Set-PreferenceValue -Name 'PersistentMapping' -Value $Enabled)
    if ($Enabled -and -not $previous) {
        Install-LogonScript
        return 'Shares will reconnect at the next logon.'
    }
    if (-not $Enabled -and $previous) {
        Remove-LogonScript
        return 'Shares will no longer reconnect at logon.'
    }
    return ''
}

function Set-CliPreferences {
    $message = ''
    while ($true) {
        $persistent = Get-PreferenceValue -Name 'PersistentMapping' -Default $false -AsBoolean
        $keepConnected = Get-PreferenceValue -Name 'KeepConnected' -Default $false -AsBoolean
        $unmapOld = Get-PreferenceValue -Name 'UnmapOldMapping' -Default $false -AsBoolean
        $syncLabel = Get-PreferenceValue -Name 'SyncShareNameToDriveLabel' -Default $true -AsBoolean
        $uncTimeout = Get-PreferenceValue -Name 'UncProbeTimeoutSeconds' -Default 3 -AsInteger
        $netUseTimeout = Get-PreferenceValue -Name 'NetUseTimeoutSeconds' -Default 15 -AsInteger
        $mode = [string](Get-PreferenceValue -Name 'PreferredMode' -Default 'Prompt')
        if (-not $mode) { $mode = 'Prompt' }
        $modeText = if ($mode -eq 'Prompt') { 'Ask each time' } else { $mode }
        $shortcutStatus = Get-DesktopShortcutStatus
        $shortcutView = Get-DesktopShortcutView -Status $shortcutStatus
        # The state as the value, what key 8 does as the note.
        $shortcutState = switch ([string]$shortcutStatus.State) {
            'Current' { @('Opens this copy', '(8 removes it)') }
            'Other' { @('Another copy', '(8 points it here)') }
            'Broken' { @('Broken', '(8 repairs it)') }
            'Unreadable' { @('Unreadable', '(8 replaces it)') }
            default { @('None', '(8 creates it)') }
        }
        # GUI style: Classic, Modern, or Modern with the Windows 11 style (PowerShell 7.5+).
        $theme = [string](Get-PreferenceValue -Name 'Theme' -Default 'Classic')
        $fluentStyle = Get-PreferenceValue -Name 'FluentStyle' -Default $true -AsBoolean
        $styles = @('Classic', 'Modern')
        if ((Get-WindowsBuildNumber) -ge (Get-FluentRequirement).WindowsBuild) { $styles += 'Windows 11' }
        $style = if ($theme -ne 'Modern') { 'Classic' } elseif ($fluentStyle -and $styles -contains 'Windows 11') { 'Windows 11' } else { 'Modern' }

        Clear-Host
        Write-Host ''
        Write-Host '  PREFERENCES' -ForegroundColor Cyan
        Write-Host '  -----------' -ForegroundColor DarkGray
        Write-Host '  CONNECTIONS' -ForegroundColor Cyan
        Write-CliToggleOption -Key '1' -Label 'Reconnect at logon' -Value $persistent
        Write-CliToggleOption -Key '2' -Label 'Keep drives connected' -Value $keepConnected -Note '(while the GUI is open)'
        Write-CliToggleOption -Key '3' -Label 'Unmap old letter on change' -Value $unmapOld
        Write-CliToggleOption -Key '4' -Label 'Use share name as label' -Value $syncLabel
        Write-Host ''
        Write-Host '  TIMEOUTS' -ForegroundColor Cyan
        Write-CliValueOption -Key '5' -Label 'Share check' -Value "$uncTimeout s"
        Write-CliValueOption -Key '6' -Label 'Connect' -Value "$netUseTimeout s"
        Write-Host ''
        Write-Host '  STARTUP' -ForegroundColor Cyan
        Write-CliValueOption -Key '7' -Label 'Start in' -Value $modeText -Note '(CLI, GUI or Ask each time)'
        Write-CliValueOption -Key '8' -Label 'Desktop shortcut' -Value $shortcutState[0] -Note $shortcutState[1]
        if ($shortcutStatus.State -in @('Other', 'Broken') -and $shortcutStatus.TargetScript) {
            # Under the value column, so the path reads as part of the setting.
            Write-Host ((' ' * 32) + $shortcutStatus.TargetScript) -ForegroundColor DarkGray
        }
        Write-Host ''
        Write-Host '  WINDOW' -ForegroundColor Cyan
        Write-CliValueOption -Key '9' -Label 'Style' -Value $style -Note "($($styles -join ', ' -replace ', ([^,]+)$', ' or $1'))"
        Write-Host ''
        Write-CliMenuOption -Key 'B' -Label 'Back'
        Write-Host ''
        if ($message) {
            Write-Host "  $message" -ForegroundColor $(if ($message -match 'could not|failed') { 'Red' } else { 'Green' })
            Write-Host ''
            $message = ''
        }

        $choice = Read-CliMenuKey -Prompt 'Press a number to change (Esc goes back)'
        switch ($choice) {
            '1' { $message = Set-CliPersistentMapping -Enabled (-not $persistent); if (-not $message) { $message = 'Saved.' } }
            '2' {
                [void](Set-PreferenceValue -Name 'KeepConnected' -Value (-not $keepConnected))
                $message = if ($keepConnected) { 'Dropped drives are no longer reconnected.' } else { 'The GUI reconnects dropped drives every few minutes.' }
            }
            '3' { [void](Set-PreferenceValue -Name 'UnmapOldMapping' -Value (-not $unmapOld)); $message = 'Saved.' }
            '4' { [void](Set-PreferenceValue -Name 'SyncShareNameToDriveLabel' -Value (-not $syncLabel)); $message = 'Saved.' }
            '5' {
                $value = Read-CliNumber -Prompt 'Seconds to wait for a share to answer' -Minimum 1 -Maximum 30 -Current $uncTimeout
                if ($null -ne $value -and $value -ne $uncTimeout) { [void](Set-PreferenceValue -Name 'UncProbeTimeoutSeconds' -Value $value); $message = 'Saved.' }
            }
            '6' {
                $value = Read-CliNumber -Prompt 'Seconds to wait for a connection' -Minimum 5 -Maximum 120 -Current $netUseTimeout
                if ($null -ne $value -and $value -ne $netUseTimeout) { [void](Set-PreferenceValue -Name 'NetUseTimeoutSeconds' -Value $value); $message = 'Saved.' }
            }
            '7' {
                $modes = @('CLI', 'GUI', 'Prompt')
                $next = $modes[([array]::IndexOf($modes, $mode) + 1) % $modes.Count]
                [void](Set-PreferenceValue -Name 'PreferredMode' -Value $next)
                $message = "Share Manager now starts in: $(if ($next -eq 'Prompt') { 'Ask each time' } else { $next })"
            }
            '8' { $message = Invoke-DesktopShortcutAction -Action $shortcutView.Action }
            '9' {
                $next = $styles[([array]::IndexOf($styles, $style) + 1) % $styles.Count]
                [void](Set-PreferenceValue -Name 'Theme' -Value $(if ($next -eq 'Classic') { 'Classic' } else { 'Modern' }))
                if ($next -ne 'Classic') {
                    $wantFluent = $next -eq 'Windows 11'
                    [void](Set-PreferenceValue -Name 'FluentStyle' -Value $wantFluent)
                    # As in the GUI: turning the Windows 11 style on offers PowerShell 7 again when it is missing.
                    if ($wantFluent -and -not $fluentStyle) { [void](Set-PreferenceValue -Name 'PowerShell7Prompt' -Value 'Ask') }
                }
                $message = "The GUI opens in the $next style next time."
            }
            'B' { return }
            'Q' { return }
            '' { }
            default { $message = '' }
        }
    }
}

function Update-CliCredentialsMenu {
    $message = ''
    $messageColor = 'Green'
    while ($true) {
        $creds = @(Get-AllCredentials | Sort-Object Username)
        $allShares = @(Get-ShareConfiguration)
        Clear-Host
        Write-Host ''
        Write-Host '  CREDENTIALS' -ForegroundColor Cyan
        Write-Host '  -----------' -ForegroundColor DarkGray
        if ($creds.Count -eq 0) {
            Write-Host '  No saved credentials yet.' -ForegroundColor DarkGray
        } else {
            $index = 1
            foreach ($c in $creds) {
                $used = @($allShares | Where-Object { $_.Username -eq $c.Username }).Count
                Write-Host ("  {0,2}" -f $index) -NoNewline -ForegroundColor DarkGray
                Write-Host (" {0,-30}" -f $c.Username) -NoNewline -ForegroundColor White
                $usage = if ($used -eq 1) { 'used by 1 share' } elseif ($used -gt 1) { "used by $used shares" } else { 'not used' }
                Write-Host $usage -ForegroundColor DarkGray
                $index++
            }
        }
        Write-Host ''
        Write-CliMenuOption -Key 'A' -Label 'Add or change'
        if ($creds.Count -gt 0) { Write-CliMenuOption -Key 'R' -Label 'Remove' }
        Write-CliMenuOption -Key 'E' -Label 'Export backup'
        Write-CliMenuOption -Key 'I' -Label 'Import backup'
        Write-CliMenuOption -Key 'B' -Label 'Back'
        Write-Host ''
        if ($message) {
            Write-Host "  $message" -ForegroundColor $messageColor
            Write-Host ''
            $message = ''
            $messageColor = 'Green'
        }

        $choice = Read-CliMenuKey
        try {
            switch ($choice) {
                'A' {
                    $username = Read-CliPrompt '  Username (Esc cancels)'
                    if ([string]::IsNullOrWhiteSpace($username)) { $message = 'Nothing saved: the username was empty.'; $messageColor = 'Yellow'; break }
                    $username = $username.Trim()
                    $password = Read-Password "  Password for ${username}: "
                    if ($password.Length -eq 0) { $message = 'Nothing saved: the password was empty.'; $messageColor = 'Yellow'; break }
                    Save-Credential -Credential (New-Object System.Management.Automation.PSCredential($username, $password))
                    $message = "Saved the password for $username."
                }
                'R' {
                    if ($creds.Count -eq 0) { break }
                    $pick = Read-CliPrompt "  Number to remove (1-$($creds.Count), Esc cancels)"
                    $number = 0
                    if (-not [int]::TryParse(([string]$pick).Trim(), [ref]$number) -or $number -lt 1 -or $number -gt $creds.Count) {
                        $message = 'Nothing removed.'; $messageColor = 'Yellow'; break
                    }
                    $username = $creds[$number - 1].Username
                    $confirm = Read-CliPrompt "  Remove the password for ${username}? (Y/N)"
                    if ($confirm -notmatch '^\s*[Yy]') { $message = 'Nothing removed.'; $messageColor = 'Yellow'; break }
                    Remove-Credential -Username $username
                    $message = "Removed the password for $username."
                }
                'E' {
                    Write-Host ''
                    Export-Credentials
                    Wait-CliKeyPress
                }
                'I' {
                    Write-Host ''
                    Write-CliMenuOption -Key 'M' -Label 'Merge with the saved credentials (default)'
                    Write-CliMenuOption -Key 'R' -Label 'Replace all saved credentials'
                    $mode = Read-CliMenuKey -Prompt 'Import mode (Enter merges, Esc cancels)'
                    if ($mode -eq 'B') { break }
                    $path = Read-CliPrompt '  Path to the backup file (Esc cancels)'
                    $path = ([string]$path).Trim().Trim('"')
                    if (-not $path) { $message = 'Nothing imported.'; $messageColor = 'Yellow'; break }
                    Import-Credentials -ImportPath $path -Merge:($mode -ne 'R')
                    Wait-CliKeyPress
                }
                'B' { return }
                'Q' { return }
                default { }
            }
        } catch [System.OperationCanceledException] {
            $message = 'Cancelled.'
            $messageColor = 'Yellow'
        }
    }
}

function Get-AutoMapScriptContent {
    <# .SYNOPSIS
        The AutoMap logon script as Install-LogonScript writes it: the template below with the version,
        the Windows API source and the functions it shares with Share Manager filled in.
    #>
    $logonScript = @'
# Auto-generated by Share Manager v__SM_VERSION__ (multi-share, DPAPI-protected)
# Per-share retries and access verification
param()
$baseFolder = Join-Path $env:APPDATA "Share_Manager"
$keyPath    = Join-Path $baseFolder "key.bin"
$sharesPath = Join-Path $baseFolder "shares.json"
$credsPath  = Join-Path $baseFolder "creds.json"
$logPath    = Join-Path $baseFolder "LogonScript.log"

# Structured events log and session tracking
$eventsPath = Join-Path $baseFolder "LogonScript.events.jsonl"
$sessionId  = [guid]::NewGuid().ToString()

# Windows API for mapping and saving credentials: the password never goes on a command line.
$nativeNetworkSource = @"
__SM_NATIVE_NETWORK__
"@

# Shared with Share Manager: log redaction and native mapping.
__SM_NATIVE_FUNCTIONS__

function Invoke-LogFileRotation {
    param([string]$Path, [string]$Prefix)
    if (-not (Test-Path $Path)) { return }
    $fi = Get-Item $Path
    $ageDays = (Get-Date) - $fi.LastWriteTime
    $sizeMB  = [math]::Round($fi.Length / 1MB, 2)
    if ($ageDays.TotalDays -ge 30 -or $sizeMB -ge 5) {
        $stamp = (Get-Date).ToString("yyyy-MM-dd_HHmmss")
        $arch  = Join-Path $baseFolder ("$Prefix`_$stamp" + [System.IO.Path]::GetExtension($Path))
        Rename-Item -Path $Path -NewName (Split-Path $arch -Leaf) -ErrorAction SilentlyContinue
        New-Item -Path $Path -ItemType File -Force | Out-Null
    }
}

function Write-Log {
    param(
        [Parameter(Mandatory)] [string]$Message,
        [ValidateSet('DEBUG','INFO','WARN','ERROR')] [string]$Level = 'INFO',
        [string]$Category,
        [hashtable]$Data
    )
    if (-not (Test-Path $baseFolder)) { New-Item -Path $baseFolder -ItemType Directory -Force | Out-Null }
    if (-not (Test-Path $logPath))     { New-Item -Path $logPath -ItemType File -Force | Out-Null }
    if (-not (Test-Path $eventsPath))  { New-Item -Path $eventsPath -ItemType File -Force | Out-Null }
    # No network paths, profile folders, user or computer names in either log.
    $Message = Protect-LogText -Text $Message
    if ($Data) {
        $safeData = @{}
        foreach ($key in $Data.Keys) {
            $safeData[$key] = if ($Data[$key] -is [string]) { Protect-LogText -Text $Data[$key] } else { $Data[$key] }
        }
        $Data = $safeData
    }
    $ts = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $prefix = if ($Category) { "[$Level][$Category]" } else { "[$Level]" }
    if ($Level -ne 'DEBUG') {
        "$ts`t$prefix $Message" | Out-File -FilePath $logPath -Encoding UTF8 -Append
    }
    # GDPR: no personal data in structured logs
    $evt = [ordered]@{
        ts            = (Get-Date).ToString("o")
        level         = $Level
        msg           = $Message
        category      = $Category
        source        = 'AUTO'
        correlationId = $null
        sessionId     = $sessionId
        pid           = $PID
        ver           = '__SM_VERSION__'
        data          = $Data
    }
    ($evt | ConvertTo-Json -Compress) | Out-File -FilePath $eventsPath -Encoding UTF8 -Append
}

function Convert-SecureStringToPlainText {
    param([System.Security.SecureString]$SecureString)

    $bstrPtr = [IntPtr]::Zero
    try {
        $bstrPtr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecureString)
        return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstrPtr)
    }
    finally {
        if ($bstrPtr -ne [IntPtr]::Zero) {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstrPtr)
        }
    }
}

function Invoke-AutoMapNetUseDelete {
    param([string]$Drive, [int]$TimeoutSeconds = 15)

    $job = $null
    try {
        $job = Start-Job -ScriptBlock {
            param($drive)
            Add-Type -TypeDefinition @"
using System.Runtime.InteropServices;
public static class ShareManagerDisconnect {
    [DllImport("mpr.dll", CharSet = CharSet.Unicode)]
    public static extern int WNetCancelConnection2W(string name, int flags, bool force);
}
"@
            # Keep the remembered profile and refuse to close open files.
            $code = [ShareManagerDisconnect]::WNetCancelConnection2W($drive, 0, $false)
            [PSCustomObject]@{ ExitCode = $code; Output = "Disconnect returned $code." }
        } -ArgumentList $Drive
        if (Wait-Job -Job $job -Timeout $TimeoutSeconds) {
            return Receive-Job -Job $job -ErrorAction Stop
        }
        return [PSCustomObject]@{ ExitCode = 1460; Output = 'Disconnect timed out.' }
    } catch {
        return [PSCustomObject]@{ ExitCode = 1; Output = 'Disconnect failed.' }
    } finally {
        if ($job) {
            Stop-Job -Job $job -ErrorAction SilentlyContinue
            Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
        }
    }
}

function Invoke-AutoMapNetUseQuery {
    param([string]$Drive, [int]$TimeoutSeconds = 15)

    $job = $null
    try {
        $job = Start-Job -ScriptBlock {
            param($drive)
            if ($drive) { net use $drive 2>&1 | Out-String } else { net use 2>&1 | Out-String }
        } -ArgumentList $Drive
        if (Wait-Job -Job $job -Timeout $TimeoutSeconds) { return Receive-Job -Job $job -ErrorAction Stop }
        throw 'Mapping query timed out.'
    } finally {
        if ($job) {
            Stop-Job -Job $job -ErrorAction SilentlyContinue
            Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
        }
    }
}

function Get-AutoMapServerTarget {
    param([string]$SharePath)

    if ($SharePath -match '^\\\\([^\\]+)') {
        return "\\$($Matches[1])"
    }
    return $SharePath
}

function Get-AutoMapCredentialTargets {
    param([string]$SharePath)

    # The bare server name; Windows rejects "\\server" as a credential target (error 87).
    if ($SharePath -match '^\\\\([^\\]+)') {
        return @($Matches[1])
    }
    return @($SharePath)
}

function Get-AutoMapServerConnections {
    param([string]$ServerTarget)

    try { $allConnections = Invoke-AutoMapNetUseQuery -Drive '' } catch { return @() }
    $escaped = [regex]::Escape($ServerTarget)
    $matches = @()
    foreach ($line in ($allConnections -split "`r?`n")) {
        if ($line -match $escaped) {
            $matches += $line.Trim()
        }
    }
    return @($matches)
}

function Set-AutoMapCredentialTarget {
    param(
        [string]$ServerTarget,
        [string]$Username,
        [string]$Password
    )

    if ([string]::IsNullOrWhiteSpace($ServerTarget) -or
        [string]::IsNullOrWhiteSpace($Username) -or
        [string]::IsNullOrEmpty($Password)) {
        return [PSCustomObject]@{
            Updated = $false
            ExitCode = 0
            Output = "Skipped credential target update"
        }
    }

    # Credential Manager through its API, as cmdkey /add would save it.
    try {
        if (-not ('ShareManagerNetwork' -as [type])) { Add-Type -TypeDefinition $nativeNetworkSource }
        $code = [ShareManagerNetwork]::WriteDomainCredential($ServerTarget, $Username, $Password)
        $output = if ($code -eq 0) { 'Credential saved.' } else { (New-Object System.ComponentModel.Win32Exception($code)).Message }
    } catch {
        $code = 1
        $output = "Credential could not be saved: $($_.Exception.Message)"
    }
    return [PSCustomObject]@{
        Updated = ($code -eq 0)
        ExitCode = $code
        Output = $output
    }
}

function Get-AutoMapSmbMapping {
    param([string]$Drive, [int]$TimeoutSeconds = 15)
    $job = $null
    try {
        $job = Start-Job -ScriptBlock {
            param($drive)
            if (Get-Command Get-SmbMapping -ErrorAction SilentlyContinue) {
                Get-SmbMapping -LocalPath $drive -ErrorAction SilentlyContinue | Select-Object -First 1
            }
        } -ArgumentList $Drive
        if (Wait-Job -Job $job -Timeout $TimeoutSeconds) { return Receive-Job -Job $job -ErrorAction Stop }
        throw 'SMB mapping lookup timed out.'
    } finally {
        if ($job) {
            Stop-Job -Job $job -ErrorAction SilentlyContinue
            Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
        }
    }
}

function Invoke-AutoMapNetUseMap {
    param(
        [string]$Drive,
        [string]$Share,
        [string]$Username,
        [string]$Password,
        [int]$TimeoutSeconds,
        [bool]$CredentialPrepared = $false
    )

    $job = $null
    try {
        if ($Username -and [string]::IsNullOrEmpty($Password)) {
            return [PSCustomObject]@{ Output = 'Configured credentials are unavailable; refusing to use a different Windows identity.'; ExitCode = 1326 }
        }
        # The job receives the mapping function as text: it runs in another process.
        $job = Start-Job -ScriptBlock {
            param($drive, $share, $username, $password, $credentialPrepared, $mapText, $source)
            $smbSaveErrorCode = $null
            $smbSaveErrorType = $null
            $smbSaveErrorMessage = $null
            $smbCommand = Get-Command New-SmbMapping -ErrorAction SilentlyContinue
            if (-not $credentialPrepared -and $password -and $smbCommand -and $smbCommand.Parameters.ContainsKey('SaveCredentials')) {
                try {
                    New-SmbMapping -LocalPath $drive -RemotePath $share -UserName $username -Password $password -Persistent $true -SaveCredentials -ErrorAction Stop | Out-Null
                    return [PSCustomObject]@{ Output = 'SMB mapping created with saved credentials.'; ExitCode = 0; Backend = 'New-SmbMapping'; CredentialsSaved = $true; SaveErrorCode = $null }
                } catch {
                    # Preserve the explicit-credential fallback when saving credentials is unsupported by policy.
                    $smbSaveErrorCode = $_.Exception.HResult
                    $smbSaveErrorType = $_.Exception.GetType().FullName
                    $smbSaveErrorMessage = ([string]$_.Exception.Message).Replace($password, '[REDACTED]') -replace '[\r\n]+', ' '
                    $win32Code = $smbSaveErrorCode -band 0xFFFF
                    if ($win32Code -in @(5, 86, 1326, 1219, 1330, 1331, 1909)) {
                        return [PSCustomObject]@{ Output = "SMB authentication or session conflict ($win32Code)."; ExitCode = $win32Code; Backend = 'New-SmbMapping'; CredentialsSaved = $false; SaveErrorCode = $smbSaveErrorCode; SaveErrorType = $smbSaveErrorType; SaveErrorMessage = $smbSaveErrorMessage }
                    }
                }
            }
            # Without a password the signed-in identity (or a saved Windows credential) is used.
            $map = [scriptblock]::Create($mapText)
            $mapping = & $map -Drive $drive -Share $share -Username $username -Password $password -Remember $true -Source $source
            [PSCustomObject]@{
                Output = $mapping.Output
                ExitCode = $mapping.ExitCode
                Backend = 'WNetAddConnection2'
                CredentialsSaved = $false
                SaveErrorCode = $smbSaveErrorCode
                SaveErrorType = $smbSaveErrorType
                SaveErrorMessage = $smbSaveErrorMessage
            }
        } -ArgumentList $Drive, $Share, $Username, $Password, $CredentialPrepared, (Get-Command Invoke-NativeDriveMapping).ScriptBlock.ToString(), $nativeNetworkSource

        $completed = Wait-Job -Job $job -Timeout $TimeoutSeconds
        if ($completed) {
            $jobResult = Receive-Job -Job $job -ErrorAction SilentlyContinue
            if ($jobResult) {
                return [PSCustomObject]@{
                    Output = $jobResult.Output
                    ExitCode = [int]$jobResult.ExitCode
                    Backend = $jobResult.Backend
                    CredentialsSaved = $jobResult.CredentialsSaved
                    SaveErrorCode = $jobResult.SaveErrorCode
                    SaveErrorType = $jobResult.SaveErrorType
                    SaveErrorMessage = $jobResult.SaveErrorMessage
                }
            }
        }

        return [PSCustomObject]@{
            Output = "net use timed out after ${TimeoutSeconds}s"
            ExitCode = 1460
        }
    }
    catch {
        return [PSCustomObject]@{
            Output = "net use failed: $_"
            ExitCode = 1
        }
    }
    finally {
        if ($job) {
            try { Stop-Job -Job $job -ErrorAction Stop | Out-Null } catch { }
            try { Remove-Job -Job $job -Force | Out-Null } catch { }
        }
    }
}

function Test-AutoMapDriveAccess {
    param([string]$Drive, [int]$TimeoutSeconds = 15)

    $job = $null
    try {
        $job = Start-Job -ScriptBlock {
            param($root)
            Test-Path -LiteralPath $root -PathType Container -ErrorAction Stop
        } -ArgumentList ($Drive.TrimEnd('\') + '\')
        if (Wait-Job -Job $job -Timeout $TimeoutSeconds) {
            $result = @(Receive-Job -Job $job -ErrorAction Stop)
            return ($result.Count -eq 1 -and $result[0] -eq $true)
        }
        return $false
    } catch {
        return $false
    } finally {
        if ($job) {
            Stop-Job -Job $job -ErrorAction SilentlyContinue
            Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
        }
    }
}

function Get-AutoMapLocalDrive {
    param([string]$Drive)
    Get-PSDrive -Name $Drive.TrimEnd(':') -PSProvider FileSystem -ErrorAction SilentlyContinue
}

function Get-AutoMapExecutionContext {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return @{ elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); sessionId = (Get-Process -Id $PID).SessionId }
    } finally { $identity.Dispose() }
}

function Get-AutoMapFailureKind {
    param([int]$ExitCode, [string]$Output)
    if ($ExitCode -in @(5, 86, 1326, 1330, 1331, 1909) -or $Output -match '\b(1326|1330|1331|1909|86)\b') { return 'Authentication' }
    if ($ExitCode -eq 1219 -or $Output -match '\b1219\b') { return 'MultipleConnections' }
    if ($ExitCode -in @(85, 1202) -or $Output -match '\b(85|1202)\b') { return 'DriveInUse' }
    if ($ExitCode -eq 67 -or $Output -match '\b67\b') { return 'InvalidPath' }
    return 'NetworkOrAccess'
}

# Rotate and write a start marker
Invoke-LogFileRotation -Path $logPath -Prefix 'LogonScript'
Invoke-LogFileRotation -Path $eventsPath -Prefix 'LogonScript.events'

# Track script execution time
$scriptStartTime = Get-Date
$psVersion = $PSVersionTable.PSVersion.ToString()
$psEditionInfo = $PSVersionTable.PSEdition

Write-Log -Message "========================================" -Category 'AutoMap'
Write-Log -Message "AutoMap start (v__SM_VERSION__)" -Category 'AutoMap' -Data @{ psVersion = $psVersion; psEdition = $psEditionInfo }
Write-Log -Message "Environment: PowerShell $psVersion ($psEditionInfo)" -Level DEBUG -Category 'AutoMap'
try {
    $executionContextInfo = Get-AutoMapExecutionContext
    Write-Log -Message "AutoMap execution context: elevated=$($executionContextInfo.elevated), session=$($executionContextInfo.sessionId)" -Category 'AutoMap' -Data $executionContextInfo
    if ($executionContextInfo.elevated) {
        Write-Log -Message "AutoMap is elevated. Run it as the signed-in user without elevation so Explorer can use the mappings. No mapping changes made." -Level ERROR -Category 'AutoMap'
        exit 2
    }
} catch {
    Write-Log -Message "Could not establish the AutoMap execution context; no mapping changes made." -Level ERROR -Category 'AutoMap'
    exit 2
}

$autoMapMutex = New-Object System.Threading.Mutex($false, 'Local\ShareManager.AutoMap')
$lockHeld = $false
try {
    try { $lockHeld = $autoMapMutex.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $lockHeld = $true }
    if (-not $lockHeld) {
        Write-Log -Message 'Another AutoMap run is active in this session; skipping duplicate run.' -Category 'AutoMap'
        exit 0
    }

# Adapter state and Internet access do not establish reachability of a configured SMB server.
Write-Log -Message "Checking configured shares directly; mapping attempts use per-share timeouts and retries." -Category 'AutoMap'

if (!(Test-Path $sharesPath)) { 
    Write-Log "Missing shares.json in the Share Manager folder" -Level WARN -Category 'AutoMap'
    Write-Log -Message "AutoMap aborted (no config)" -Category 'AutoMap'
    Write-Log -Message "========================================" -Category 'AutoMap'
    exit 1
}

$cfg = $null
try { 
    $cfg = (Get-Content -Path $sharesPath -Raw) | ConvertFrom-Json 
} catch { 
    Write-Log "shares.json parse error: $_" -Level ERROR -Category 'AutoMap'
    Write-Log -Message "AutoMap aborted (parse error)" -Category 'AutoMap'
    Write-Log -Message "========================================" -Category 'AutoMap'
    exit 1
}

if (-not $cfg -or -not $cfg.PSObject.Properties['Shares']) {
    Write-Log -Message 'Configuration has no Shares collection.' -Level ERROR -Category 'AutoMap'
    exit 1
}
if (-not $cfg.Shares) {
    Write-Log "No shares in config" -Level INFO -Category 'AutoMap'
    Write-Log -Message "AutoMap complete (no shares)" -Category 'AutoMap'
    Write-Log -Message "========================================" -Category 'AutoMap'
    return 
}

$totalShares = @($cfg.Shares).Count
$enabledShares = @($cfg.Shares | Where-Object { $_.Enabled }).Count
Write-Log -Message "Found $totalShares total shares ($enabledShares enabled, $($totalShares - $enabledShares) disabled)" -Level INFO -Category 'AutoMap'

$netUseTimeoutSeconds = 15
try {
    if ($cfg.Preferences -and $cfg.Preferences.PSObject.Properties['NetUseTimeoutSeconds']) {
        $netUseTimeoutSeconds = [int]$cfg.Preferences.NetUseTimeoutSeconds
    }
} catch {
    $netUseTimeoutSeconds = 15
}
if ($netUseTimeoutSeconds -lt 5) { $netUseTimeoutSeconds = 5 }
if ($netUseTimeoutSeconds -gt 120) { $netUseTimeoutSeconds = 120 }
Write-Log -Message "Using net use timeout: ${netUseTimeoutSeconds}s" -Level INFO -Category 'AutoMap'

$serverUserMap = @{}
foreach ($s in @($cfg.Shares | Where-Object { $_.Enabled })) {
    $serverTarget = Get-AutoMapServerTarget -SharePath $s.SharePath
    if ([string]::IsNullOrWhiteSpace($serverTarget)) { continue }
    $serverKey = $serverTarget.ToLowerInvariant()
    $username = if ($s.Username) { [string]$s.Username } else { "" }
    if (-not $serverUserMap.ContainsKey($serverKey)) {
        $serverUserMap[$serverKey] = @{}
    }
    if (-not $serverUserMap[$serverKey].ContainsKey($username)) {
        $serverUserMap[$serverKey][$username] = @()
    }
    $serverUserMap[$serverKey][$username] += $s.Name
}
foreach ($serverKey in $serverUserMap.Keys) {
    $usernames = @($serverUserMap[$serverKey].Keys | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($usernames.Count -gt 1) {
        Write-Log -Message "Potential Windows credential conflict: $($usernames.Count) usernames configured for one server" -Level WARN -Category 'AutoMap' -Data @{ server = $serverKey; usernameCount = $usernames.Count }
    }
}

# Load credential map (username -> SecureString) with DPAPI/legacy AES support
$credMap = @{}
if (Test-Path $credsPath) {
    try {
        $store = (Get-Content -Path $credsPath -Raw) | ConvertFrom-Json
        if ($store -and $store.Entries) {
            $aesKey = $null
            if (Test-Path $keyPath) { $aesKey = [System.IO.File]::ReadAllBytes($keyPath) }
            
            $credLoadSuccess = 0
            $credLoadFail = 0
            foreach ($e in $store.Entries) {
                try { 
                    if ($e.EncryptionType -eq "DPAPI") {
                        # Modern DPAPI encryption
                        $credMap[$e.Username] = ($e.Encrypted | ConvertTo-SecureString -ErrorAction Stop)
                    } elseif ($aesKey) {
                        # Legacy AES encryption
                        $credMap[$e.Username] = ($e.Encrypted | ConvertTo-SecureString -Key $aesKey -ErrorAction Stop)
                    } else {
                        # Try DPAPI anyway
                        $credMap[$e.Username] = ($e.Encrypted | ConvertTo-SecureString -ErrorAction Stop)
                    }
                    $credLoadSuccess++
                } catch { 
                    Write-Log "A saved password could not be decrypted (saved by another Windows account or PC?)" -Level WARN -Category 'AutoMap'
                    $credLoadFail++
                }
            }
            Write-Log -Message "Loaded $credLoadSuccess credential(s), $credLoadFail failed to decrypt" -Level INFO -Category 'AutoMap'
        } else {
            Write-Log -Message "Credential store is empty" -Level WARN -Category 'AutoMap'
        }
    } catch { 
        Write-Log "Failed to load creds store: $_" -Level ERROR -Category 'AutoMap'
    }
} else {
    Write-Log -Message "No saved passwords (creds.json not found)" -Level INFO -Category 'AutoMap'
}

$successCount = 0
$failCount = 0
$skipCount = 0

foreach ($s in $cfg.Shares) {
    if (-not $s.Enabled) { 
        Write-Log "Skipping disabled share: $($s.Name)" -Level INFO -Category 'AutoMap'
        $skipCount++
        continue 
    }
    if ([string]$s.DriveLetter -notmatch '^[A-Za-z]$' -or [string]$s.SharePath -notmatch '^\\\\[^\\\s]+\\[^\\]+') {
        Write-Log -Message 'Invalid drive letter or UNC path in an enabled share; skipping it.' -Level ERROR -Category 'AutoMap'
        $failCount++
        continue
    }
    if (@($cfg.Shares | Where-Object { $_.Enabled -and $_.DriveLetter -eq $s.DriveLetter }).Count -ne 1) {
        Write-Log -Message 'Multiple enabled shares use the same drive letter; skipping the ambiguous mapping.' -Level ERROR -Category 'AutoMap'
        $failCount++
        continue
    }
    
    $drive = "$($s.DriveLetter):"
    $share = $s.SharePath
    $user  = $s.Username
    $name  = $s.Name
    $serverTarget = Get-AutoMapServerTarget -SharePath $share

    $plainPW = $null
    try {
    try {
        $existingMapping = Get-AutoMapSmbMapping -Drive $drive
        if ($existingMapping -and ([string]$existingMapping.RemotePath).TrimEnd('\') -ne $share.TrimEnd('\')) {
            throw 'The drive belongs to another SMB mapping.'
        }
        $existing = if ($existingMapping) { [string]$existingMapping.RemotePath } else { Invoke-AutoMapNetUseQuery -Drive $drive -TimeoutSeconds $netUseTimeoutSeconds }
        $sameTarget = $existing -match ('(?im)' + [regex]::Escape($share.TrimEnd('\')) + '\\?\s*$')
        if (-not $sameTarget -and (Get-AutoMapLocalDrive -Drive $drive)) { throw 'The drive letter is already occupied.' }
    } catch {
        Write-Log -Message "Cannot safely use drive $drive; existing resources left untouched. $($_.Exception.Message)" -Level ERROR -Category 'AutoMap'
        $failCount++
        continue
    }

    $plainPW = $null
    if ($user -and $credMap.ContainsKey($user)) {
        try {
            $plainPW = Convert-SecureStringToPlainText -SecureString $credMap[$user]
        } catch {
            Write-Log "Failed to decrypt the saved password for drive $drive" -Level ERROR -Category 'AutoMap'
        }
    }

    if ($user -and [string]::IsNullOrEmpty($plainPW)) {
        Write-Log -Message "Configured credential missing or unreadable for drive $drive. Re-save it in Share Manager under the Windows account that signs in. Existing mapping left untouched." -Level ERROR -Category 'AutoMap'
        $failCount++
        continue
    }

    $credentialPrepared = $false
    if ($plainPW) {
        foreach ($credentialTarget in @(Get-AutoMapCredentialTargets -SharePath $share)) {
            $cmdKeyResult = Set-AutoMapCredentialTarget -ServerTarget $credentialTarget -Username $user -Password $plainPW
            if ($cmdKeyResult.Updated) {
                if ($credentialTarget -eq $serverTarget.TrimStart('\')) { $credentialPrepared = $true }
                Write-Log -Message "Prepared a Windows credential target for drive $drive" -Level DEBUG -Category 'AutoMap'
            } elseif ($cmdKeyResult.ExitCode -ne 0) {
                Write-Log -Message "Could not prepare a Windows credential target for drive $drive (error $($cmdKeyResult.ExitCode)); continuing with explicit credentials" -Level DEBUG -Category 'AutoMap' -Data @{ output = $cmdKeyResult.Output }
            }
        }
        if (-not $credentialPrepared) {
            Write-Log -Message "Server credential preparation failed for $name; attempting native credential saving and explicit mapping." -Level WARN -Category 'AutoMap'
        }
    } else {
        Write-Log -Message "No stored password available for $name; attempting mapping without explicit password" -Level WARN -Category 'AutoMap'
    }

    if ($sameTarget -and (Test-AutoMapDriveAccess -Drive $drive -TimeoutSeconds $netUseTimeoutSeconds)) {
        Write-Log -Message "Drive $drive is already accessible; skipping remap." -Category 'AutoMap'
        $plainPW = $null
        $skipCount++
        continue
    }
    # Reconnect in place first. Give startup networking time between bounded attempts.
    $mapped = $false
    $resetAttempted = $false
    $maxAttempts = 3
    for ($i=1; $i -le $maxAttempts; $i++) {
        if ($i -gt 1) {
            $backoff = 30
            Write-Log -Message "Retry attempt $i/$maxAttempts after ${backoff}s delay for $name" -Level INFO -Category 'AutoMap' -Data @{ attempt = $i; backoff = $backoff }
            Start-Sleep -Seconds $backoff
        }
        
        Write-Log -Message "Mapping attempt ${i}: $drive ($name, timeout ${netUseTimeoutSeconds}s)" -Level INFO -Category 'AutoMap'
        $mapResult = Invoke-AutoMapNetUseMap -Drive $drive -Share $share -Username $user -Password $plainPW -TimeoutSeconds $netUseTimeoutSeconds -CredentialPrepared $credentialPrepared
        if ($mapResult.SaveErrorType) {
            $diagnosticLevel = if ($mapResult.ExitCode -eq 0) { 'DEBUG' } else { 'WARN' }
            Write-Log -Message "SMB mapping diagnostic for $drive - $($mapResult.SaveErrorType): $($mapResult.SaveErrorMessage)" -Level $diagnosticLevel -Category 'AutoMap'
        }
        Write-Log -Message "Mapping result for $drive - backend=$($mapResult.Backend), exit=$($mapResult.ExitCode), SMB credentials saved=$($mapResult.CredentialsSaved), save error=$($mapResult.SaveErrorCode)" -Category 'AutoMap' -Data @{ backend = $mapResult.Backend; credentialsSavedBySmb = $mapResult.CredentialsSaved; saveErrorCode = $mapResult.SaveErrorCode; exitCode = $mapResult.ExitCode }
        
        if ($mapResult.ExitCode -eq 0) {
            if (Test-AutoMapDriveAccess -Drive $drive -TimeoutSeconds $netUseTimeoutSeconds) {
                Write-Log -Message "Mapped and verified access to drive $drive" -Category 'AutoMap'
                $successCount++
                $mapped = $true
                break
            }
            Write-Log -Message "Mapping command succeeded but drive $drive is inaccessible; not counting this as success." -Level WARN -Category 'AutoMap'
            $errorType = 'Inaccessible'
        } else {
            $resultStr = $mapResult.Output | Out-String
            $errorType = Get-AutoMapFailureKind -ExitCode $mapResult.ExitCode -Output $resultStr

            if ($errorType -eq "MultipleConnections") {
                $activeServerConnections = @(Get-AutoMapServerConnections -ServerTarget $serverTarget)
                Write-Log -Message "Windows reported credential conflict for $serverTarget. Existing SMB sessions may need to be disconnected." -Level WARN -Category 'AutoMap' -Data @{ server = $serverTarget; activeConnections = ($activeServerConnections -join ' | ') }
            }
            
            Write-Log -Message "Attempt $i failed for $name`: $errorType" -Level WARN -Category 'AutoMap' -Data @{ attempt = $i; errorType = $errorType; exitCode = $mapResult.ExitCode; share = $name; netUseOutput = $resultStr }
        }
        if ($errorType -in @('Authentication', 'MultipleConnections', 'InvalidPath')) {
            Write-Log -Message "Stopping retries for drive $drive ($errorType). Check the saved credential, share permissions, or existing server sessions." -Level ERROR -Category 'AutoMap'
            break
        }
        if ($errorType -in @('DriveInUse', 'Inaccessible') -and $sameTarget -and -not $resetAttempted -and $i -lt $maxAttempts) {
            $resetAttempted = $true
            $currentMapping = Get-AutoMapSmbMapping -Drive $drive
            if (-not $currentMapping -or ([string]$currentMapping.RemotePath).TrimEnd('\') -ne $share.TrimEnd('\')) { break }
            $removed = Invoke-AutoMapNetUseDelete -Drive $drive -TimeoutSeconds $netUseTimeoutSeconds
            if ($removed.ExitCode -notin @(0, 2250)) {
                Write-Log -Message "Drive $drive could not be disconnected without forcing open files; leaving it untouched." -Level ERROR -Category 'AutoMap'
                break
            }
        }
    }
    $plainPW = $null
    if (-not $mapped) { 
        $attemptsUsed = [Math]::Min($i, $maxAttempts)
        Write-Log -Message "Failed mapping drive $drive after $attemptsUsed attempts" -Level ERROR -Category 'AutoMap' -Data @{ drive = $drive; attempts = $attemptsUsed }
        $failCount++
    }
    } catch {
        $failCount++
        Write-Log -Message "Unexpected mapping failure for drive $drive; continuing with other shares." -Level ERROR -Category 'AutoMap' -Data @{ errorType = $_.Exception.GetType().FullName; errorCode = $_.Exception.HResult }
    } finally {
        $plainPW = $null
    }
}

$scriptEndTime = Get-Date
$duration = ($scriptEndTime - $scriptStartTime).TotalSeconds

Write-Log -Message "AutoMap complete: $successCount success, $failCount failed, $skipCount skipped (duration: ${duration}s)" -Category 'AutoMap' -Data @{ 
    success = $successCount; 
    failed = $failCount; 
    skipped = $skipCount; 
    totalEnabled = $enabledShares; 
    durationSeconds = $duration;
    startTime = $scriptStartTime.ToString("o");
    endTime = $scriptEndTime.ToString("o")
}
Write-Log -Message "========================================" -Category 'AutoMap'
if ($failCount -gt 0) { exit 1 }
} finally {
    if ($lockHeld) { $autoMapMutex.ReleaseMutex() }
    $autoMapMutex.Dispose()
}
'@
    # The template is literal; the version, the Windows API source and the shared functions are filled in.
    $sharedFunctions = foreach ($name in @('Protect-LogText', 'Invoke-NativeDriveMapping')) {
        $definition = (Get-Command -Name $name -CommandType Function).ScriptBlock.Ast
        if ($definition -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $definition = $definition.Parent }
        $definition.Extent.Text
    }
    $logonScript = $logonScript.Replace('__SM_VERSION__', $version)
    $logonScript = $logonScript.Replace('__SM_NATIVE_NETWORK__', (Get-NativeNetworkSource).Trim())
    $logonScript = $logonScript.Replace('__SM_NATIVE_FUNCTIONS__', ($sharedFunctions -join "`r`n`r`n"))
    return $logonScript
}

function Install-LogonScript {
    param([switch]$Silent)

    $startupFolder = Get-StartupFolder
    $baseFolder = Join-Path $env:APPDATA "Share_Manager"
    $ps1Path = Join-Path $baseFolder 'Share_Manager_AutoMap.ps1'
    $cmdPath = Join-Path $startupFolder 'Share_Manager_AutoMap.cmd'
    $logonScript = Get-AutoMapScriptContent
    $cmdScript = @"
@echo off
setlocal DisableDelayedExpansion
REM Auto-generated by Share Manager v$version - current-user logon launcher.
title Share Manager v$version - AutoMap
echo Share Manager v$version is reconnecting your network drives.
echo AutoMap runs in the background and may retry while the network becomes available.
echo Check Share Manager for drive status.
echo Log: "%APPDATA%\Share_Manager\LogonScript.log"
echo.
if /I not "%~1"=="HIDDEN" (
    start "" /min "%~f0" HIDDEN
    exit /b
)
set "SCRIPT=%APPDATA%\Share_Manager\Share_Manager_AutoMap.ps1"
set "LOG=%APPDATA%\Share_Manager\LogonScript.log"
set "TEMP_LOG=%TEMP%\ShareManager_AutoMap_%RANDOM%_%RANDOM%.log"
set "SHELL=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
REM Started from PowerShell 7, PSModulePath lists PowerShell 7 modules that Windows PowerShell
REM cannot load, and saved passwords could not be decrypted. Windows PowerShell rebuilds the default.
set "PSModulePath="

if not exist "%SCRIPT%" (
    echo AutoMap script missing. Open Share Manager to regenerate it.
    echo [ERROR][CMD] AutoMap script missing. Open Share Manager to regenerate it. >>"%LOG%"
    exit /b 1
)
echo %DATE% %TIME% [INFO][CMD] AutoMap launcher started >>"%LOG%"
"%SHELL%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "%SCRIPT%" >"%TEMP_LOG%" 2>&1
set "EXIT_CODE=%ERRORLEVEL%"
if exist "%TEMP_LOG%" (
    if not "%EXIT_CODE%"=="0" type "%TEMP_LOG%" >>"%LOG%"
    del /q "%TEMP_LOG%" >nul 2>&1
)
if "%EXIT_CODE%"=="0" (
    echo AutoMap finished. See the log for individual drive results.
    echo %DATE% %TIME% [INFO][CMD] AutoMap launcher completed successfully >>"%LOG%"
) else (
    echo AutoMap needs attention. Open Share Manager or check the log for details.
    echo %DATE% %TIME% [ERROR][CMD] AutoMap launcher failed with exit code %EXIT_CODE% >>"%LOG%"
)
exit /b %EXIT_CODE%
"@
    if (-not (Test-Path $baseFolder)) {
        New-Item -Path $baseFolder -ItemType Directory -Force | Out-Null
    }
    
    # Smart update: Only write if content changed or files don't exist
    $ps1Updated = $false
    $cmdUpdated = $false
    
    if (Test-Path $ps1Path) {
        $existingPs1 = Get-Content -Path $ps1Path -Raw -Encoding UTF8
        if ($existingPs1 -ne $logonScript) {
            Set-Content -Path $ps1Path -Value $logonScript -Encoding UTF8 -Force
            $ps1Updated = $true
            Write-ActionLog -Message "Updated AutoMap PS1 script (content changed)" -Level DEBUG -Category 'Startup'
        }
    } else {
        Set-Content -Path $ps1Path -Value $logonScript -Encoding UTF8 -Force
        $ps1Updated = $true
        Write-ActionLog -Message "Created AutoMap PS1 script" -Level DEBUG -Category 'Startup'
    }
    
    if (Test-Path $cmdPath) {
        $existingCmd = Get-Content -Path $cmdPath -Raw -Encoding ASCII
        if ($existingCmd -ne $cmdScript) {
            Set-Content -Path $cmdPath -Value $cmdScript -Encoding ASCII -Force
            $cmdUpdated = $true
            Write-ActionLog -Message "Updated AutoMap CMD wrapper (content changed)" -Level DEBUG -Category 'Startup'
        }
    } else {
        Set-Content -Path $cmdPath -Value $cmdScript -Encoding ASCII -Force
        $cmdUpdated = $true
        Write-ActionLog -Message "Created AutoMap CMD wrapper" -Level DEBUG -Category 'Startup'
    }
    
    if (-not $Silent) {
        if ($ps1Updated -or $cmdUpdated) {
            if ($UseGUI) {
                [void](Show-GuiMessage -Message ("Persistent mapping enabled. Logon script installed to $cmdPath.") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Information')
            } else {
                Write-Host "Persistent mapping enabled. Logon script installed to $cmdPath." -ForegroundColor Green
            }
        }
    }
    
    if ($ps1Updated -or $cmdUpdated) {
        Write-ActionLog -Message "Logon script installed/updated: $cmdPath and $ps1Path" -Category 'Startup' -Key 'InstallLogonScript' -OncePerSeconds 10
    } else {
        Write-ActionLog -Message "Logon script already up-to-date (no changes)" -Level DEBUG -Category 'Startup'
    }
}

function Remove-LogonScript {
    param([switch]$Silent)
    
    $startupFolder = Get-StartupFolder
    $baseFolder = Join-Path $env:APPDATA "Share_Manager"
    $ps1Path = Join-Path $baseFolder 'Share_Manager_AutoMap.ps1'
    $cmdPath = Join-Path $startupFolder 'Share_Manager_AutoMap.cmd'
    $logPath = Join-Path $baseFolder 'LogonScript.log'
    $removed = $false
    if (Test-Path $ps1Path) { Remove-Item $ps1Path -Force; $removed = $true }
    if (Test-Path $cmdPath) { Remove-Item $cmdPath -Force; $removed = $true }
    if (Test-Path $logPath) { Remove-Item $logPath -Force }
    if ($removed -and -not $Silent) {
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("Persistent mapping removed. Logon script removed from $startupFolder.") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Information')
        } else {
            Write-Host "Persistent mapping removed. Logon script removed from $startupFolder." -ForegroundColor Yellow
        }
    Write-ActionLog -Message "Logon script removed from $startupFolder and $ps1Path" -Category 'Startup'
    }
}

#endregion

#region WinForms Dialogs

function New-GuiFlowPanel {
    <# .SYNOPSIS
        An auto-sizing FlowLayoutPanel for WinForms dialogs: controls flow instead of sitting at
        fixed pixel positions, so longer text or larger fonts move the rest along.
    #>
    param([ValidateSet('TopDown', 'LeftToRight', 'RightToLeft')][string]$Direction = 'TopDown')
    $panel = New-Object System.Windows.Forms.FlowLayoutPanel
    $panel.FlowDirection = [System.Windows.Forms.FlowDirection]::$Direction
    $panel.WrapContents = $false
    $panel.AutoSize = $true
    $panel.AutoSizeMode = [System.Windows.Forms.AutoSizeMode]::GrowAndShrink
    $panel.Margin = New-Object System.Windows.Forms.Padding(0)
    $panel.Padding = New-Object System.Windows.Forms.Padding(0)
    return $panel
}

function New-GuiGroupBox {
    <# .SYNOPSIS
        An auto-sizing GroupBox that holds one layout panel and stretches to the dialog width.
    #>
    param([string]$Text, [System.Windows.Forms.Control]$Content)
    $group = New-Object System.Windows.Forms.GroupBox
    $group.Text = $Text
    $group.AutoSize = $true
    $group.AutoSizeMode = [System.Windows.Forms.AutoSizeMode]::GrowAndShrink
    $group.Dock = [System.Windows.Forms.DockStyle]::Fill
    $group.Padding = New-Object System.Windows.Forms.Padding(10, 6, 10, 8)
    $group.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 8)
    $Content.Dock = [System.Windows.Forms.DockStyle]::Fill
    $group.Controls.Add($Content)
    return $group
}

function New-GuiDialogLayout {
    <# .SYNOPSIS
        Sets a form up to size itself around a one-column TableLayoutPanel, and returns the panel.
        Add rows with $layout.Controls.Add(...); they stack in order and share the widest width.
    #>
    param([System.Windows.Forms.Form]$Form, [int]$MinimumWidth = 380)
    $Form.AutoSize = $true
    $Form.AutoSizeMode = [System.Windows.Forms.AutoSizeMode]::GrowAndShrink
    $Form.Padding = New-Object System.Windows.Forms.Padding(12)
    $layout = New-Object System.Windows.Forms.TableLayoutPanel
    $layout.ColumnCount = 1
    [void]$layout.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::AutoSize)))
    $layout.AutoSize = $true
    $layout.AutoSizeMode = [System.Windows.Forms.AutoSizeMode]::GrowAndShrink
    $layout.MinimumSize = New-Object System.Drawing.Size($MinimumWidth, 0)
    $layout.Margin = New-Object System.Windows.Forms.Padding(0)
    $layout.Location = New-Object System.Drawing.Point(12, 12)
    $Form.Controls.Add($layout)
    return $layout
}

function New-GuiDialogButton {
    param([string]$Text, [int]$MinimumWidth = 90)
    $button = New-Object System.Windows.Forms.Button
    $button.Text = $Text
    $button.AutoSize = $true
    $button.AutoSizeMode = [System.Windows.Forms.AutoSizeMode]::GrowAndShrink
    $button.MinimumSize = New-Object System.Drawing.Size($MinimumWidth, 28)
    $button.Padding = New-Object System.Windows.Forms.Padding(8, 0, 8, 0)
    return $button
}

function Show-PreferencesForm {
    param (
        [PSCustomObject]$CurrentPrefs,
        [bool]$IsInitial
    )
    if ($script:GuiFlavor -eq 'Fluent') {
        return (Show-FluentPreferencesForm -CurrentPrefs $CurrentPrefs -IsInitial $IsInitial)
    }

    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing

    $prefs = [PSCustomObject]@{
        UnmapOldMapping = [bool]$CurrentPrefs.UnmapOldMapping
        PreferredMode   = $CurrentPrefs.PreferredMode
        PersistentMapping = if ($CurrentPrefs.PSObject.Properties["PersistentMapping"]) { [bool]$CurrentPrefs.PersistentMapping } else { $false }
        KeepConnected = if ($CurrentPrefs.PSObject.Properties["KeepConnected"] -and $null -ne $CurrentPrefs.KeepConnected) { [bool]$CurrentPrefs.KeepConnected } else { $false }
        Theme = if ($CurrentPrefs.PSObject.Properties["Theme"]) { [string]$CurrentPrefs.Theme } else { "Classic" }
        FluentStyle = if ($CurrentPrefs.PSObject.Properties["FluentStyle"] -and $null -ne $CurrentPrefs.FluentStyle) { [bool]$CurrentPrefs.FluentStyle } else { $true }
        SyncShareNameToDriveLabel = if ($CurrentPrefs.PSObject.Properties["SyncShareNameToDriveLabel"]) { [bool]$CurrentPrefs.SyncShareNameToDriveLabel } else { $true }
        UncProbeTimeoutSeconds = if ($CurrentPrefs.PSObject.Properties["UncProbeTimeoutSeconds"]) { [int]$CurrentPrefs.UncProbeTimeoutSeconds } else { 3 }
        NetUseTimeoutSeconds = if ($CurrentPrefs.PSObject.Properties["NetUseTimeoutSeconds"]) { [int]$CurrentPrefs.NetUseTimeoutSeconds } else { 15 }
    }

    $form = New-Object System.Windows.Forms.Form
    $form.Text            = "Preferences v$version"
    $form.StartPosition   = if ($IsInitial) { 'CenterScreen' } else { 'CenterParent' }
    $form.FormBorderStyle = "FixedDialog"
    $form.MaximizeBox     = $false
    $form.MinimizeBox     = $false
    $form.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $form.SuspendLayout()
    $layout = New-GuiDialogLayout -Form $form -MinimumWidth 380
    $tips = New-Object System.Windows.Forms.ToolTip

    # Connections: same order as the CLI and Fluent preferences.
    $connections = New-GuiFlowPanel
    $chkPersist = New-Object System.Windows.Forms.CheckBox
    $chkPersist.Text = "Map drive persistently (reconnect at logon)"
    $chkPersist.AutoSize = $true
    $chkPersist.Checked = $prefs.PersistentMapping
    $chkKeep = New-Object System.Windows.Forms.CheckBox
    $chkKeep.Text = "Reconnect dropped drives while open"
    $chkKeep.AutoSize = $true
    $chkKeep.Checked = $prefs.KeepConnected
    $tips.SetToolTip($chkKeep, 'While Share Manager is open, drives that drop (for example after sleep or a VPN change) are reconnected. Drives you disconnect in Share Manager stay disconnected.')
    $chk = New-Object System.Windows.Forms.CheckBox
    $chk.Text = "Auto-unmap on letter change"
    $chk.AutoSize = $true
    $chk.Checked = $prefs.UnmapOldMapping
    $chkSync = New-Object System.Windows.Forms.CheckBox
    $chkSync.Text = "Sync share name to drive label (Explorer)"
    $chkSync.AutoSize = $true
    $chkSync.Checked = $prefs.SyncShareNameToDriveLabel
    $connections.Controls.AddRange([System.Windows.Forms.Control[]]@($chkPersist, $chkKeep, $chk, $chkSync))
    $layout.Controls.Add((New-GuiGroupBox -Text 'Connections' -Content $connections))

    # Network timeouts: label and number side by side.
    $timeouts = New-Object System.Windows.Forms.TableLayoutPanel
    $timeouts.ColumnCount = 2
    $timeouts.AutoSize = $true
    $timeouts.AutoSizeMode = [System.Windows.Forms.AutoSizeMode]::GrowAndShrink
    [void]$timeouts.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 100)))
    [void]$timeouts.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::AutoSize)))
    $newTimeoutRow = {
        param([string]$Text, [int]$Minimum, [int]$Maximum, [int]$Value)
        $label = New-Object System.Windows.Forms.Label
        $label.Text = $Text
        $label.AutoSize = $true
        $label.Anchor = [System.Windows.Forms.AnchorStyles]::Left
        $number = New-Object System.Windows.Forms.NumericUpDown
        $number.Minimum = $Minimum
        $number.Maximum = $Maximum
        $number.Value = [Math]::Min($Maximum, [Math]::Max($Minimum, $Value))
        $number.Width = 64
        $timeouts.Controls.Add($label)
        $timeouts.Controls.Add($number)
        return $number
    }
    $nudUncTimeout = & $newTimeoutRow 'UNC probe timeout (sec)' 1 30 $prefs.UncProbeTimeoutSeconds
    $nudNetUseTimeout = & $newTimeoutRow 'Net use timeout (sec)' 5 120 $prefs.NetUseTimeoutSeconds
    $layout.Controls.Add((New-GuiGroupBox -Text 'Network timeouts' -Content $timeouts))

    # Startup mode
    $startup = New-GuiFlowPanel -Direction LeftToRight
    $rdoCLI = New-Object System.Windows.Forms.RadioButton
    $rdoCLI.Text = "CLI"
    $rdoCLI.AutoSize = $true
    $rdoGUI = New-Object System.Windows.Forms.RadioButton
    $rdoGUI.Text = "GUI"
    $rdoGUI.AutoSize = $true
    $rdoPrompt = New-Object System.Windows.Forms.RadioButton
    $rdoPrompt.Text = "Prompt"
    $rdoPrompt.AutoSize = $true
    switch ($prefs.PreferredMode) {
        "CLI"    { $rdoCLI.Checked    = $true }
        "GUI"    { $rdoGUI.Checked    = $true }
        default  { $rdoPrompt.Checked = $true }
    }
    foreach ($radio in @($rdoCLI, $rdoGUI, $rdoPrompt)) { $radio.Margin = New-Object System.Windows.Forms.Padding(3, 3, 24, 3) }
    $startup.Controls.AddRange([System.Windows.Forms.Control[]]@($rdoCLI, $rdoGUI, $rdoPrompt))
    $layout.Controls.Add((New-GuiGroupBox -Text 'Startup mode' -Content $startup))

    # Theme (hidden during initial setup)
    if (-not $IsInitial) {
        $theme = New-GuiFlowPanel
        $themeChoice = New-GuiFlowPanel -Direction LeftToRight
        $rdoClassic = New-Object System.Windows.Forms.RadioButton
        $rdoClassic.Text = "Classic"
        $rdoClassic.AutoSize = $true
        $rdoModern = New-Object System.Windows.Forms.RadioButton
        $rdoModern.Text = "Modern"
        $rdoModern.AutoSize = $true
        if ($prefs.Theme -eq 'Modern') { $rdoModern.Checked = $true } else { $rdoClassic.Checked = $true }
        # Modern without Fluent keeps this standard look and needs no PowerShell 7.
        $chkFluent = New-Object System.Windows.Forms.CheckBox
        $chkFluent.Text = "Windows 11 style"
        $chkFluent.AutoSize = $true
        $chkFluent.Checked = $prefs.FluentStyle
        $chkFluent.Enabled = $rdoModern.Checked
        $tips.SetToolTip($chkFluent, 'Use the Windows 11 (Fluent) design when PowerShell 7.5 or later is available. Clear it to keep Modern in this standard style.')
        foreach ($item in @($rdoClassic, $rdoModern)) { $item.Margin = New-Object System.Windows.Forms.Padding(3, 3, 24, 3) }
        $themeChoice.Controls.AddRange([System.Windows.Forms.Control[]]@($rdoClassic, $rdoModern, $chkFluent))

        # Modern uses the Windows 11 (Fluent) interface when PowerShell 7.5+ is available.
        $requirement = Get-FluentRequirement
        $pwsh = Get-PowerShell7Installation
        $lblHost = New-Object System.Windows.Forms.Label
        $lblHost.AutoSize = $true
        $lblHost.MaximumSize = New-Object System.Drawing.Size(350, 0)
        $lblHost.Margin = New-Object System.Windows.Forms.Padding(3, 6, 3, 3)
        $lblHost.ForeColor = [System.Drawing.SystemColors]::GrayText
        $btnPwsh = New-GuiDialogButton -Text 'Install PowerShell 7...' -MinimumWidth 180
        $btnPwsh.Visible = $false
        if ($script:GuiFlavor -eq 'Fluent') {
            $lblHost.Text = "Modern: Windows 11 interface on PowerShell $($PSVersionTable.PSVersion.Major).$($PSVersionTable.PSVersion.Minor)."
        } elseif ((Get-WindowsBuildNumber) -lt $requirement.WindowsBuild) {
            $lblHost.Text = 'The Windows 11 interface needs Windows 10 (1809) or later.'
        } elseif ($pwsh -and $pwsh.Version -ge $requirement.PowerShell) {
            $lblHost.Text = "Modern opens the Windows 11 interface (PowerShell $($pwsh.Version))."
        } elseif ($pwsh) {
            $lblHost.Text = "The Windows 11 interface needs PowerShell 7.5+ (found $($pwsh.Version))."
            $btnPwsh.Text = 'Update PowerShell 7...'
            $btnPwsh.Tag = 'Upgrade'
            $btnPwsh.Visible = $true
        } else {
            $lblHost.Text = 'Modern looks best with PowerShell 7 (not installed).'
            $btnPwsh.Tag = 'Install'
            $btnPwsh.Visible = $true
        }
        $lblHost.Tag = @{ Text = $lblHost.Text; ShowButton = $btnPwsh.Visible }
        $btnPwsh.Add_Click({
            if (Invoke-PowerShell7Setup -Upgrade:($btnPwsh.Tag -eq 'Upgrade')) {
                $script:PowerShell7InstalledThisSession = $true
                $lblHost.Tag = @{ Text = 'PowerShell 7 is ready. Save, then restart to use it.'; ShowButton = $false }
                $btnPwsh.Visible = $false
                $rdoModern.Checked = $true
                $chkFluent.Checked = $true
                $lblHost.Text = $lblHost.Tag.Text
            }
        })
        $showFluentChoice = {
            $on = $chkFluent.Checked -or -not $rdoModern.Checked
            $lblHost.Text = if ($on) { $lblHost.Tag.Text } else { 'Modern uses this standard Windows style.' }
            $btnPwsh.Visible = $on -and $lblHost.Tag.ShowButton
        }
        $rdoModern.Add_CheckedChanged({ $chkFluent.Enabled = $rdoModern.Checked; & $showFluentChoice })
        $chkFluent.Add_CheckedChanged({ & $showFluentChoice })
        & $showFluentChoice
        $theme.Controls.AddRange([System.Windows.Forms.Control[]]@($themeChoice, $lblHost, $btnPwsh))
        $layout.Controls.Add((New-GuiGroupBox -Text 'Theme' -Content $theme))
    }

    # Desktop shortcut: acts at once, with a label that explains its current state.
    $shortcut = New-Object System.Windows.Forms.TableLayoutPanel
    $shortcut.ColumnCount = 2
    $shortcut.AutoSize = $true
    $shortcut.AutoSizeMode = [System.Windows.Forms.AutoSizeMode]::GrowAndShrink
    [void]$shortcut.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 100)))
    [void]$shortcut.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::AutoSize)))
    $lblShortcut = New-Object System.Windows.Forms.Label
    $lblShortcut.AutoSize = $true
    $lblShortcut.MaximumSize = New-Object System.Drawing.Size(240, 0)
    $lblShortcut.Anchor = [System.Windows.Forms.AnchorStyles]::Left
    $lblShortcut.ForeColor = [System.Drawing.SystemColors]::GrayText
    $btnShortcut = New-GuiDialogButton -Text 'Create' -MinimumWidth 100
    $btnShortcut.Anchor = [System.Windows.Forms.AnchorStyles]::Right
    $shortcut.Controls.Add($lblShortcut)
    $shortcut.Controls.Add($btnShortcut)
    $showShortcutState = {
        $view = Get-DesktopShortcutView -Status (Get-DesktopShortcutStatus)
        $lblShortcut.Text = $view.Text
        $btnShortcut.Text = $view.ButtonText
        $btnShortcut.Tag = $view.Action
    }
    & $showShortcutState
    $btnShortcut.Add_Click({
        $message = Invoke-DesktopShortcutAction -Action ([string]$btnShortcut.Tag)
        & $showShortcutState
        if ($message -match 'could not') { [void](Show-GuiMessage -Message $message -Title 'Desktop shortcut' -Icon Warning) }
        else { $lblShortcut.Text = "$message $($lblShortcut.Text)" }
    })
    $layout.Controls.Add((New-GuiGroupBox -Text 'Desktop shortcut' -Content $shortcut))

    # Buttons, right-aligned: Save, then Cancel (not offered during initial setup).
    $buttons = New-GuiFlowPanel -Direction RightToLeft
    $buttons.Dock = [System.Windows.Forms.DockStyle]::Fill
    $buttons.Margin = New-Object System.Windows.Forms.Padding(0, 4, 0, 0)
    if (-not $IsInitial) {
        $btnCancel = New-GuiDialogButton -Text 'Cancel'
        $btnCancel.Add_Click({ $form.Close() })
        $buttons.Controls.Add($btnCancel)
        $form.CancelButton = $btnCancel
    }
    $btnSave = New-GuiDialogButton -Text 'Save'
    $btnSave.Add_Click({
        $prefs.UnmapOldMapping = $chk.Checked
        $prefs.PersistentMapping = $chkPersist.Checked
        $prefs.SyncShareNameToDriveLabel = $chkSync.Checked
        $prefs.KeepConnected = $chkKeep.Checked
        $prefs.UncProbeTimeoutSeconds = [int]$nudUncTimeout.Value
        $prefs.NetUseTimeoutSeconds = [int]$nudNetUseTimeout.Value
        if ($rdoCLI.Checked)    { $prefs.PreferredMode = "CLI" }
        elseif ($rdoGUI.Checked) { $prefs.PreferredMode = "GUI" }
        else                     { $prefs.PreferredMode = "Prompt" }
        if (-not $IsInitial) {
            $prefs.Theme = if ($rdoModern.Checked) { 'Modern' } else { 'Classic' }
            $prefs.FluentStyle = $chkFluent.Checked
        }
        # else: Theme is already in $prefs from initialization, keep it unchanged
        $form.Tag = $prefs
        $form.Close()
    })
    $buttons.Controls.Add($btnSave)
    $layout.Controls.Add($buttons)
    # Enter saves.
    $form.AcceptButton = $btnSave
    $form.ResumeLayout($true)

    Enable-GuiFormScaling -Form $form
    [void]$form.ShowDialog()
    $result = $form.Tag
    $form.Dispose()
    return $result
}

function Get-ConsoleWindowInfo {
    <# .SYNOPSIS
        The console window of this process: Handle, ClassName and ProcessCount (processes sharing the
        console). Windows Terminal shows a console through a window of class PseudoConsoleWindow.
    #>
    if (-not ('ShareManagerConsoleWindow' -as [type])) {
        Add-Type @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public class ShareManagerConsoleWindow {
    [DllImport("kernel32.dll")]
    public static extern IntPtr GetConsoleWindow();
    [DllImport("kernel32.dll")]
    public static extern uint GetConsoleProcessList(uint[] processList, uint processCount);
    [DllImport("user32.dll")]
    public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int GetClassName(IntPtr hWnd, StringBuilder className, int maxCount);
}
"@
    }
    $info = [PSCustomObject]@{ Handle = [ShareManagerConsoleWindow]::GetConsoleWindow(); ClassName = ''; ProcessCount = 0 }
    if ($info.Handle -ne [IntPtr]::Zero) {
        $className = New-Object System.Text.StringBuilder 256
        [void][ShareManagerConsoleWindow]::GetClassName($info.Handle, $className, $className.Capacity)
        $info.ClassName = $className.ToString()
        $consoleProcesses = New-Object 'uint32[]' 16
        $info.ProcessCount = [int][ShareManagerConsoleWindow]::GetConsoleProcessList($consoleProcesses, $consoleProcesses.Length)
    }
    return $info
}

function Test-TerminalHostedConsole {
    <# .SYNOPSIS
        True when Share Manager alone owns a console shown by Windows Terminal, as when a shortcut or
        Explorer starts it while Windows Terminal is the default terminal. Windows Terminal ignores
        requests to hide that console. When the terminal also runs a shell, it stays.
    #>
    try {
        $info = Get-ConsoleWindowInfo
        return ($info.Handle -ne [IntPtr]::Zero -and $info.ProcessCount -eq 1 -and $info.ClassName -eq 'PseudoConsoleWindow')
    } catch {
        Write-ActionLog -Message "Console check failed: $_" -Level DEBUG -Category 'Startup'
        return $false
    }
}

function Test-NoConsoleWindow {
    <# .SYNOPSIS
        True when this process has no console window, as when the desktop shortcut starts it
        through conhost --headless. Nothing typed or written in the console can be seen then.
    #>
    try { return ((Get-ConsoleWindowInfo).Handle -eq [IntPtr]::Zero) }
    catch {
        Write-ActionLog -Message "Console check failed: $_" -Level DEBUG -Category 'Startup'
        return $false
    }
}

function Hide-ConsoleWindow {
    Write-Host "Share Manager v$version is opening in GUI mode." -ForegroundColor Cyan
    Write-Host "Continue in the Share Manager window." -ForegroundColor Gray

    $console = Get-ConsoleWindowInfo
    if ($console.Handle -ne [IntPtr]::Zero) {
        # Another process, such as the shell the user typed in, shares this console: leave it.
        if ($console.ProcessCount -ne 1) {
            Write-Host 'This terminal will remain visible while the GUI is open.' -ForegroundColor Gray
            return
        }
        [void][ShareManagerConsoleWindow]::ShowWindow($console.Handle, 0)
    }
}

function Initialize-ForegroundApi {
    if (-not ('ShareManagerForeground' -as [type])) {
        Add-Type @"
using System;
using System.Runtime.InteropServices;
public class ShareManagerForeground {
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, IntPtr processId);
    [DllImport("user32.dll")] public static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);
    [DllImport("user32.dll")] public static extern bool AllowSetForegroundWindow(int processId);
    [DllImport("kernel32.dll")] public static extern uint GetCurrentThreadId();
}
"@
    }
}

function Grant-ForegroundTo {
    <# .SYNOPSIS
        Lets another process (the PowerShell the GUI moves to) bring its window to the front. Windows
        only allows this while this process may still set the foreground itself.
    #>
    param([Parameter(Mandatory = $true)][int]$ProcessId)
    try {
        Initialize-ForegroundApi
        [void][ShareManagerForeground]::AllowSetForegroundWindow($ProcessId)
    } catch {
        Write-ActionLog -Message "Could not pass on the foreground: $_" -Level DEBUG -Category 'Startup'
    }
}

function Set-GuiForeground {
    <# .SYNOPSIS
        Brings a window to the front, so the user does not have to find it on the taskbar. When
        Windows refuses (another app has the focus), joins that app's input queue for a moment,
        which Windows accepts.
    #>
    param([Parameter(Mandatory = $true)][IntPtr]$Handle)
    if ($Handle -eq [IntPtr]::Zero) { return $false }
    try {
        Initialize-ForegroundApi
        if ([ShareManagerForeground]::IsIconic($Handle)) { [void][ShareManagerForeground]::ShowWindow($Handle, 9) }
        if ([ShareManagerForeground]::SetForegroundWindow($Handle) -and [ShareManagerForeground]::GetForegroundWindow() -eq $Handle) { return $true }
        $foreground = [ShareManagerForeground]::GetForegroundWindow()
        $foregroundThread = [ShareManagerForeground]::GetWindowThreadProcessId($foreground, [IntPtr]::Zero)
        $thisThread = [ShareManagerForeground]::GetCurrentThreadId()
        $attached = $false
        if ($foregroundThread -ne 0 -and $foregroundThread -ne $thisThread) {
            $attached = [ShareManagerForeground]::AttachThreadInput($thisThread, $foregroundThread, $true)
        }
        try {
            [void][ShareManagerForeground]::BringWindowToTop($Handle)
            [void][ShareManagerForeground]::SetForegroundWindow($Handle)
        } finally {
            if ($attached) { [void][ShareManagerForeground]::AttachThreadInput($thisThread, $foregroundThread, $false) }
        }
        $result = [ShareManagerForeground]::GetForegroundWindow() -eq $Handle
        if (-not $result) { Write-ActionLog -Message 'Windows kept another window in front' -Level DEBUG -Category 'GUI' }
        return $result
    } catch {
        Write-ActionLog -Message "Could not bring the window to the front: $_" -Level DEBUG -Category 'GUI'
        return $false
    }
}

function Get-StartupSplashSource {
    <# .SYNOPSIS
        C# for the startup window. It draws and animates on its own thread without running
        PowerShell, so it keeps moving while PowerShell loads the window, and ends with the process.
        It lists the startup steps: those done with a check mark and their time, the current one
        with a spinner and the time it has taken so far.
    #>
    return @'
using System;
using System.Collections;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.Threading;
using System.Windows.Forms;

public sealed class ShareManagerSplash
{
    private readonly IDictionary sync;
    private readonly bool dark;
    private readonly Color accent;
    private readonly ManualResetEvent closed = new ManualResetEvent(false);

    // sync is shared with PowerShell. Status: the current step; StatusStarted: when it started
    // (UTC ticks); Steps: the steps done, as "text<tab>start<tab>milliseconds"; Version: the
    // script version; Close set to true closes the window.
    public ShareManagerSplash(IDictionary sync, bool dark, int accentRgb)
    {
        this.sync = sync;
        this.dark = dark;
        this.accent = Color.FromArgb(255, (accentRgb >> 16) & 255, (accentRgb >> 8) & 255, accentRgb & 255);
    }

    public void Start()
    {
        Thread thread = new Thread(Run);
        thread.IsBackground = true;
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
    }

    public bool WaitClosed(int timeoutMilliseconds) { return closed.WaitOne(timeoutMilliseconds); }

    internal bool CloseRequested { get { object value = sync["Close"]; return value is bool && (bool)value; } }

    internal string Status { get { return Convert.ToString(sync["Status"]); } }

    internal string Version { get { return Convert.ToString(sync["Version"]); } }

    internal long StatusStarted
    {
        get
        {
            try { return Convert.ToInt64(sync["StatusStarted"], CultureInfo.InvariantCulture); }
            catch (Exception) { return 0; }
        }
    }

    internal List<string[]> Steps
    {
        get
        {
            List<string[]> steps = new List<string[]>();
            IEnumerable values = sync["Steps"] as IEnumerable;
            if (values == null || values is string) { return steps; }
            foreach (object value in values)
            {
                string text = Convert.ToString(value);
                if (!string.IsNullOrEmpty(text)) { steps.Add(text.Split('\t')); }
            }
            return steps;
        }
    }

    private void Run()
    {
        try
        {
            if (!CloseRequested)
            {
                using (SplashForm form = new SplashForm(this, dark, accent)) { Application.Run(form); }
            }
        }
        catch (Exception exception)
        {
            // The startup window is a courtesy: it never stops the script. The reason goes to the log.
            sync["Error"] = exception.Message;
        }
        finally
        {
            closed.Set();
        }
    }

    private sealed class SplashForm : Form
    {
        private const int MaxRows = 8;
        private readonly ShareManagerSplash owner;
        private readonly Color textColor;
        private readonly Color mutedColor;
        private readonly Color trackColor;
        private readonly Color borderColor;
        private readonly Color accentColor;
        private readonly Font titleFont = new Font("Segoe UI Semibold", 15F);
        private readonly Font textFont = new Font("Segoe UI", 9.5F);
        private readonly Font currentFont = new Font("Segoe UI Semibold", 9.5F);
        private readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer();
        private int position;

        public SplashForm(ShareManagerSplash owner, bool dark, Color accent)
        {
            this.owner = owner;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint, true);
            Text = "Share Manager";
            FormBorderStyle = FormBorderStyle.None;
            StartPosition = FormStartPosition.CenterScreen;
            AutoScaleDimensions = new SizeF(96F, 96F);
            AutoScaleMode = AutoScaleMode.Dpi;
            ClientSize = new Size(480, 312);
            ShowInTaskbar = true;
            Icon = SystemIcons.Application;
            BackColor = dark ? Color.FromArgb(32, 32, 32) : Color.FromArgb(243, 243, 243);
            textColor = dark ? Color.White : Color.FromArgb(27, 27, 27);
            mutedColor = dark ? Color.FromArgb(200, 200, 200) : Color.FromArgb(96, 96, 96);
            trackColor = dark ? Color.FromArgb(64, 64, 64) : Color.FromArgb(218, 218, 218);
            borderColor = dark ? Color.FromArgb(60, 60, 60) : Color.FromArgb(205, 205, 205);
            accentColor = accent;
            timer.Interval = 16;
            timer.Tick += OnTick;
            Shown += delegate { timer.Start(); };
        }

        private void OnTick(object sender, EventArgs e)
        {
            if (owner.CloseRequested)
            {
                timer.Stop();
                Close();
                return;
            }
            position += Math.Max(3, ClientSize.Width / 90);
            Invalidate();
        }

        private float GetScale(Graphics graphics)
        {
            // DeviceDpi needs .NET Framework 4.7; older Windows PowerShell 5.1 setups use the drawing DPI.
            System.Reflection.PropertyInfo property = typeof(Control).GetProperty("DeviceDpi");
            if (property != null)
            {
                object value = property.GetValue(this, null);
                if (value is int && (int)value > 0) { return (int)value / 96F; }
            }
            return graphics.DpiX / 96F;
        }

        private static string FormatSeconds(double milliseconds)
        {
            double value = Math.Max(0, milliseconds);
            if (value < 1000) { return Math.Round(value).ToString("0", CultureInfo.InvariantCulture) + " ms"; }
            return (value / 1000.0).ToString("0.0", CultureInfo.InvariantCulture) + " s";
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            float scale = GetScale(g);
            int width = ClientSize.Width;
            int height = ClientSize.Height;
            int left = (int)(24 * scale);
            int right = width - left;
            using (Pen border = new Pen(borderColor)) { g.DrawRectangle(border, 0, 0, width - 1, height - 1); }
            TextRenderer.DrawText(g, "Share Manager", titleFont, new Point(left, (int)(20 * scale)), textColor, TextFormatFlags.NoPadding);
            string version = owner.Version;
            if (!string.IsNullOrEmpty(version))
            {
                Rectangle versionBox = new Rectangle(left, (int)(20 * scale), right - left, (int)(28 * scale));
                TextRenderer.DrawText(g, "Version " + version, textFont, versionBox, mutedColor, TextFormatFlags.NoPadding | TextFormatFlags.Right | TextFormatFlags.Bottom);
            }

            // The steps: the last few done, then the current one.
            List<string[]> steps = owner.Steps;
            string status = owner.Status;
            bool hasCurrent = !string.IsNullOrEmpty(status);
            int total = steps.Count + (hasCurrent ? 1 : 0);
            int first = Math.Max(0, total - MaxRows);
            int rowHeight = (int)(26 * scale);
            int top = (int)(62 * scale);
            int textLeft = left + (int)(24 * scale);
            int timeWidth = (int)(64 * scale);
            g.SmoothingMode = SmoothingMode.AntiAlias;
            int row = 0;
            for (int i = first; i < steps.Count; i++)
            {
                string[] parts = steps[i];
                int y = top + row * rowHeight;
                DrawCheck(g, left, y, rowHeight, scale);
                TextRenderer.DrawText(g, parts[0], textFont, new Rectangle(textLeft, y, right - textLeft - timeWidth, rowHeight), mutedColor,
                    TextFormatFlags.NoPadding | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.SingleLine);
                double milliseconds;
                if (parts.Length >= 3 && double.TryParse(parts[2], NumberStyles.Float, CultureInfo.InvariantCulture, out milliseconds))
                {
                    TextRenderer.DrawText(g, FormatSeconds(milliseconds), textFont, new Rectangle(right - timeWidth, y, timeWidth, rowHeight), mutedColor,
                        TextFormatFlags.NoPadding | TextFormatFlags.VerticalCenter | TextFormatFlags.Right);
                }
                row++;
            }
            if (hasCurrent)
            {
                int y = top + row * rowHeight;
                DrawSpinner(g, left, y, rowHeight, scale);
                TextRenderer.DrawText(g, status, currentFont, new Rectangle(textLeft, y, right - textLeft - timeWidth, rowHeight), textColor,
                    TextFormatFlags.NoPadding | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.SingleLine);
                long started = owner.StatusStarted;
                if (started > 0)
                {
                    double elapsed = (DateTime.UtcNow.Ticks - started) / 10000.0;
                    TextRenderer.DrawText(g, FormatSeconds(elapsed), textFont, new Rectangle(right - timeWidth, y, timeWidth, rowHeight), textColor,
                        TextFormatFlags.NoPadding | TextFormatFlags.VerticalCenter | TextFormatFlags.Right);
                }
            }
            g.SmoothingMode = SmoothingMode.None;

            // An indeterminate bar: a segment that slides along a thin track.
            int barY = height - (int)(22 * scale);
            int barWidth = right - left;
            int barHeight = Math.Max(2, (int)(3 * scale));
            using (SolidBrush track = new SolidBrush(trackColor)) { g.FillRectangle(track, left, barY, barWidth, barHeight); }
            int segment = (int)(barWidth * 0.3);
            int x = left - segment + (position % (barWidth + segment));
            g.SetClip(new Rectangle(left, barY, barWidth, barHeight));
            using (SolidBrush fill = new SolidBrush(accentColor)) { g.FillRectangle(fill, x, barY, segment, barHeight); }
            g.ResetClip();
        }

        private void DrawCheck(Graphics g, int x, int y, int rowHeight, float scale)
        {
            float middle = y + rowHeight / 2F;
            using (Pen pen = new Pen(accentColor, Math.Max(1.5F, 2F * scale)))
            {
                pen.StartCap = LineCap.Round;
                pen.EndCap = LineCap.Round;
                pen.LineJoin = LineJoin.Round;
                g.DrawLines(pen, new PointF[] {
                    new PointF(x + 2 * scale, middle),
                    new PointF(x + 6 * scale, middle + 4 * scale),
                    new PointF(x + 13 * scale, middle - 4 * scale) });
            }
        }

        private void DrawSpinner(Graphics g, int x, int y, int rowHeight, float scale)
        {
            float size = 12 * scale;
            RectangleF box = new RectangleF(x + 1 * scale, y + (rowHeight - size) / 2F, size, size);
            float thickness = Math.Max(1.5F, 2F * scale);
            using (Pen track = new Pen(trackColor, thickness)) { g.DrawEllipse(track, box); }
            using (Pen arc = new Pen(accentColor, thickness))
            {
                arc.StartCap = LineCap.Round;
                arc.EndCap = LineCap.Round;
                g.DrawArc(arc, box, (position * 2) % 360, 100);
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                timer.Dispose();
                titleFont.Dispose();
                textFont.Dispose();
                currentFont.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
'@
}

function Start-StartupSplash {
    <# .SYNOPSIS
        Shows the startup window while the window loads: each step (Write-StartupStep) as it
        happens, with its time. Complete-StartupSplash closes it. Where Add-Type is not allowed
        there is no startup window; the script works the same.
    #>
    if ($script:StartupSplash) { return }
    # Compiling the window takes a moment; another thread does it, so this one keeps loading.
    $starter = {
        param($sync, $source)
        if (-not ('ShareManagerSplash' -as [type])) {
            Add-Type -AssemblyName System.Windows.Forms, System.Drawing
            $references = if ($PSVersionTable.PSEdition -eq 'Core') {
                # The Windows Forms of PowerShell 7 spans several files; take them from its own folder.
                @(Get-ChildItem -Path $PSHOME -Filter '*.dll' | Where-Object { $_.Name -match '^System\.(Windows\.Forms|Drawing|Private\.Windows|ComponentModel)' } | ForEach-Object { $_.FullName }) +
                    @('System.Threading', 'System.Threading.Thread', 'System.Collections', 'System.Collections.NonGeneric')
            } else {
                @('System.Windows.Forms', 'System.Drawing')
            }
            Add-Type -TypeDefinition $source -ReferencedAssemblies $references -ErrorAction Stop
        }
        # Follow the Windows app mode and accent color, as the Windows 11 style does.
        $dark = $false
        try { $dark = (Get-ItemPropertyValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize' -Name 'AppsUseLightTheme') -eq 0 } catch { $dark = $false }
        $accent = 0x0067C0
        try {
            $abgr = [int64](Get-ItemPropertyValue -Path 'HKCU:\Software\Microsoft\Windows\DWM' -Name 'AccentColor')
            $accent = [int]((($abgr -band 255) -shl 16) -bor ((($abgr -shr 8) -band 255) -shl 8) -bor (($abgr -shr 16) -band 255))
        } catch { $accent = 0x0067C0 }
        $splash = New-Object ShareManagerSplash -ArgumentList $sync, $dark, $accent
        if (-not $sync.Close) {
            $splash.Start()
            $sync.Window = $splash
        }
    }
    try {
        $sync = [hashtable]::Synchronized(@{ Status = ''; StatusStarted = [long]0; Steps = [string[]]@(); Version = [string]$version; Close = $false; Window = $null })
        $runspace = [runspacefactory]::CreateRunspace()
        $runspace.Open()
        $shell = [powershell]::Create()
        $shell.Runspace = $runspace
        [void]$shell.AddScript($starter.ToString()).AddArgument($sync).AddArgument((Get-StartupSplashSource))
        $script:StartupSplash = @{ Sync = $sync; Shell = $shell; Runspace = $runspace; Async = $shell.BeginInvoke() }
        Publish-StartupSteps
    } catch {
        Write-ActionLog -Message "Startup window unavailable: $_" -Level DEBUG -Category 'Startup'
        $script:StartupSplash = $null
    }
}

function Get-StartupStatusPath {
    <# .SYNOPSIS
        The file in which a process started by another one reports its startup steps, named after
        the startup signal. $null for any other name: it comes from an environment variable.
    #>
    param([string]$SignalName)
    if ($SignalName -notmatch '^Local\\(ShareManagerStartup_[0-9a-f]{32})$') { return $null }
    return (Join-Path ([System.IO.Path]::GetTempPath()) ($Matches[1] + '.status'))
}

function Write-StartupStep {
    <#
    .SYNOPSIS
        Starts a startup step. The startup window shows it with a spinner and its time so far, and
        the steps before it with a check mark and the time each took; the log records each time.
        A process started by another one writes its steps to a file whose startup window shows them.
    #>
    param([Parameter(Mandatory = $true)][string]$Text)
    $now = [DateTime]::UtcNow.Ticks
    Complete-StartupStep -Now $now
    $script:StartupCurrentStep = @{ Text = $Text; Started = $now }
    if (-not $script:StartupFirstTicks) { $script:StartupFirstTicks = $now }
    Publish-StartupSteps
}

function Complete-StartupStep {
    <# .SYNOPSIS
        Ends the current startup step and logs its time.
    #>
    param([long]$Now = [DateTime]::UtcNow.Ticks)
    $current = $script:StartupCurrentStep
    if (-not $current) { return }
    $script:StartupCurrentStep = $null
    $milliseconds = [long][Math]::Max(0, ($Now - $current.Started) / 10000)
    if (-not $script:StartupDoneSteps) { $script:StartupDoneSteps = New-Object System.Collections.Generic.List[string] }
    $script:StartupDoneSteps.Add(('{0}{1}{2}{1}{3}' -f $current.Text, "`t", $current.Started, $milliseconds))
    Write-ActionLog -Message "Startup: $($current.Text) ($milliseconds ms)" -Level DEBUG -Category 'Startup'
}

function Get-StartupStepLines {
    <# .SYNOPSIS
        The startup steps as lines: those done as text, start (UTC ticks) and milliseconds, the
        current one as text and start, all separated by tabs.
    #>
    $lines = @()
    if ($script:StartupDoneSteps) { $lines += $script:StartupDoneSteps.ToArray() }
    if ($script:StartupCurrentStep) { $lines += ('{0}{1}{2}' -f $script:StartupCurrentStep.Text, "`t", $script:StartupCurrentStep.Started) }
    return [string[]]$lines
}

function ConvertFrom-StartupStepLines {
    <# .SYNOPSIS
        Reads lines of Get-StartupStepLines: Done (lines of the steps done) and Current (Text and
        Started), or $null without steps. Pure function.
    #>
    param([string[]]$Lines = @())
    $done = @()
    $current = $null
    foreach ($line in $Lines) {
        $parts = ([string]$line).Split("`t")
        $started = [long]0
        if ($parts.Count -lt 2 -or -not $parts[0] -or -not [long]::TryParse($parts[1], [ref]$started)) { continue }
        if ($parts.Count -ge 3) { $done += [string]$line } else { $current = @{ Text = $parts[0]; Started = $started } }
    }
    if (-not $done.Count -and -not $current) { return $null }
    return @{ Done = [string[]]$done; Current = $current }
}

function Publish-StartupSteps {
    <# .SYNOPSIS
        Shows the startup steps in this process's startup window, and writes them to the status
        file when another process started this one.
    #>
    param([string[]]$ExtraDone = @(), $Current = $script:StartupCurrentStep)
    if ($script:StartupSplash) {
        $sync = $script:StartupSplash.Sync
        $own = @(Get-StartupStepLines | Where-Object { ([string]$_).Split("`t").Count -ge 3 })
        $sync.Steps = [string[]]@($own + $ExtraDone)
        if ($Current) { $sync.StatusStarted = [long]$Current.Started; $sync.Status = [string]$Current.Text }
        else { $sync.Status = '' }
    }
    $path = Get-StartupStatusPath -SignalName $script:StartupSignalName
    if ($path) {
        try { [System.IO.File]::WriteAllLines($path, (Get-StartupStepLines)) }
        catch { Write-ActionLog -Message "Startup status not written: $_" -Level DEBUG -Category 'Startup' }
    }
}

function Show-StartupChildSteps {
    <#
    .SYNOPSIS
        Shows the steps of the process this one started (from its status file) after this
        process's own. This process's current step, starting it, ends when that one's first step
        begins. Returns $true when there were steps.
    #>
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $false }
    $lines = @()
    try { $lines = [System.IO.File]::ReadAllLines($Path) } catch { return $false }
    $child = ConvertFrom-StartupStepLines -Lines $lines
    if (-not $child) { return $false }
    if ($script:StartupCurrentStep) {
        $firstLine = if ($child.Done.Count) { $child.Done[0] } else { $null }
        $firstStart = if ($firstLine) { [long]($firstLine.Split("`t")[1]) } else { [long]$child.Current.Started }
        Complete-StartupStep -Now ([Math]::Max($firstStart, $script:StartupCurrentStep.Started))
    }
    Publish-StartupSteps -ExtraDone $child.Done -Current $child.Current
    return $true
}

function Stop-StartupSplash {
    if (-not $script:StartupSplash) { return }
    $splash = $script:StartupSplash
    $script:StartupSplash = $null
    $splash.Sync.Close = $true
    try {
        # The starter finishes once the window runs (or could not be made); then the window closes itself.
        if ($splash.Async.AsyncWaitHandle.WaitOne(5000)) {
            if ($splash.Shell.HadErrors) {
                Write-ActionLog -Message "Startup window unavailable: $($splash.Shell.Streams.Error[0])" -Level DEBUG -Category 'Startup'
            }
            $splash.Shell.Dispose()
            $splash.Runspace.Dispose()
        }
        if ($splash.Sync.Window -and -not $splash.Sync.Window.WaitClosed(3000)) {
            Write-ActionLog -Message 'Startup window did not close in time' -Level DEBUG -Category 'Startup'
        }
        if ($splash.Sync.Error) {
            Write-ActionLog -Message "Startup window failed: $($splash.Sync.Error)" -Level DEBUG -Category 'Startup'
        }
    } catch {
        Write-ActionLog -Message "Startup window cleanup failed: $_" -Level DEBUG -Category 'Startup'
    }
}

function Complete-StartupSplash {
    <# .SYNOPSIS
        The GUI is ready: closes this process's startup window, and tells the process that started
        this one (when it moved to another PowerShell) to close its startup window too.
    #>
    Complete-StartupStep
    if ($script:StartupFirstTicks) {
        $total = [long](([DateTime]::UtcNow.Ticks - $script:StartupFirstTicks) / 10000)
        Write-ActionLog -Message "Startup finished in $total ms" -Level DEBUG -Category 'Startup'
        $script:StartupFirstTicks = $null
    }
    Stop-StartupSplash
    if ($script:StartupSignalName) {
        $name = $script:StartupSignalName
        $script:StartupSignalName = $null
        try {
            $signal = [System.Threading.EventWaitHandle]::OpenExisting($name)
            [void]$signal.Set()
            $signal.Dispose()
        } catch {
            Write-ActionLog -Message "Startup signal unavailable: $_" -Level DEBUG -Category 'Startup'
        }
        # The process that shows the steps deletes the file too; this covers one that stopped waiting.
        $statusPath = Get-StartupStatusPath -SignalName $name
        if ($statusPath) { Remove-Item -LiteralPath $statusPath -Force -ErrorAction SilentlyContinue }
    }
}

function Wait-StartupHandoff {
    <# .SYNOPSIS
        After moving the GUI to another process, keeps the startup window until that process is
        ready, ends, or the timeout passes. Meanwhile the window shows the steps of that process too.
    #>
    param([Parameter(Mandatory = $true)][System.Threading.EventWaitHandle]$Ready, [string]$StatusPath, [int]$TimeoutSeconds = 30)
    if (-not $script:StartupSplash) { Start-StartupSplash }
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if ($Ready.WaitOne(100)) { break }
        if ($script:LastStartedProcess -and $script:LastStartedProcess.HasExited) { break }
        if ($StatusPath) { [void](Show-StartupChildSteps -Path $StatusPath) }
    }
    Complete-StartupStep
    Stop-StartupSplash
    if ($StatusPath) { Remove-Item -LiteralPath $StatusPath -Force -ErrorAction SilentlyContinue }
}

function Show-AddShareDialog {
    if ($script:GuiFlavor -eq 'Fluent') {
        $result = Show-FluentShareEditor
        if ($result -and $result.Action -eq 'Added') { Complete-GuiShareAdd -ShareId $result.ShareId }
        return
    }
    $form = New-Object System.Windows.Forms.Form
    $form.Text = "Add New Share"
    $form.Width = 500
    $form.Height = 480
    $form.StartPosition = "CenterParent"
    $form.FormBorderStyle = "FixedDialog"
    $form.MaximizeBox = $false

    $y = 20
    
    # Name
    $lblName = New-Object System.Windows.Forms.Label
    $lblName.Text = "Share Name:"
    $lblName.Top = $y
    $lblName.Left = 20
    $lblName.Width = 120
    $form.Controls.Add($lblName)
    
    $txtName = New-Object System.Windows.Forms.TextBox
    $txtName.Top = $y
    $txtName.Left = 150
    $txtName.Width = 310
    $form.Controls.Add($txtName)
    
    $y += 25
    
    $lblNameHint = New-Object System.Windows.Forms.Label
    $lblNameHint.Text = "Example: Office Files, Project Drive"
    $lblNameHint.Top = $y
    $lblNameHint.Left = 150
    $lblNameHint.Width = 310
    $lblNameHint.ForeColor = [System.Drawing.Color]::Gray
    $lblNameHint.Font = New-Object System.Drawing.Font($lblNameHint.Font.FontFamily, 8)
    $form.Controls.Add($lblNameHint)
    
    $y += 30
    
    # Share Path
    $lblPath = New-Object System.Windows.Forms.Label
    $lblPath.Text = "Network Path:"
    $lblPath.Top = $y
    $lblPath.Left = 20
    $lblPath.Width = 120
    $form.Controls.Add($lblPath)
    
    $txtPath = New-Object System.Windows.Forms.TextBox
    $txtPath.Top = $y
    $txtPath.Left = 150
    $txtPath.Width = 310
    $form.Controls.Add($txtPath)
    
    $y += 25
    
    $lblPathHint = New-Object System.Windows.Forms.Label
    $lblPathHint.Text = "Example: \\192.168.1.100\share or \\server\folder"
    $lblPathHint.Top = $y
    $lblPathHint.Left = 150
    $lblPathHint.Width = 310
    $lblPathHint.ForeColor = [System.Drawing.Color]::Gray
    $lblPathHint.Font = New-Object System.Drawing.Font($lblPathHint.Font.FontFamily, 8)
    $form.Controls.Add($lblPathHint)
    
    $y += 30
    
    # Drive Letter
    $lblDrive = New-Object System.Windows.Forms.Label
    $lblDrive.Text = "Drive Letter:"
    $lblDrive.Top = $y
    $lblDrive.Left = 20
    $lblDrive.Width = 120
    $form.Controls.Add($lblDrive)
    
    $txtDrive = New-Object System.Windows.Forms.TextBox
    $txtDrive.Top = $y
    $txtDrive.Left = 150
    $txtDrive.Width = 50
    $txtDrive.MaxLength = 1
    $form.Controls.Add($txtDrive)
    
    $y += 25
    
    $lblDriveHint = New-Object System.Windows.Forms.Label
    $lblDriveHint.Text = "Example: Z, Y, X (single letter)"
    $lblDriveHint.Top = $y
    $lblDriveHint.Left = 150
    $lblDriveHint.Width = 310
    $lblDriveHint.ForeColor = [System.Drawing.Color]::Gray
    $lblDriveHint.Font = New-Object System.Drawing.Font($lblDriveHint.Font.FontFamily, 8)
    $form.Controls.Add($lblDriveHint)
    
    $y += 30
    
    # Username
    $lblUser = New-Object System.Windows.Forms.Label
    $lblUser.Text = "Username:"
    $lblUser.Top = $y
    $lblUser.Left = 20
    $lblUser.Width = 120
    $form.Controls.Add($lblUser)
    
    $txtUser = New-Object System.Windows.Forms.ComboBox
    $txtUser.DropDownStyle = 'DropDown'
    foreach ($savedUser in @(Get-RecentUsernames)) { [void]$txtUser.Items.Add($savedUser) }
    $txtUser.Top = $y
    $txtUser.Left = 150
    $txtUser.Width = 310
    $form.Controls.Add($txtUser)
    
    $y += 25
    
    $lblUserHint = New-Object System.Windows.Forms.Label
    $lblUserHint.Text = "Example: john, DOMAIN\john, user@domain.com"
    $lblUserHint.Top = $y
    $lblUserHint.Left = 150
    $lblUserHint.Width = 310
    $lblUserHint.ForeColor = [System.Drawing.Color]::Gray
    $lblUserHint.Font = New-Object System.Drawing.Font($lblUserHint.Font.FontFamily, 8)
    $form.Controls.Add($lblUserHint)
    
    $y += 30
    
    # Description
    $lblDesc = New-Object System.Windows.Forms.Label
    $lblDesc.Text = "Description:"
    $lblDesc.Top = $y
    $lblDesc.Left = 20
    $lblDesc.Width = 120
    $form.Controls.Add($lblDesc)
    
    $txtDesc = New-Object System.Windows.Forms.TextBox
    $txtDesc.Top = $y
    $txtDesc.Left = 150
    $txtDesc.Width = 310
    $form.Controls.Add($txtDesc)
    
    $y += 25
    
    $lblDescHint = New-Object System.Windows.Forms.Label
    $lblDescHint.Text = "(Optional) Additional notes about this share"
    $lblDescHint.Top = $y
    $lblDescHint.Left = 150
    $lblDescHint.Width = 310
    $lblDescHint.ForeColor = [System.Drawing.Color]::Gray
    $lblDescHint.Font = New-Object System.Drawing.Font($lblDescHint.Font.FontFamily, 8)
    $form.Controls.Add($lblDescHint)
    
    $y += 30
    
    # Category
    $lblCategory = New-Object System.Windows.Forms.Label
    $lblCategory.Text = "Category:"
    $lblCategory.Top = $y
    $lblCategory.Left = 20
    $lblCategory.Width = 120
    $form.Controls.Add($lblCategory)
    
    $cmbCategoryAdd = New-Object System.Windows.Forms.ComboBox
    $cmbCategoryAdd.Top = $y
    $cmbCategoryAdd.Left = 150
    $cmbCategoryAdd.Width = 310
    $cmbCategoryAdd.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDown
    $categories = Get-ShareCategories -IncludeSuggestions
    foreach ($cat in $categories) {
        [void]$cmbCategoryAdd.Items.Add($cat)
    }
    $cmbCategoryAdd.Text = "General"
    $form.Controls.Add($cmbCategoryAdd)
    
    $y += 35
    
    # Enabled checkbox
    $chkEnabled = New-Object System.Windows.Forms.CheckBox
    $chkEnabled.Text = "Enabled"
    $chkEnabled.Top = $y
    $chkEnabled.Left = 150
    $chkEnabled.Checked = $true
    $form.Controls.Add($chkEnabled)
    
    $y += 40
    
    # Save button (needs to be created before adding Enter key handlers)
    $btnSave = New-Object System.Windows.Forms.Button
    $btnSave.Text = "Save"
    $btnSave.Top = $y
    $btnSave.Left = 180
    $btnSave.Width = 120
    
    # Add Enter key navigation for textboxes
    Add-CtrlASupport -TextBox $txtName -NextControl $txtPath
    Add-CtrlASupport -TextBox $txtPath -NextControl $txtDrive
    Add-CtrlASupport -TextBox $txtDrive -NextControl $txtUser
    Add-CtrlASupport -TextBox $txtUser -NextControl $txtDesc
    Add-CtrlASupport -TextBox $txtDesc -NextControl $btnSave
    $btnSave.Add_Click({
        if ([string]::IsNullOrWhiteSpace($txtName.Text)) {
            [void](Show-GuiMessage -Message ("Share name is required.") -Title ("Validation Error") -Buttons 'OK' -Icon 'Warning')
            return
        }
        
        $path = Resolve-GuiUncPathInput -Path $txtPath.Text
        if ($null -eq $path) { return }
        $txtPath.Text = $path
        if ($txtDrive.Text -notmatch '^[A-Za-z]$') {
            [void](Show-GuiMessage -Message ("Invalid drive letter. Enter a single letter (A-Z).") -Title ("Validation Error") -Buttons 'OK' -Icon 'Warning')
            return
        }
        
        $driveLetter = $txtDrive.Text.ToUpper()
        
        # Check if drive letter is in use by local drives or already mapped
        if (Test-Path "${driveLetter}:") {
            $psDrive = Get-PSDrive -Name $driveLetter -ErrorAction SilentlyContinue
            if ($psDrive) {
                $driveType = if ($psDrive.Provider.Name -eq 'FileSystem' -and $psDrive.Root -match '^[A-Z]:\\$') { "local drive" } else { "mapped drive" }
                [void](Show-GuiMessage -Message ("Drive letter ${driveLetter}: is already in use by a $driveType.") -Title ("Validation Error") -Buttons 'OK' -Icon 'Warning')
                return
            }
        }
        
        if ([string]::IsNullOrWhiteSpace($txtUser.Text)) {
            [void](Show-GuiMessage -Message ("Username is required.") -Title ("Validation Error") -Buttons 'OK' -Icon 'Warning')
            return
        }
        
        # Prevent drive-letter conflicts with other enabled shares
        $cfgCheck = Import-AllShares
        # Check conflicts against all shares (enabled or not) to avoid later enablement conflicts
        $conflict = $cfgCheck.Shares | Where-Object { $_.DriveLetter -eq $driveLetter }
        if ($conflict) {
            [void](Show-GuiMessage -Message ("Drive letter $driveLetter is already assigned to share '$($conflict.Name)'.") -Title ("Validation Error") -Buttons 'OK' -Icon 'Warning')
            return
        }
        
        # Check for duplicate UNC path
        $pathConflict = $cfgCheck.Shares | Where-Object { $_.SharePath -eq $path }
        if ($pathConflict) {
            [void](Show-GuiMessage -Message ("This network path is already configured as share '$($pathConflict.Name)' (Drive $($pathConflict.DriveLetter):)`n`nYou cannot add the same path twice.") -Title ("Duplicate Path") -Buttons 'OK' -Icon 'Warning')
            return
        }
        
        $username = $txtUser.Text.Trim()
        if (-not (Confirm-ShareCredential -Username $username -Gui)) { return }
        
        $result = Add-ShareConfiguration -Name $txtName.Text -SharePath $path `
            -DriveLetter $driveLetter -Username $username `
            -Description $txtDesc.Text -Enabled $chkEnabled.Checked
        
        # Set category after creation
        if ($result -and $cmbCategoryAdd.Text) {
            Set-ShareCategory -ShareId $result.Id -Category $cmbCategoryAdd.Text
        }
        
        if ($result) {
            $shareName = $txtName.Text
            $sharePath = $txtPath.Text
            $driveLetter = $txtDrive.Text.ToUpper()
            
            # Check if credentials exist for this username
            $existingCred = $null
            try {
                $existingCred = Get-CredentialForShare -Username $username
            }
            catch {
                Write-ActionLog -Message "Error checking credentials: $_" -Level WARN -Category 'Credentials'
            }
            
            $credentialSaved = $false
            
            if (-not $existingCred) {
                # No credentials found - prompt to save them
                $promptResult = (Show-GuiMessage -Message ("No credentials found for user: $username`n`nWould you like to save credentials now?`n(Required to connect to this share)") -Title ("Credentials Required") -Buttons 'YesNo' -Icon 'Question')
                
                if ($promptResult -eq 'Yes') {
                    $cred = Show-CredentialForm -Username $username -Message "Enter password for $username"
                    if ($cred) {
                        Save-Credential -Credential $cred
                        $existingCred = $cred
                        $credentialSaved = $true
                    }
                }
            } else {
                $credentialSaved = $true
            }
            
            # Offer to connect if we have credentials and share is enabled
            if ($existingCred -and $chkEnabled.Checked) {
                $connectResult = (Show-GuiMessage -Message ("Share '$shareName' added successfully!`n`nWould you like to connect to it now?") -Title ("Connect Share") -Buttons 'YesNo' -Icon 'Question')
                
                if ($connectResult -eq 'Yes') {
                    $maxRetries = 3
                    $attempt = 0
                    $connected = $false
                    $currentCred = $existingCred
                    
                    while ($attempt -lt $maxRetries -and -not $connected) {
                        $attempt++
                        
                        $result = Connect-NetworkShare -SharePath $sharePath -DriveLetter $driveLetter -Credential $currentCred -ReturnStatus -Silent
                        
                        if ($result.Success) {
                            $connected = $true
                            [void](Show-GuiMessage -Message ("Connected successfully!") -Title ("Success") -Buttons 'OK' -Icon 'Information')
                            
                            # Update last connected
                            $config = Get-CachedConfig
                            $shareObj = $config.Shares | Where-Object { $_.DriveLetter -eq $driveLetter }
                            if ($shareObj) {
                                $shareObj.LastConnected = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
                                Save-AllShares -Config $config | Out-Null
                            }
                        } else {
                            if ($result.ErrorType -eq "Authentication" -and $attempt -lt $maxRetries) {
                                $retryPrompt = (Show-GuiMessage -Message ("Authentication failed.`n`nWould you like to retry with different credentials?") -Title ("Connection Failed") -Buttons 'YesNo' -Icon 'Warning')
                                
                                if ($retryPrompt -eq 'Yes') {
                                    $currentCred = Show-CredentialForm -Username $username -Message "Enter password for $username (Retry $attempt/$maxRetries)"
                                    if ($currentCred) {
                                        Save-Credential -Credential $currentCred
                                        continue
                                    } else {
                                        break
                                    }
                                } else {
                                    break
                                }
                            } else {
                                [void](Show-GuiMessage -Message ("Connection failed: $($result.ErrorMessage)") -Title ("Error") -Buttons 'OK' -Icon 'Error')
                                break
                            }
                        }
                    }
                } else {
                    [void](Show-GuiMessage -Message ("Share added successfully!") -Title ("Success") -Buttons 'OK' -Icon 'Information')
                }
            } elseif (-not $credentialSaved) {
                [void](Show-GuiMessage -Message ("Share added, but no credentials saved.`nAdd credentials later to connect.") -Title ("Partial Success") -Buttons 'OK' -Icon 'Warning')
            } else {
                [void](Show-GuiMessage -Message ("Share added successfully!") -Title ("Success") -Buttons 'OK' -Icon 'Information')
            }
            
            $form.DialogResult = 'OK'
            $form.Close()
        }
    })
    $form.Controls.Add($btnSave)
    
    # Cancel button
    $btnCancel = New-Object System.Windows.Forms.Button
    $btnCancel.Text = "Cancel"
    $btnCancel.Top = $y
    $btnCancel.Left = 310
    $btnCancel.Width = 100
    $btnCancel.Add_Click({ $form.Close() })
    $form.Controls.Add($btnCancel)
    
    Enable-GuiFormScaling -Form $form
    [void]$form.ShowDialog()
}

function Show-ManageShareDialog {
    param([string]$ShareId, [switch]$FromSetup)
    if ($script:GuiFlavor -eq 'Fluent') {
        [void](Show-FluentShareEditor -ShareId $ShareId -FromSetup:$FromSetup)
        return
    }
    $share = Get-ShareConfiguration -ShareId $ShareId
    if (-not $share) {
        [void](Show-GuiMessage -Message ("Share not found") -Title ("Error") -Icon None)
        return
    }
    
    $form = New-Object System.Windows.Forms.Form
    $form.Text = "Manage Share - $($share.Name)"
    $form.Width = 500
    $form.Height = 525
    $form.StartPosition = "CenterParent"
    $form.FormBorderStyle = "FixedDialog"
    $form.MaximizeBox = $false
    
    $y = 20
    
    # Name
    $lblName = New-Object System.Windows.Forms.Label
    $lblName.Text = "Share Name:"
    $lblName.Top = $y
    $lblName.Left = 20
    $lblName.AutoSize = $true
    $form.Controls.Add($lblName)
    
    $txtName = New-Object System.Windows.Forms.TextBox
    $txtName.Text = $share.Name
    $txtName.Top = $y
    $txtName.Left = 150
    $txtName.Width = 300
    $form.Controls.Add($txtName)
    
    $y += 35
    
    # Share Path
    $lblPath = New-Object System.Windows.Forms.Label
    $lblPath.Text = "Network Path:"
    $lblPath.Top = $y
    $lblPath.Left = 20
    $lblPath.AutoSize = $true
    $form.Controls.Add($lblPath)
    
    $txtPath = New-Object System.Windows.Forms.TextBox
    $txtPath.Text = $share.SharePath
    $txtPath.Top = $y
    $txtPath.Left = 150
    $txtPath.Width = 300
    $form.Controls.Add($txtPath)
    
    $y += 35
    
    # Drive Letter
    $lblDrive = New-Object System.Windows.Forms.Label
    $lblDrive.Text = "Drive Letter:"
    $lblDrive.Top = $y
    $lblDrive.Left = 20
    $lblDrive.AutoSize = $true
    $form.Controls.Add($lblDrive)
    
    $txtDrive = New-Object System.Windows.Forms.TextBox
    $txtDrive.Text = $share.DriveLetter
    $txtDrive.Top = $y
    $txtDrive.Left = 150
    $txtDrive.Width = 50
    $txtDrive.MaxLength = 1
    $form.Controls.Add($txtDrive)
    
    $y += 35
    
    # Username
    $lblUser = New-Object System.Windows.Forms.Label
    $lblUser.Text = "Username:"
    $lblUser.Top = $y
    $lblUser.Left = 20
    $lblUser.AutoSize = $true
    $form.Controls.Add($lblUser)
    
    $txtUser = New-Object System.Windows.Forms.ComboBox
    $txtUser.DropDownStyle = 'DropDown'
    foreach ($savedUser in @(Get-RecentUsernames)) { [void]$txtUser.Items.Add($savedUser) }
    $txtUser.Text = $share.Username
    $txtUser.Top = $y
    $txtUser.Left = 150
    $txtUser.Width = 300
    $form.Controls.Add($txtUser)
    $y += 30
    $btnChangePassword = New-Object System.Windows.Forms.Button
    $btnChangePassword.Text = 'Change password...'
    $btnChangePassword.Left = 150
    $btnChangePassword.Top = $y
    $btnChangePassword.Size = New-Object System.Drawing.Size(170, 27)
    $btnChangePassword.Add_Click({
        if ([string]::IsNullOrWhiteSpace($txtUser.Text)) {
            [void](Show-GuiMessage -Message ('Enter or select a username first.') -Title ('Credentials') -Icon None)
            $txtUser.Focus()
            return
        }
        if (Confirm-ShareCredential -Username $txtUser.Text.Trim() -Gui -ReplaceExisting -ShareId $ShareId) {
            [void](Show-GuiMessage -Message ('Credential saved. Share settings are saved separately with Save Changes.') -Title ('Credentials') -Icon None)
        }
    })
    $form.Controls.Add($btnChangePassword)
    
    $y += 35
    
    # Description
    $lblDesc = New-Object System.Windows.Forms.Label
    $lblDesc.Text = "Description:"
    $lblDesc.Top = $y
    $lblDesc.Left = 20
    $lblDesc.AutoSize = $true
    $form.Controls.Add($lblDesc)
    
    $txtDesc = New-Object System.Windows.Forms.TextBox
    $txtDesc.Text = $share.Description
    $txtDesc.Top = $y
    $txtDesc.Left = 150
    $txtDesc.Width = 300
    $form.Controls.Add($txtDesc)
    
    $y += 35
    
    # Category
    $lblCategory = New-Object System.Windows.Forms.Label
    $lblCategory.Text = "Category:"
    $lblCategory.Top = $y
    $lblCategory.Left = 20
    $lblCategory.AutoSize = $true
    $form.Controls.Add($lblCategory)
    
    $cmbCategoryEdit = New-Object System.Windows.Forms.ComboBox
    $cmbCategoryEdit.Top = $y
    $cmbCategoryEdit.Left = 150
    $cmbCategoryEdit.Width = 300
    $cmbCategoryEdit.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDown
    $categories = Get-ShareCategories -IncludeSuggestions
    foreach ($cat in $categories) {
        [void]$cmbCategoryEdit.Items.Add($cat)
    }
    # Set current category or default to General
    $currentCategory = if ($share.PSObject.Properties['Category']) { $share.Category } else { "General" }
    $cmbCategoryEdit.Text = $currentCategory
    $form.Controls.Add($cmbCategoryEdit)
    
    $y += 35
    
    # Enabled checkbox
    $chkEnabled = New-Object System.Windows.Forms.CheckBox
    $chkEnabled.Text = "Enabled"
    $chkEnabled.Top = $y
    $chkEnabled.Left = 150
    $chkEnabled.Checked = $share.Enabled
    $form.Controls.Add($chkEnabled)
    
    $y += 50
    
    # Save button
    $btnSave = New-Object System.Windows.Forms.Button
    $btnSave.Text = "Save Changes"
    $btnSave.Top = $y
    $btnSave.Left = 20
    $btnSave.Width = 120
    
    # Add Enter key navigation for textboxes
    Add-CtrlASupport -TextBox $txtName -NextControl $txtPath
    Add-CtrlASupport -TextBox $txtPath -NextControl $txtDrive
    Add-CtrlASupport -TextBox $txtDrive -NextControl $txtUser
    Add-CtrlASupport -TextBox $txtUser -NextControl $txtDesc
    Add-CtrlASupport -TextBox $txtDesc -NextControl $btnSave
    
    $btnSave.Add_Click({
        # Validate inputs
        if ([string]::IsNullOrWhiteSpace($txtName.Text)) {
            [void](Show-GuiMessage -Message ("Name is required") -Title ("Validation Error") -Icon None)
            return
        }
        $path = Resolve-GuiUncPathInput -Path $txtPath.Text
        if ($null -eq $path) { return }
        $txtPath.Text = $path
        if ($txtDrive.Text -notmatch '^[A-Za-z]$') {
            [void](Show-GuiMessage -Message ("Invalid drive letter") -Title ("Validation Error") -Icon None)
            return
        }
        if ([string]::IsNullOrWhiteSpace($txtUser.Text)) {
            [void](Show-GuiMessage -Message ("Username is required") -Title ("Validation Error") -Icon None)
            return
        }
        # Prevent drive-letter conflicts with other enabled shares
        $cfgCheck = Import-AllShares
        $conflict = $cfgCheck.Shares | Where-Object { $_.Id -ne $ShareId -and $_.Enabled -and $_.DriveLetter -eq $txtDrive.Text.ToUpper() }
        if ($conflict) {
            [void](Show-GuiMessage -Message ("Drive letter $($txtDrive.Text.ToUpper()) is already assigned to share '$($conflict.Name)'.") -Title ("Validation Error") -Icon None)
            return
        }

        $txtUser.Text = $txtUser.Text.Trim()
        if (-not (Confirm-ShareCredential -Username $txtUser.Text -Gui -KeepExisting -ShareId $ShareId)) { return }
        $result = Update-ShareConfiguration -ShareId $ShareId -Name $txtName.Text `
            -SharePath $txtPath.Text -DriveLetter $txtDrive.Text.ToUpper() `
            -Username $txtUser.Text -Description $txtDesc.Text -Enabled $chkEnabled.Checked
        
        # Update category if changed
        if ($cmbCategoryEdit.Text) {
            Set-ShareCategory -ShareId $ShareId -Category $cmbCategoryEdit.Text
        }
        
        if ($result) {
            [void](Show-GuiMessage -Message ("Share updated successfully!") -Title ("Success") -Icon None)
            $form.DialogResult = 'OK'
            $form.Close()
        }
    })
    $form.Controls.Add($btnSave)
    
    # Delete button
    $btnDelete = New-Object System.Windows.Forms.Button
    $btnDelete.Text = "Delete Share"
    $btnDelete.Top = $y
    $btnDelete.Left = 150
    $btnDelete.Width = 120
    $btnDelete.ForeColor = [System.Drawing.Color]::Red
    $btnDelete.Visible = -not $FromSetup
    $btnDelete.Add_Click({
        $result = (Show-GuiMessage -Message ("Are you sure you want to delete this share?") -Title ("Confirm Delete") -Buttons 'YesNo' -Icon 'Warning')
        if ($result -eq 'Yes') {
            Remove-ShareConfiguration -ShareId $ShareId
            [void](Show-GuiMessage -Message ("Share deleted") -Title ("Success") -Icon None)
            $form.DialogResult = 'OK'
            $form.Close()
        }
    })
    $form.Controls.Add($btnDelete)
    
    # Close button
    $btnClose = New-Object System.Windows.Forms.Button
    $btnClose.Text = "Close"
    $btnClose.Top = $y
    $btnClose.Left = if ($FromSetup) { 150 } else { 280 }
    $btnClose.Width = 120
    $btnClose.Add_Click({ $form.Close() })
    $form.Controls.Add($btnClose)
    
    Enable-GuiFormScaling -Form $form
    [void]$form.ShowDialog()
}

function Show-CredentialsDialog {
    param(
        [ValidateSet("Credentials", "Backup")]
        [string]$StartPage = "Credentials"
    )
    if ($script:GuiFlavor -eq 'Fluent') {
        Show-FluentCredentialCenter -StartPage $StartPage
        return
    }

    $form = New-Object System.Windows.Forms.Form
    $form.Text = "Credential Center"
    $form.Width = 720
    $form.Height = 560
    $form.MinimumSize = New-Object System.Drawing.Size(720, 560)
    $form.StartPosition = "CenterParent"
    $form.FormBorderStyle = "Sizable"
    $form.MaximizeBox = $true

    $toolTip = New-Object System.Windows.Forms.ToolTip
    $toolTip.AutoPopDelay = 12000
    $toolTip.InitialDelay = 400
    $toolTip.ReshowDelay = 200
    $toolTip.ShowAlways = $true

    $lblTitle = New-Object System.Windows.Forms.Label
    $lblTitle.Text = "Credential Center"
    $lblTitle.Font = New-Object System.Drawing.Font("Segoe UI", 11, [System.Drawing.FontStyle]::Bold)
    $lblTitle.AutoSize = $true
    $lblTitle.Left = 15
    $lblTitle.Top = 12
    $lblTitle.Anchor = 'Top,Left'
    $form.Controls.Add($lblTitle)

    $lblSubtitle = New-Object System.Windows.Forms.Label
    $lblSubtitle.Text = "Manage saved credentials and DPAPI backups from one place."
    $lblSubtitle.AutoSize = $true
    $lblSubtitle.Left = 15
    $lblSubtitle.Top = 34
    $lblSubtitle.ForeColor = [System.Drawing.Color]::DimGray
    $lblSubtitle.Anchor = 'Top,Left'
    $form.Controls.Add($lblSubtitle)

    $tabs = New-Object System.Windows.Forms.TabControl
    $tabs.Left = 15
    $tabs.Top = 58
    $tabs.Width = 675
    $tabs.Height = 425
    $tabs.Anchor = 'Top,Left,Right,Bottom'
    $form.Controls.Add($tabs)

    # Tab 1: Stored credentials
    $tabCredentials = New-Object System.Windows.Forms.TabPage
    $tabCredentials.Text = "Stored Credentials"
    $tabs.TabPages.Add($tabCredentials) | Out-Null

    $lblSearch = New-Object System.Windows.Forms.Label
    $lblSearch.Text = "Search:"
    $lblSearch.Top = 16
    $lblSearch.Left = 15
    $lblSearch.AutoSize = $true
    $tabCredentials.Controls.Add($lblSearch)

    $txtSearch = New-Object System.Windows.Forms.TextBox
    $txtSearch.Top = 12
    $txtSearch.Left = 80
    $txtSearch.Width = 570
    $txtSearch.Anchor = 'Top,Left,Right'
    $tabCredentials.Controls.Add($txtSearch)

    $listView = New-Object System.Windows.Forms.ListView
    $listView.View = 'Details'
    $listView.FullRowSelect = $true
    $listView.MultiSelect = $false
    $listView.HideSelection = $false
    $listView.Top = 45
    $listView.Left = 15
    $listView.Width = 635
    $listView.Height = 255
    $listView.Anchor = 'Top,Left,Right,Bottom'
    [void]$listView.Columns.Add("Username", 280)
    [void]$listView.Columns.Add("Encryption", 140)
    [void]$listView.Columns.Add("Shares Using", 110)
    $tabCredentials.Controls.Add($listView)

    $lblCredHint = New-Object System.Windows.Forms.Label
    $lblCredHint.Text = "Tip: Select a credential to inspect exactly which shares use it."
    $lblCredHint.Top = 308
    $lblCredHint.Left = 15
    $lblCredHint.Width = 635
    $lblCredHint.Height = 18
    $lblCredHint.ForeColor = [System.Drawing.Color]::DimGray
    $lblCredHint.Anchor = 'Left,Right,Bottom'
    $tabCredentials.Controls.Add($lblCredHint)

    $btnAdd = New-Object System.Windows.Forms.Button
    $btnAdd.Text = "Add"
    $btnAdd.Top = 332
    $btnAdd.Left = 15
    $btnAdd.Width = 95
    $btnAdd.Height = 32
    $btnAdd.Anchor = 'Left,Bottom'
    $tabCredentials.Controls.Add($btnAdd)

    $btnUpdate = New-Object System.Windows.Forms.Button
    $btnUpdate.Text = "Update"
    $btnUpdate.Top = 332
    $btnUpdate.Left = 115
    $btnUpdate.Width = 95
    $btnUpdate.Height = 32
    $btnUpdate.Anchor = 'Left,Bottom'
    $btnUpdate.Enabled = $false
    $tabCredentials.Controls.Add($btnUpdate)

    $btnUsage = New-Object System.Windows.Forms.Button
    $btnUsage.Text = "Usage"
    $btnUsage.Top = 332
    $btnUsage.Left = 215
    $btnUsage.Width = 95
    $btnUsage.Height = 32
    $btnUsage.Anchor = 'Left,Bottom'
    $btnUsage.Enabled = $false
    $tabCredentials.Controls.Add($btnUsage)

    $btnRemove = New-Object System.Windows.Forms.Button
    $btnRemove.Text = "Remove"
    $btnRemove.Top = 332
    $btnRemove.Left = 315
    $btnRemove.Width = 95
    $btnRemove.Height = 32
    $btnRemove.Anchor = 'Left,Bottom'
    $btnRemove.Enabled = $false
    $tabCredentials.Controls.Add($btnRemove)

    $btnRemoveUnused = New-Object System.Windows.Forms.Button
    $btnRemoveUnused.Text = "Unused"
    $btnRemoveUnused.Top = 332
    $btnRemoveUnused.Left = 415
    $btnRemoveUnused.Width = 110
    $btnRemoveUnused.Height = 32
    $btnRemoveUnused.Anchor = 'Left,Bottom'
    $tabCredentials.Controls.Add($btnRemoveUnused)

    $btnRefreshCreds = New-Object System.Windows.Forms.Button
    $btnRefreshCreds.Text = "Refresh"
    $btnRefreshCreds.Top = 332
    $btnRefreshCreds.Left = 530
    $btnRefreshCreds.Width = 120
    $btnRefreshCreds.Height = 32
    $btnRefreshCreds.Anchor = 'Right,Bottom'
    $tabCredentials.Controls.Add($btnRefreshCreds)

    # Tab 2: Backup and restore for credentials only
    $tabBackup = New-Object System.Windows.Forms.TabPage
    $tabBackup.Text = "Backup && Restore"
    $tabs.TabPages.Add($tabBackup) | Out-Null

    $lblBackupInfo = New-Object System.Windows.Forms.Label
    $lblBackupInfo.Text = "Credential backups are encrypted with DPAPI and can only be restored by this Windows user on this machine."
    $lblBackupInfo.Top = 15
    $lblBackupInfo.Left = 15
    $lblBackupInfo.Width = 635
    $lblBackupInfo.Height = 35
    $lblBackupInfo.Anchor = 'Top,Left,Right'
    $tabBackup.Controls.Add($lblBackupInfo)

    $grpExport = New-Object System.Windows.Forms.GroupBox
    $grpExport.Text = "Export"
    $grpExport.Top = 58
    $grpExport.Left = 15
    $grpExport.Width = 635
    $grpExport.Height = 95
    $grpExport.Anchor = 'Top,Left,Right'
    $tabBackup.Controls.Add($grpExport)

    $btnExportCreds = New-Object System.Windows.Forms.Button
    $btnExportCreds.Text = "Export Credentials Backup..."
    $btnExportCreds.Top = 36
    $btnExportCreds.Left = 15
    $btnExportCreds.Width = 230
    $btnExportCreds.Height = 35
    $grpExport.Controls.Add($btnExportCreds)

    $lblExportInfo = New-Object System.Windows.Forms.Label
    $lblExportInfo.Text = "Create a backup file of your encrypted credential store."
    $lblExportInfo.Top = 43
    $lblExportInfo.Left = 260
    $lblExportInfo.Width = 360
    $lblExportInfo.Height = 18
    $lblExportInfo.ForeColor = [System.Drawing.Color]::DimGray
    $grpExport.Controls.Add($lblExportInfo)

    $grpImport = New-Object System.Windows.Forms.GroupBox
    $grpImport.Text = "Import"
    $grpImport.Top = 163
    $grpImport.Left = 15
    $grpImport.Width = 635
    $grpImport.Height = 145
    $grpImport.Anchor = 'Top,Left,Right'
    $tabBackup.Controls.Add($grpImport)

    $btnImportMerge = New-Object System.Windows.Forms.Button
    $btnImportMerge.Text = "Import and Merge..."
    $btnImportMerge.Top = 30
    $btnImportMerge.Left = 15
    $btnImportMerge.Width = 230
    $btnImportMerge.Height = 32
    $grpImport.Controls.Add($btnImportMerge)

    $btnImportReplace = New-Object System.Windows.Forms.Button
    $btnImportReplace.Text = "Import and Replace..."
    $btnImportReplace.Top = 70
    $btnImportReplace.Left = 15
    $btnImportReplace.Width = 230
    $btnImportReplace.Height = 32
    $grpImport.Controls.Add($btnImportReplace)

    $lblImportInfo = New-Object System.Windows.Forms.Label
    $lblImportInfo.Text = "Merge keeps existing entries and adds new usernames. Replace overwrites the current credential store."
    $lblImportInfo.Top = 35
    $lblImportInfo.Left = 260
    $lblImportInfo.Width = 360
    $lblImportInfo.Height = 60
    $lblImportInfo.ForeColor = [System.Drawing.Color]::DimGray
    $grpImport.Controls.Add($lblImportInfo)

    $btnOpenStore = New-Object System.Windows.Forms.Button
    $btnOpenStore.Text = "Open Data Folder"
    $btnOpenStore.Top = 320
    $btnOpenStore.Left = 15
    $btnOpenStore.Width = 160
    $btnOpenStore.Height = 32
    $btnOpenStore.Anchor = 'Left,Bottom'
    $tabBackup.Controls.Add($btnOpenStore)

    $lblSummary = New-Object System.Windows.Forms.Label
    $lblSummary.Text = "Ready"
    $lblSummary.Left = 15
    $lblSummary.Top = 492
    $lblSummary.Width = 560
    $lblSummary.Height = 22
    $lblSummary.Anchor = 'Left,Right,Bottom'
    $lblSummary.AutoEllipsis = $true
    $form.Controls.Add($lblSummary)

    $btnClose = New-Object System.Windows.Forms.Button
    $btnClose.Text = "Close"
    $btnClose.Top = 488
    $btnClose.Left = 590
    $btnClose.Width = 100
    $btnClose.Height = 30
    $btnClose.Anchor = 'Right,Bottom'
    $btnClose.Add_Click({ $form.Close() })
    $form.Controls.Add($btnClose)
    $form.CancelButton = $btnClose

    $toolTip.SetToolTip($btnAdd, "Add a new credential entry.")
    $toolTip.SetToolTip($btnUpdate, "Update the password for the selected username.")
    $toolTip.SetToolTip($btnUsage, "Inspect every configured share that uses the selected username.")
    $toolTip.SetToolTip($btnRemove, "Remove the selected credential.")
    $toolTip.SetToolTip($btnRemoveUnused, "Removes credentials that are not referenced by any configured share.")
    $toolTip.SetToolTip($btnImportReplace, "Use carefully. This replaces the entire credential store.")
    $toolTip.SetToolTip($btnOpenStore, "Opens the Share Manager data folder.")

    Add-CtrlASupport -TextBox $txtSearch

    function Get-CredentialUsageMap {
        $usage = @{}
        $shares = @(Get-ShareConfiguration)
        foreach ($share in $shares) {
            if (-not $share) { continue }
            $username = if ($share.PSObject.Properties['Username']) { [string]$share.Username } else { "" }
            if ([string]::IsNullOrWhiteSpace($username)) { continue }
            $usernameKey = $username.ToLowerInvariant()
            if (-not $usage.ContainsKey($usernameKey)) { $usage[$usernameKey] = 0 }
            $usage[$usernameKey] = [int]$usage[$usernameKey] + 1
        }
        return $usage
    }

    function Get-SharesForCredential {
        param([string]$Username)

        if ([string]::IsNullOrWhiteSpace($Username)) {
            return @()
        }

        return @(
            Get-ShareConfiguration |
            Where-Object { $_.Username -and $_.Username -ieq $Username } |
            Sort-Object Name
        )
    }

    function Update-CredentialActionState {
        $hasSelection = $listView.SelectedItems.Count -gt 0
        $btnUpdate.Enabled = $hasSelection
        $btnUsage.Enabled = $hasSelection
        $btnRemove.Enabled = $hasSelection
    }

    function Update-CredentialSelectionSummary {
        if ($listView.SelectedItems.Count -eq 0) {
            $lblCredHint.Text = "Tip: Select a credential to inspect exactly which shares use it."
            return
        }

        $selectedUsername = [string]$listView.SelectedItems[0].Tag
        if ([string]::IsNullOrWhiteSpace($selectedUsername)) {
            $lblCredHint.Text = "Tip: Select a credential to inspect exactly which shares use it."
            return
        }

        $sharesUsing = @(Get-SharesForCredential -Username $selectedUsername)
        if ($sharesUsing.Count -eq 0) {
            $lblCredHint.Text = "Selected '$selectedUsername' is not used by any configured share."
            return
        }

        $names = @($sharesUsing | ForEach-Object { if ($_.Name) { $_.Name } else { "(unnamed share)" } })
        $previewCount = [Math]::Min($names.Count, 3)
        $previewNames = @($names | Select-Object -First $previewCount)
        $summary = "Used by $($sharesUsing.Count) share(s): " + ($previewNames -join ", ")
        if ($names.Count -gt $previewCount) {
            $summary += ", ..."
        }
        $lblCredHint.Text = $summary
    }

    function Update-CredentialList {
        $listView.BeginUpdate()
        $listView.Items.Clear()

        $store = Import-CredentialStore
        $entries = @()
        if ($store -and $store.Entries) {
            $entries = @($store.Entries)
        }

        $usageMap = Get-CredentialUsageMap
        $searchText = $txtSearch.Text.Trim()

        if (-not [string]::IsNullOrWhiteSpace($searchText)) {
            $entries = @($entries | Where-Object {
                $_.Username -and $_.Username -like "*$searchText*"
            })
        }

        $entries = @($entries | Sort-Object Username)

        foreach ($entry in $entries) {
            $username = [string]$entry.Username
            if ([string]::IsNullOrWhiteSpace($username)) { continue }

            $encryptionType = if ($entry.PSObject.Properties['EncryptionType'] -and $entry.EncryptionType) {
                [string]$entry.EncryptionType
            } else {
                "DPAPI"
            }

            $shareCount = 0
            $usernameKey = $username.ToLowerInvariant()
            if ($usageMap.ContainsKey($usernameKey)) {
                $shareCount = [int]$usageMap[$usernameKey]
            }

            $item = New-Object System.Windows.Forms.ListViewItem($username)
            [void]$item.SubItems.Add($encryptionType)
            [void]$item.SubItems.Add($shareCount.ToString())
            $item.Tag = $username

            if ($shareCount -eq 0) {
                $item.ForeColor = [System.Drawing.Color]::DimGray
            }

            [void]$listView.Items.Add($item)
        }

        $listView.EndUpdate()

        $totalStored = if ($store -and $store.Entries) {
            @($store.Entries | Where-Object { $_.Username -and $_.Username.Trim().Length -gt 0 }).Count
        } else {
            0
        }
        $filtered = $listView.Items.Count
        $assignedUsernames = @($usageMap.Keys).Count
        $unused = @($store.Entries | Where-Object { $_.Username -and $_.Username.Trim().Length -gt 0 -and -not $usageMap.ContainsKey(([string]$_.Username).ToLowerInvariant()) }).Count
        $btnRemoveUnused.Enabled = $unused -gt 0
        $btnExportCreds.Enabled = $totalStored -gt 0
        $lblSummary.Text = "Showing $filtered of $totalStored credentials | Usernames referenced by shares: $assignedUsernames"

        Update-CredentialActionState
        Update-CredentialSelectionSummary
    }

    function Show-CredentialUsageDialog {
        param([string]$Username)

        if ([string]::IsNullOrWhiteSpace($Username)) { return }

        $sharesUsing = @(Get-SharesForCredential -Username $Username)

        $usageForm = New-Object System.Windows.Forms.Form
        $usageForm.Text = "Credential Usage - $Username"
        $usageForm.Width = 700
        $usageForm.Height = 420
        $usageForm.StartPosition = "CenterParent"
        $usageForm.FormBorderStyle = "Sizable"
        $usageForm.MinimumSize = New-Object System.Drawing.Size(700, 420)

        $lblUsageInfo = New-Object System.Windows.Forms.Label
        $lblUsageInfo.Left = 12
        $lblUsageInfo.Top = 12
        $lblUsageInfo.Width = 660
        $lblUsageInfo.Height = 18
        $lblUsageInfo.Anchor = 'Top,Left,Right'
        $lblUsageInfo.Text = "Username '$Username' is referenced by $($sharesUsing.Count) configured share(s)."
        $usageForm.Controls.Add($lblUsageInfo)

        $usageList = New-Object System.Windows.Forms.ListView
        $usageList.View = 'Details'
        $usageList.FullRowSelect = $true
        $usageList.GridLines = $true
        $usageList.Top = 38
        $usageList.Left = 12
        $usageList.Width = 660
        $usageList.Height = 300
        $usageList.Anchor = 'Top,Left,Right,Bottom'
        [void]$usageList.Columns.Add("Share Name", 170)
        [void]$usageList.Columns.Add("Drive", 70)
        [void]$usageList.Columns.Add("Path", 310)
        [void]$usageList.Columns.Add("Enabled", 80)

        foreach ($share in $sharesUsing) {
            $shareName = if ($share.Name) { [string]$share.Name } else { "(unnamed share)" }
            $drive = if ($share.DriveLetter) { "$($share.DriveLetter):" } else { "-" }
            $path = if ($share.SharePath) { [string]$share.SharePath } else { "-" }
            $enabled = if ($share.Enabled) { "Yes" } else { "No" }

            $row = New-Object System.Windows.Forms.ListViewItem($shareName)
            [void]$row.SubItems.Add($drive)
            [void]$row.SubItems.Add($path)
            [void]$row.SubItems.Add($enabled)
            [void]$usageList.Items.Add($row)
        }

        $usageForm.Controls.Add($usageList)

        $btnUsageClose = New-Object System.Windows.Forms.Button
        $btnUsageClose.Text = "Close"
        $btnUsageClose.Top = 348
        $btnUsageClose.Left = 572
        $btnUsageClose.Width = 100
        $btnUsageClose.Height = 30
        $btnUsageClose.Anchor = 'Bottom,Right'
        $btnUsageClose.Add_Click({ $usageForm.Close() })
        $usageForm.Controls.Add($btnUsageClose)
        $usageForm.CancelButton = $btnUsageClose

        Enable-GuiFormScaling -Form $usageForm
        [void]$usageForm.ShowDialog($form)
    }

    function Invoke-CredentialCapture {
        param([string]$DefaultUsername = "")

        $cred = Show-CredentialForm -Username $DefaultUsername -Message 'Save credentials' -ShowUsernameDropdown
        if (-not $cred -or [string]::IsNullOrWhiteSpace($cred.UserName)) { return }
        $username = $cred.UserName

        Save-Credential -Credential $cred
        Update-CredentialList
        (Show-GuiMessage -Message ("Credential saved for '$username'.") -Title ("Credential Center") -Buttons 'OK' -Icon 'Information')
    }

    function Invoke-CredentialImport {
        param([bool]$MergeMode)

        $ofd = New-Object System.Windows.Forms.OpenFileDialog
        $ofd.Title = "Select Credentials Backup File"
        $ofd.Filter = "JSON Files (*.json)|*.json|All Files (*.*)|*.*"
        $ofd.InitialDirectory = $baseFolder
        if ($ofd.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { return }

        if (-not $MergeMode) {
            $replaceResult = (Show-GuiMessage -Message ("Replace all stored credentials with this file?`n`nThis action cannot be undone.") -Title ("Confirm Replace") -Buttons 'YesNo' -Icon 'Warning')
            if ($replaceResult -ne [System.Windows.Forms.DialogResult]::Yes) { return }
        }

        Import-Credentials -ImportPath $ofd.FileName -Merge:$MergeMode
        Update-CredentialList
    }

    # List context menu for quick actions
    $listMenu = New-Object System.Windows.Forms.ContextMenuStrip
    $miListAdd = New-Object System.Windows.Forms.ToolStripMenuItem
    $miListAdd.Text = "Add Credential..."
    $miListAdd.Add_Click({ Invoke-CredentialCapture })
    $listMenu.Items.Add($miListAdd) | Out-Null

    $miListUpdate = New-Object System.Windows.Forms.ToolStripMenuItem
    $miListUpdate.Text = "Update Selected..."
    $miListUpdate.Add_Click({
        if ($listView.SelectedItems.Count -eq 0) { return }
        $username = [string]$listView.SelectedItems[0].Tag
        if ([string]::IsNullOrWhiteSpace($username)) { return }
        Invoke-CredentialCapture -DefaultUsername $username
    })
    $listMenu.Items.Add($miListUpdate) | Out-Null

    $miListUsage = New-Object System.Windows.Forms.ToolStripMenuItem
    $miListUsage.Text = "Inspect Usage..."
    $miListUsage.Add_Click({
        if ($listView.SelectedItems.Count -eq 0) { return }
        $username = [string]$listView.SelectedItems[0].Tag
        if ([string]::IsNullOrWhiteSpace($username)) { return }
        Show-CredentialUsageDialog -Username $username
    })
    $listMenu.Items.Add($miListUsage) | Out-Null

    $miListRemove = New-Object System.Windows.Forms.ToolStripMenuItem
    $miListRemove.Text = "Remove Selected"
    $miListRemove.Add_Click({
        if ($listView.SelectedItems.Count -eq 0) { return }
        $btnRemove.PerformClick()
    })
    $listMenu.Items.Add($miListRemove) | Out-Null

    $listView.ContextMenuStrip = $listMenu

    $btnAdd.Add_Click({ Invoke-CredentialCapture })

    $btnUsage.Add_Click({
        if ($listView.SelectedItems.Count -eq 0) {
            [void](Show-GuiMessage -Message ("Select a credential first.") -Title ("No Selection") -Buttons 'OK' -Icon 'Warning')
            return
        }

        $username = [string]$listView.SelectedItems[0].Tag
        if ([string]::IsNullOrWhiteSpace($username)) {
            [void](Show-GuiMessage -Message ("Unable to resolve selected username.") -Title ("Error") -Buttons 'OK' -Icon 'Error')
            return
        }

        Show-CredentialUsageDialog -Username $username
    })

    $btnUpdate.Add_Click({
        if ($listView.SelectedItems.Count -eq 0) {
            [void](Show-GuiMessage -Message ("Select a credential first.") -Title ("No Selection") -Buttons 'OK' -Icon 'Warning')
            return
        }

        $username = [string]$listView.SelectedItems[0].Tag
        if ([string]::IsNullOrWhiteSpace($username)) {
            [void](Show-GuiMessage -Message ("Unable to resolve selected username.") -Title ("Error") -Buttons 'OK' -Icon 'Error')
            return
        }

        Invoke-CredentialCapture -DefaultUsername $username
    })

    $btnRemove.Add_Click({
        if ($listView.SelectedItems.Count -eq 0) {
            [void](Show-GuiMessage -Message ("Select a credential first.") -Title ("No Selection") -Buttons 'OK' -Icon 'Warning')
            return
        }

        $item = $listView.SelectedItems[0]
        $username = [string]$item.Tag
        if ([string]::IsNullOrWhiteSpace($username)) {
            [void](Show-GuiMessage -Message ("Unable to resolve selected username.") -Title ("Error") -Buttons 'OK' -Icon 'Error')
            return
        }

        $sharesUsing = 0
        if ($item.SubItems.Count -ge 3) {
            [void][int]::TryParse($item.SubItems[2].Text, [ref]$sharesUsing)
        }

        $usageNote = ""
        if ($sharesUsing -gt 0) {
            $usageNote = "`n`nThis username is still referenced by $sharesUsing configured share(s)."
        }

        $confirm = (Show-GuiMessage -Message ("Remove credential for '$username'?$usageNote") -Title ("Confirm Remove") -Buttons 'YesNo' -Icon 'Question')

        if ($confirm -eq [System.Windows.Forms.DialogResult]::Yes) {
            [void](Remove-Credential -Username $username)
            Update-CredentialList
            [void](Show-GuiMessage -Message ("Credential removed for '$username'.") -Title ("Credential Center") -Buttons 'OK' -Icon 'Information')
        }
    })

    $btnRemoveUnused.Add_Click({
        $store = Import-CredentialStore
        $entries = @()
        if ($store -and $store.Entries) {
            $entries = @($store.Entries)
        }

        if ($entries.Count -eq 0) {
            [void](Show-GuiMessage -Message ("No credentials are currently stored.") -Title ("Credential Center") -Buttons 'OK' -Icon 'Information')
            return
        }

        $usageMap = Get-CredentialUsageMap
        $unusedUsernames = @(
            $entries |
            Where-Object {
                $candidate = if ($_.PSObject.Properties['Username']) { [string]$_.Username } else { "" }
                $candidate -and -not $usageMap.ContainsKey($candidate.ToLowerInvariant())
            } |
            Select-Object -ExpandProperty Username -Unique
        )

        if ($unusedUsernames.Count -eq 0) {
            [void](Show-GuiMessage -Message ("No unused credentials found.") -Title ("Credential Center") -Buttons 'OK' -Icon 'Information')
            return
        }

        $confirm = (Show-GuiMessage -Message ("Remove $($unusedUsernames.Count) unused credential(s)?`n`nOnly credentials not referenced by any configured share will be removed.") -Title ("Remove Unused Credentials") -Buttons 'YesNo' -Icon 'Question')

        if ($confirm -ne [System.Windows.Forms.DialogResult]::Yes) { return }

        foreach ($unused in $unusedUsernames) {
            if (-not [string]::IsNullOrWhiteSpace($unused)) {
                [void](Remove-Credential -Username $unused)
            }
        }

        Update-CredentialList
        (Show-GuiMessage -Message ("Removed $($unusedUsernames.Count) unused credential(s).") -Title ("Credential Center") -Buttons 'OK' -Icon 'Information')
    })

    $btnRefreshCreds.Add_Click({ Update-CredentialList })
    $txtSearch.Add_TextChanged({ Update-CredentialList })
    $listView.Add_SelectedIndexChanged({
        Update-CredentialActionState
        Update-CredentialSelectionSummary
    })
    $listView.Add_DoubleClick({
        if ($listView.SelectedItems.Count -gt 0) {
            $btnUpdate.PerformClick()
        }
    })

    $btnExportCreds.Add_Click({ Export-Credentials })
    $btnImportMerge.Add_Click({ Invoke-CredentialImport -MergeMode $true })
    $btnImportReplace.Add_Click({ Invoke-CredentialImport -MergeMode $false })
    $btnOpenStore.Add_Click({
        try {
            if (-not (Test-Path $baseFolder)) {
                New-Item -Path $baseFolder -ItemType Directory -Force | Out-Null
            }
            Invoke-Item -Path $baseFolder
        }
        catch {
            [void](Show-GuiMessage -Message ("Failed to open folder:`n$_") -Title ("Credential Center") -Buttons 'OK' -Icon 'Error')
        }
    })

    if ($StartPage -eq 'Backup') {
        $tabs.SelectedTab = $tabBackup
    } else {
        $tabs.SelectedTab = $tabCredentials
    }

    Update-CredentialList
    Enable-GuiFormScaling -Form $form
    [void]$form.ShowDialog()
}

function Show-BackupDialog {
    if ($script:GuiFlavor -eq 'Fluent') {
        [void](Show-FluentBackupDialog)
        return
    }
    $form = New-Object System.Windows.Forms.Form
    $form.Text = "Backup & Restore"
    $form.Width = 450
    $form.Height = 330
    $form.StartPosition = "CenterParent"
    $form.FormBorderStyle = "FixedDialog"
    $form.MaximizeBox = $false
    
    $y = 30
    
    # Export button
    $btnExport = New-Object System.Windows.Forms.Button
    $btnExport.Text = "Export Configuration"
    $btnExport.Top = $y
    $btnExport.Left = 30
    $btnExport.Width = 370
    $btnExport.Height = 45
    $btnExport.Add_Click({
        $dialog = New-Object System.Windows.Forms.SaveFileDialog
        $dialog.Filter = "JSON files (*.json)|*.json|All files (*.*)|*.*"
        $dialog.DefaultExt = "json"
        $dialog.FileName = "ShareManager_Backup_$(Get-Date -Format 'yyyyMMdd_HHmmss').json"
        
        if ($dialog.ShowDialog() -eq 'OK') {
            if (Export-ShareConfiguration -ExportPath $dialog.FileName) {
                [void](Show-GuiMessage -Message ("Configuration exported successfully!`n`nLocation: $($dialog.FileName)") -Title ("Export Successful") -Buttons 'OK' -Icon 'Information')
            }
        }
    })
    $form.Controls.Add($btnExport)
    
    $y += 55
    
    # Import & Replace button
    $btnReplace = New-Object System.Windows.Forms.Button
    $btnReplace.Text = "Import && Replace (Overwrite current)"
    $btnReplace.Top = $y
    $btnReplace.Left = 30
    $btnReplace.Width = 370
    $btnReplace.Height = 45
    $btnReplace.Add_Click({
        $result = (Show-GuiMessage -Message ("WARNING: This will DELETE all current shares and replace with the imported configuration.`n`nContinue?") -Title ("Confirm Replace") -Buttons 'YesNo' -Icon 'Warning')
        
        if ($result -eq 'Yes') {
            $dialog = New-Object System.Windows.Forms.OpenFileDialog
            $dialog.Filter = "JSON files (*.json)|*.json|All files (*.*)|*.*"
            
            if ($dialog.ShowDialog() -eq 'OK') {
                $importResult = Import-ShareConfiguration -ImportPath $dialog.FileName -Merge $false
                if ($importResult.Success) {
                    Clear-ConfigCache
                    Update-ShareList  # Refresh GUI immediately
                    [void](Show-GuiMessage -Message ("Configuration replaced successfully!`n`nImported: $($importResult.Added) share(s)") -Title ("Replace Successful") -Buttons 'OK' -Icon 'Information')
                    $form.DialogResult = 'OK'
                    $form.Close()
                }
            }
        }
    })
    $form.Controls.Add($btnReplace)
    
    $y += 55
    
    # Import & Merge button
    $btnMerge = New-Object System.Windows.Forms.Button
    $btnMerge.Text = "Import && Merge (Add to current)"
    $btnMerge.Top = $y
    $btnMerge.Left = 30
    $btnMerge.Width = 370
    $btnMerge.Height = 45
    $btnMerge.Add_Click({
        $dialog = New-Object System.Windows.Forms.OpenFileDialog
        $dialog.Filter = "JSON files (*.json)|*.json|All files (*.*)|*.*"
        
        if ($dialog.ShowDialog() -eq 'OK') {
            $importResult = Import-ShareConfiguration -ImportPath $dialog.FileName -Merge $true
            if ($importResult.Success) {
                Clear-ConfigCache
                Update-ShareList  # Refresh GUI immediately
                $msg = "Configuration merged successfully!`n`nAdded: $($importResult.Added) share(s)"
                if ($importResult.Skipped -gt 0) {
                    $msg += "`nUpdated: $($importResult.Skipped) existing share(s)"
                }
                [void](Show-GuiMessage -Message ($msg) -Title ("Merge Successful") -Buttons 'OK' -Icon 'Information')
                $form.DialogResult = 'OK'
                $form.Close()
            }
        }
    })
    $form.Controls.Add($btnMerge)
    
    $y += 60
    
    # Close button
    $btnClose = New-Object System.Windows.Forms.Button
    $btnClose.Text = "Close"
    $btnClose.Top = $y
    $btnClose.Left = 165
    $btnClose.Width = 100
    $btnClose.Add_Click({ $form.Close() })
    $form.Controls.Add($btnClose)
    
    Enable-GuiFormScaling -Form $form
    [void]$form.ShowDialog()
}

function Show-PreferencesDialog {
    $config = Get-CachedConfig
    if (-not $config.Preferences) {
        $config.Preferences = [PSCustomObject]@{
            UnmapOldMapping = $false
            PreferredMode = "Prompt"
            PersistentMapping = $false
            Theme = "Classic"
            SyncShareNameToDriveLabel = $true
            UncProbeTimeoutSeconds = 3
            NetUseTimeoutSeconds = 15
        }
    }
    
    $oldTheme = Get-PreferenceValue -Name "Theme" -Default "Classic"
    $oldFluentStyle = Get-PreferenceValue -Name 'FluentStyle' -Default $true -AsBoolean
    $oldPersistent = Get-PreferenceValue -Name "PersistentMapping" -Default $false -AsBoolean
    $newPrefs = Show-PreferencesForm -CurrentPrefs $config.Preferences -IsInitial $false
    if ($newPrefs) {
        # Merge fields into existing preferences to preserve unknowns
        foreach ($p in $newPrefs.PSObject.Properties) {
            if ($config.Preferences.PSObject.Properties[$p.Name]) {
                $config.Preferences.($p.Name) = $p.Value
            } else {
                $config.Preferences | Add-Member -MemberType NoteProperty -Name $p.Name -Value $p.Value
            }
        }
        # Turning the Windows 11 style on again asks again for PowerShell 7 when it is missing.
        if ($newPrefs.PSObject.Properties['FluentStyle'] -and [bool]$newPrefs.FluentStyle -and -not $oldFluentStyle) {
            $config.Preferences | Add-Member -MemberType NoteProperty -Name 'PowerShell7Prompt' -Value 'Ask' -Force
        }
        Save-AllShares -Config $config | Out-Null
        
        # Immediately update logon script if persistent mapping changed
        $newPersistent = $config.Preferences.PersistentMapping
        if ($newPersistent -and -not $oldPersistent) {
            # Enabling persistent mapping - install logon script
            Install-LogonScript -Silent
            [void](Show-GuiMessage -Message ("Persistent mapping enabled.`n`nLogon script has been installed. Shares will automatically reconnect at next logon.") -Title ("Persistent Mapping") -Buttons 'OK' -Icon 'Information')
        } elseif (-not $newPersistent -and $oldPersistent) {
            # Disabling persistent mapping - remove logon script
            Remove-LogonScript -Silent
            [void](Show-GuiMessage -Message ("Persistent mapping disabled.`n`nLogon script has been removed. Shares will not reconnect automatically at logon.") -Title ("Persistent Mapping") -Buttons 'OK' -Icon 'Information')
        }
        
        $themeChanged = ($newPrefs.PSObject.Properties['Theme'] -and $newPrefs.Theme -ne $oldTheme) -or
            ($newPrefs.PSObject.Properties['FluentStyle'] -and [bool]$newPrefs.FluentStyle -ne $oldFluentStyle)
        $hostReady = $script:PowerShell7InstalledThisSession -and $newPrefs.Theme -eq 'Modern' -and $script:GuiFlavor -ne 'Fluent'
        if ($themeChanged -or $hostReady) {
            $restart = (Show-GuiMessage -Message ("Preferences saved. Theme changes apply on next launch. Restart now?") -Title ("Restart required") -Buttons 'YesNo' -Icon 'Question')
            if ($restart -eq 'Yes') {
                try {
                    Restart-ShareManagerGui
                } catch {
                    [void](Show-GuiMessage -Message ("Please relaunch Share Manager to apply theme.") -Title ("Info") -Icon None)
                }
            } else {
                [void](Show-GuiMessage -Message ("Preferences saved. Theme will apply on next launch.") -Title ("Info") -Icon None)
            }
        } else {
            [void](Show-GuiMessage -Message ("Preferences saved.") -Title ("Success") -Icon None)
        }
    }
}

#endregion

#region Shared GUI Actions (used by the WinForms and Fluent interfaces)

# Each action reports progress through -OnStatus { param([string]$Message, [int]$DurationMs) }.
# A duration of 0 keeps the message until the next one.
#
# Network work (net use, connection checks) runs on a background runner: a runspace with this
# script loaded as a library. The GUI thread keeps processing input and painting while it waits,
# and prompts stay on the GUI thread. Without a runner (tests, CLI) the same work runs inline.

function New-GuiRunnerInstance {
    <# .SYNOPSIS
        A runspace that starts loading this script's functions. Returns at once; Invoke-GuiRunner
        waits for the loader the first time it uses the runner. Throws when no runspace can be made.
    #>
    $sessionState = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    try { $sessionState.ExecutionPolicy = [Microsoft.PowerShell.ExecutionPolicy]::Bypass } catch { $null = $_ }
    $runspace = [runspacefactory]::CreateRunspace($sessionState)
    $runspace.Open()
    $loader = [PowerShell]::Create()
    $loader.Runspace = $runspace
    [void]$loader.AddScript('param($Path) $ShareManagerLibraryMode = $true; . $Path').AddArgument($script:ApplicationPath)
    return @{ Runspace = $runspace; Loader = $loader; Pending = $loader.BeginInvoke(); Ready = $false; InUse = $false; Stopped = $false }
}

function Start-GuiRunner {
    <# .SYNOPSIS
        Starts loading the background runner. Returns at once; the first Invoke-GuiRunner waits for it.
    #>
    if ($script:GuiRunnerMode -eq 'Inline' -or $script:GuiRunner) { return }
    if (-not $script:ApplicationPath -or -not (Test-Path -LiteralPath $script:ApplicationPath)) { return }
    try {
        $script:GuiRunner = New-GuiRunnerInstance
    } catch {
        Write-ActionLog -Message "Background runner unavailable; GUI work runs inline: $_" -Level WARN -Category 'GUI'
        $script:GuiRunner = $null
    }
}

function Close-GuiRunnerInstance {
    <# .SYNOPSIS
        Disposes one runner, and takes a spare out of the spares.
    #>
    param($Runner)
    if (-not $Runner) { return }
    $Runner.Stopped = $true
    if ($script:GuiRunnerSpares) { $script:GuiRunnerSpares = [object[]]@($script:GuiRunnerSpares | Where-Object { $_ -ne $Runner }) }
    try {
        if ($Runner.Loader) { $Runner.Loader.Dispose() }
        $Runner.Runspace.Dispose()
    } catch {
        Write-ActionLog -Message "Background runner cleanup failed: $_" -Level DEBUG -Category 'GUI'
    }
}

function Get-GuiFreeRunner {
    <# .SYNOPSIS
        The runner for new work: the main one, or a spare when the main one is busy. $null when none
        can be made; the work then runs inline.
    #>
    $runner = $script:GuiRunner
    if (-not $runner -or -not $runner.InUse) { return $runner }
    # Every request comes from the window's thread, so a runner in use belongs to an outer request
    # that can only finish after this one returns: waiting for it would never end.
    foreach ($spare in @($script:GuiRunnerSpares)) { if ($spare -and -not $spare.InUse -and -not $spare.Stopped) { return $spare } }
    try {
        $spare = New-GuiRunnerInstance
        $script:GuiRunnerSpares = [object[]]@(@($script:GuiRunnerSpares | Where-Object { $_ }) + $spare)
        Write-ActionLog -Message 'Background runner busy; another one is loaded' -Level DEBUG -Category 'GUI'
        return $spare
    } catch {
        Write-ActionLog -Message "No spare background runner: $_" -Level DEBUG -Category 'GUI'
        return $null
    }
}

function Stop-GuiRunner {
    foreach ($spare in @($script:GuiRunnerSpares)) { Close-GuiRunnerInstance -Runner $spare }
    $script:GuiRunnerSpares = $null
    $runner = $script:GuiRunner
    $script:GuiRunner = $null
    Close-GuiRunnerInstance -Runner $runner
}

function Wait-GuiRunnerReady {
    <# .SYNOPSIS
        Waits until a runner has loaded the script. Returns $false when it cannot be used.
    #>
    param([Parameter(Mandatory = $true)]$Runner)
    if (-not $Runner.Ready) {
        Wait-GuiAsyncResult -AsyncResult $Runner.Pending
        # Another request that waited on the same load may have finished or stopped it meanwhile.
        if (-not $Runner.Ready -and -not $Runner.Stopped) {
            try {
                [void]$Runner.Loader.EndInvoke($Runner.Pending)
                if ($Runner.Loader.HadErrors -and $Runner.Loader.Streams.Error.Count) { throw $Runner.Loader.Streams.Error[0] }
                $Runner.Ready = $true
                $Runner.Loader.Dispose()
                $Runner.Loader = $null
                Write-ActionLog -Message 'Background runner ready' -Level DEBUG -Category 'GUI'
            } catch {
                Write-ActionLog -Message "Background runner failed to load; GUI work runs inline: $_" -Level WARN -Category 'GUI'
                if ($Runner -eq $script:GuiRunner) { Stop-GuiRunner } else { Close-GuiRunnerInstance -Runner $Runner }
            }
        }
    }
    return ($Runner.Ready -and -not $Runner.Stopped)
}

function Wait-GuiAsyncResult {
    <# .SYNOPSIS
        Waits for background work while the GUI keeps handling input and painting.
    #>
    param([Parameter(Mandatory = $true)][System.IAsyncResult]$AsyncResult)
    if ($AsyncResult.IsCompleted) { return }
    if ($script:GuiFlavor -eq 'Fluent') {
        $frame = New-Object System.Windows.Threading.DispatcherFrame
        $poll = New-Object System.Windows.Threading.DispatcherTimer
        $poll.Interval = [TimeSpan]::FromMilliseconds(30)
        $poll.Add_Tick({ if ($AsyncResult.IsCompleted) { $poll.Stop(); $frame.Continue = $false } }.GetNewClosure())
        $poll.Start()
        try { [System.Windows.Threading.Dispatcher]::PushFrame($frame) } finally { $poll.Stop() }
    } else {
        while (-not $AsyncResult.AsyncWaitHandle.WaitOne(25)) { [System.Windows.Forms.Application]::DoEvents() }
    }
}

function Test-GuiBusy {
    return ([int]$script:GuiRunnerDepth -gt 0 -or [bool]$script:GuiBulkOperationInProgress)
}

function Update-GuiBusyState {
    if ($script:GuiBusyChanged) {
        try { & $script:GuiBusyChanged (Test-GuiBusy) } catch { Write-ActionLog -Message "Busy indicator failed: $_" -Level DEBUG -Category 'GUI' }
    }
}

function Invoke-GuiRunner {
    <# .SYNOPSIS
        Runs a script block on the background runner and returns its output. The script block only
        sees what it is given in -ArgumentList. Terminating errors propagate to the caller.
    #>
    param([Parameter(Mandatory = $true)][scriptblock]$ScriptBlock, [object[]]$ArgumentList = @())
    $runner = if ($script:GuiRunnerMode -eq 'Inline') { $null } else { Get-GuiFreeRunner }
    if (-not $runner) { return (& $ScriptBlock @ArgumentList) }

    $script:GuiRunnerDepth = [int]$script:GuiRunnerDepth + 1
    Update-GuiBusyState
    $worker = $null
    $claimed = $false
    try {
        # A runner runs one pipeline at a time. While this request waits for one to load, another
        # request can take it; then this one needs the next free runner.
        while ($true) {
            if (-not $runner -or -not (Wait-GuiRunnerReady -Runner $runner)) { return (& $ScriptBlock @ArgumentList) }
            if (-not $runner.InUse) { break }
            $runner = Get-GuiFreeRunner
        }
        $runner.InUse = $true
        $claimed = $true
        $worker = [PowerShell]::Create()
        $worker.Runspace = $runner.Runspace
        # The worker reports a terminating error through a variable; EndInvoke does not rethrow it.
        [void]$worker.AddScript({
            param([string]$Code, [object[]]$Arguments)
            $global:ShareManagerRunnerError = $null
            Clear-ConfigCache
            try { & ([scriptblock]::Create($Code)) @Arguments }
            catch { $global:ShareManagerRunnerError = $_ }
        }.ToString()).AddArgument($ScriptBlock.ToString()).AddArgument([object[]]$ArgumentList)
        $pending = $worker.BeginInvoke()
        Wait-GuiAsyncResult -AsyncResult $pending
        try { $output = $worker.EndInvoke($pending) }
        catch {
            $inner = $_.Exception
            while ($inner.InnerException -and $inner -is [System.Management.Automation.MethodInvocationException]) { $inner = $inner.InnerException }
            throw $inner
        }
        foreach ($record in $worker.Streams.Error) { Write-ActionLog -Message "Background task: $record" -Level DEBUG -Category 'GUI' }
        $failure = $runner.Runspace.SessionStateProxy.GetVariable('ShareManagerRunnerError')
        if ($failure) { throw $failure.Exception }
        Clear-ConfigCache
        foreach ($item in $output) { $item }
    }
    finally {
        if ($worker) { $worker.Dispose() }
        if ($claimed) { $runner.InUse = $false }
        $script:GuiRunnerDepth = [Math]::Max(0, [int]$script:GuiRunnerDepth - 1)
        Update-GuiBusyState
    }
}

function Test-GuiShareConnection {
    param([string]$DriveLetter)
    return [bool](Invoke-GuiRunner -ScriptBlock { param($Drive) Test-ShareConnection -DriveLetter $Drive } -ArgumentList @($DriveLetter))
}

function Get-GuiConnectionStates {
    <# .SYNOPSIS
        Checks several drive letters in one background call. Returns a hashtable of letter to bool.
    #>
    param([string[]]$DriveLetters)
    $letters = @($DriveLetters | Where-Object { $_ } | Select-Object -Unique)
    if ($letters.Count -eq 0) { return @{} }
    $states = Invoke-GuiRunner -ArgumentList @(, [string[]]$letters) -ScriptBlock {
        param([string[]]$Letters)
        $found = @{}
        foreach ($letter in $Letters) { $found[$letter] = [bool](Test-ShareConnection -DriveLetter $letter) }
        $found
    }
    $result = @{}
    foreach ($letter in $letters) { $result[$letter] = [bool]($states -and $states[$letter]) }
    return $result
}

function Connect-GuiNetworkShare {
    param([string]$SharePath, [string]$DriveLetter, [System.Management.Automation.PSCredential]$Credential)
    return (Invoke-GuiRunner -ArgumentList @($SharePath, $DriveLetter, $Credential) -ScriptBlock {
        param($Path, $Drive, [System.Management.Automation.PSCredential]$Cred)
        Connect-NetworkShare -SharePath $Path -DriveLetter $Drive -Credential $Cred -ReturnStatus -Silent
    })
}

function Disconnect-GuiNetworkShare {
    param([string]$DriveLetter)
    return (Invoke-GuiRunner -ArgumentList @($DriveLetter) -ScriptBlock {
        param($Drive)
        Disconnect-NetworkShare -DriveLetter $Drive -Silent -ReturnStatus
    })
}

function Invoke-GuiPump {
    <# .SYNOPSIS
        Lets the active GUI repaint during long synchronous work.
    #>
    try {
        if ($script:GuiFlavor -eq 'Fluent') {
            [System.Windows.Threading.Dispatcher]::CurrentDispatcher.Invoke([Action]{}, [System.Windows.Threading.DispatcherPriority]::Background)
        } else {
            [System.Windows.Forms.Application]::DoEvents()
        }
    } catch {
        Write-ActionLog -Message "GUI repaint failed: $_" -Level DEBUG -Category 'GUI' -OncePerSeconds 10
    }
}

function Get-GuiNetUseTimeout {
    $timeout = Get-PreferenceValue -Name "NetUseTimeoutSeconds" -Default 15 -AsInteger
    return [Math]::Min(120, [Math]::Max(5, $timeout))
}

function Get-GuiShareTarget {
    <# .SYNOPSIS
        Resolves a share for an action. Returns Share, Name and Enabled, or $null after reporting why.
    #>
    param([string]$ShareId, [scriptblock]$OnStatus)
    $share = if ($ShareId) { Get-ShareConfiguration -ShareId $ShareId } else { $null }
    if (-not $share) {
        & $OnStatus "Unable to resolve selected share." 3000
        return $null
    }
    return [PSCustomObject]@{
        Share = $share
        Name = if ($share.Name) { $share.Name } else { "(unnamed share)" }
        Enabled = if ($share.PSObject.Properties['Enabled']) { [bool]$share.Enabled } else { $true }
    }
}

function Get-GuiShareCredential {
    <# .SYNOPSIS
        Returns saved credentials for a share, or asks for them. Returns $null when none are provided.
    #>
    param($Share, [string]$Prompt)
    $cred = Get-CredentialForShare -Username $Share.Username
    if ($cred) { return $cred }
    $answer = Show-GuiMessage -Message $Prompt -Title "Share Manager v$version" -Buttons YesNo -Icon Question -YesText 'Enter credentials' -NoText 'Cancel'
    if ($answer -ne 'Yes') { return $null }
    return (Show-CredentialForm -Username $Share.Username)
}

function Invoke-GuiConnectShare {
    param([Parameter(Mandatory = $true)][string]$ShareId, [Parameter(Mandatory = $true)][scriptblock]$OnStatus)
    $target = Get-GuiShareTarget -ShareId $ShareId -OnStatus $OnStatus
    if (-not $target) { return }
    $share = $target.Share
    $shareName = $target.Name
    if (-not $target.Enabled) {
        & $OnStatus "Share is disabled: $shareName" 3200
        return
    }

    & $OnStatus "Checking connection state for: $shareName" 0
    Invoke-GuiPump
    if (Test-GuiShareConnection -DriveLetter $share.DriveLetter) {
        & $OnStatus "Already connected: $shareName" 2600
        return
    }

    & $OnStatus "Looking up credentials for: $shareName" 0
    Invoke-GuiPump
    $cred = Get-GuiShareCredential -Share $share `
        -Prompt "No saved credentials found for $($share.Username).`n`nWould you like to enter credentials now?"
    if (-not $cred) {
        & $OnStatus "No credentials entered for: $shareName" 3000
        return
    }

    $netUseTimeout = Get-GuiNetUseTimeout
    & $OnStatus "Mapping $shareName to $($share.DriveLetter): (timeout ${netUseTimeout}s)..." 0
    Invoke-GuiPump
    $result = Connect-GuiNetworkShare -SharePath $share.SharePath -DriveLetter $share.DriveLetter -Credential $cred
    if (-not $result.Success) {
        [void](Show-GuiMessage -Message "Connection failed: $($result.ErrorMessage)" -Title "Connection Error" -Icon Error)
        & $OnStatus "Connection failed: $shareName" 4200
    } else {
        & $OnStatus "Connected: $shareName" 3000
    }
}

function Get-GuiReconnectCandidates {
    <# .SYNOPSIS
        Enabled shares that were connected at the previous check and are disconnected now. Pure function.
    #>
    param([hashtable]$Previous, [hashtable]$Current, [object[]]$Shares = @())
    if (-not $Previous -or -not $Current) { return @() }
    return @($Shares | Where-Object {
        $letter = [string]$_.DriveLetter
        $_.Enabled -and $Previous[$letter] -eq $true -and $Current.ContainsKey($letter) -and $Current[$letter] -eq $false
    })
}

function Invoke-GuiReconnectDropped {
    <# .SYNOPSIS
        Quietly reconnects dropped shares on the background runner: no dialogs, only status text and
        the log. Updates Current for shares that come back. Returns Reconnected and Pending (drive
        letters to try again at the next check).
    #>
    param([hashtable]$Previous, [hashtable]$Current, [scriptblock]$OnStatus = { param($Message, $DurationMs) $null = $Message, $DurationMs })
    $candidates = @(Get-GuiReconnectCandidates -Previous $Previous -Current $Current -Shares @(Get-ShareConfiguration))
    $reconnected = New-Object System.Collections.Generic.List[string]
    $pending = New-Object System.Collections.Generic.List[string]
    foreach ($share in $candidates) {
        $letter = [string]$share.DriveLetter
        $cred = $null
        try { $cred = Get-CredentialForShare -Username $share.Username } catch { $cred = $null }
        if (-not $cred) {
            Write-ActionLog -Message "Reconnect dropped drives: no saved password, skipping $($share.Name)" -Level WARN -Category 'Connection' -Key "reconnect-nopassword-$letter" -OncePerSeconds 3600
            Write-ActionLog -Message "Reconnect dropped drives: no saved password for $($share.Username)" -Level DEBUG -Category 'Connection' -Key "reconnect-nopassword-user-$letter" -OncePerSeconds 3600
            continue
        }
        & $OnStatus "Reconnecting $($share.Name) ($letter`:)..." 0
        $result = Connect-GuiNetworkShare -SharePath $share.SharePath -DriveLetter $letter -Credential $cred
        if ($result -and $result.Success) {
            $Current[$letter] = $true
            $reconnected.Add([string]$share.Name)
            Write-ActionLog -Message "Reconnect dropped drives: reconnected $($share.Name) ($letter`:)" -Category 'Connection'
        } else {
            $pending.Add($letter)
            Write-ActionLog -Message "Reconnect dropped drives: $($share.Name) is still unavailable - $($result.ErrorMessage)" -Level WARN -Category 'Connection' -OncePerSeconds 900
        }
    }
    if ($reconnected.Count -gt 0) { & $OnStatus ("Reconnected: " + ($reconnected -join ', ')) 5000 }
    elseif ($pending.Count -gt 0) { & $OnStatus "A dropped drive is still unavailable. Share Manager will try again." 5000 }
    return [PSCustomObject]@{ Reconnected = $reconnected.Count; Pending = $pending.ToArray() }
}

function Invoke-GuiKeepConnectedCheck {
    <# .SYNOPSIS
        One "Reconnect dropped drives" pass. Refresh re-checks connections and returns the new states.
        Drives that could not be reconnected stay wanted for the next pass.
    #>
    param([hashtable]$Previous, [Parameter(Mandatory = $true)][scriptblock]$Refresh, [scriptblock]$OnStatus)
    $baseline = if ($Previous) { $Previous.Clone() } else { @{} }
    foreach ($letter in @($script:GuiKeepConnectedPending)) { if ($letter) { $baseline[$letter] = $true } }
    $current = & $Refresh
    if ($current -isnot [hashtable]) { return [PSCustomObject]@{ Reconnected = 0; Pending = @() } }
    $parameters = @{ Previous = $baseline; Current = $current }
    if ($OnStatus) { $parameters.OnStatus = $OnStatus }
    $result = Invoke-GuiReconnectDropped @parameters
    $script:GuiKeepConnectedPending = @($result.Pending)
    return $result
}

function Invoke-GuiDisconnectShare {
    param([Parameter(Mandatory = $true)][string]$ShareId, [Parameter(Mandatory = $true)][scriptblock]$OnStatus)
    $target = Get-GuiShareTarget -ShareId $ShareId -OnStatus $OnStatus
    if (-not $target) { return }
    $share = $target.Share
    $shareName = $target.Name
    if (-not $target.Enabled) {
        & $OnStatus "Share is disabled: $shareName" 3200
        return
    }

    & $OnStatus "Disconnecting $shareName from $($share.DriveLetter):..." 0
    Invoke-GuiPump
    $disconnectResult = Disconnect-GuiNetworkShare -DriveLetter $share.DriveLetter
    if ($disconnectResult.Success) {
        & $OnStatus "Disconnected: $shareName" 2800
    } elseif ($disconnectResult.ErrorType -eq "NotMapped") {
        & $OnStatus "Not connected: $shareName" 2600
    } else {
        $errorText = if ($disconnectResult.ErrorMessage) { $disconnectResult.ErrorMessage } else { "disconnect failed" }
        & $OnStatus "Disconnect failed: $shareName" 4200
        [void](Show-GuiMessage -Message "Disconnect failed: $errorText" -Title "Disconnect Error" -Icon Error)
    }
}

function Invoke-GuiToggleShareConnection {
    <# .SYNOPSIS
        Connects a disconnected share or disconnects a connected one (double-click behavior).
    #>
    param([Parameter(Mandatory = $true)][string]$ShareId, [Parameter(Mandatory = $true)][scriptblock]$OnStatus)
    $target = Get-GuiShareTarget -ShareId $ShareId -OnStatus $OnStatus
    if (-not $target) { return }
    if (-not $target.Enabled) {
        & $OnStatus "Share is disabled: $($target.Name)" 3200
        return
    }
    if (Test-GuiShareConnection -DriveLetter $target.Share.DriveLetter) {
        Invoke-GuiDisconnectShare -ShareId $ShareId -OnStatus $OnStatus
    } else {
        Invoke-GuiConnectShare -ShareId $ShareId -OnStatus $OnStatus
    }
}

function Format-GuiBulkSummary {
    param([string]$DoneLabel, [string[]]$Done, [string]$SkippedLabel, [string[]]$Skipped, [string[]]$Failed, [string[]]$Disabled)
    $summary = "${DoneLabel}: $(@($Done).Count)"
    if (@($Done).Count -gt 0) { $summary += "`n  " + ($Done -join ', ') }
    if (@($Skipped).Count -gt 0) { $summary += "`n`nSkipped: $(@($Skipped).Count) ($SkippedLabel)`n  " + ($Skipped -join ', ') }
    if (@($Disabled).Count -gt 0) { $summary += "`n`nSkipped: $(@($Disabled).Count) (disabled)`n  " + ($Disabled -join ', ') }
    if (@($Failed).Count -gt 0) { $summary += "`n`nFailed: $(@($Failed).Count)`n  " + ($Failed -join ', ') }
    return $summary
}

function Invoke-GuiConnectAllShares {
    <# .SYNOPSIS
        Connects every enabled share. -OnBusy { param([bool]$InProgress, [string]$Message) } locks the UI.
    #>
    param([Parameter(Mandatory = $true)][scriptblock]$OnStatus, [Parameter(Mandatory = $true)][scriptblock]$OnBusy)
    Invoke-GuiConnectShareList -Shares @(Get-ShareConfiguration | Where-Object { $_.Enabled }) -Label 'Connect All' -OnStatus $OnStatus -OnBusy $OnBusy
}

function Get-GuiSelectedShares {
    <# .SYNOPSIS
        The configured shares with these ids, in list order. Ids that no longer exist are left out.
    #>
    param([string[]]$ShareIds)
    $ids = @($ShareIds | Where-Object { $_ })
    return @(Get-ShareConfiguration | Where-Object { $ids -contains [string]$_.Id })
}

function Invoke-GuiConnectSelectedShares {
    <# .SYNOPSIS
        Connects the selected shares. One share works as Connect; for several, disabled ones are
        skipped and a summary follows, as with Connect All.
    #>
    param([string[]]$ShareIds, [Parameter(Mandatory = $true)][scriptblock]$OnStatus, [Parameter(Mandatory = $true)][scriptblock]$OnBusy)
    $shares = @(Get-GuiSelectedShares -ShareIds $ShareIds)
    if ($shares.Count -eq 0) { return }
    if ($shares.Count -eq 1) { Invoke-GuiConnectShare -ShareId ([string]$shares[0].Id) -OnStatus $OnStatus; return }
    Invoke-GuiConnectShareList -Shares @($shares | Where-Object { $_.Enabled }) -Disabled @($shares | Where-Object { -not $_.Enabled } | ForEach-Object { [string]$_.Name }) `
        -Label 'Connect selected' -OnStatus $OnStatus -OnBusy $OnBusy
}

function Invoke-GuiDisconnectSelectedShares {
    <# .SYNOPSIS
        Disconnects the selected shares. One share works as Disconnect; for several, a summary follows.
    #>
    param([string[]]$ShareIds, [Parameter(Mandatory = $true)][scriptblock]$OnStatus, [Parameter(Mandatory = $true)][scriptblock]$OnBusy)
    $shares = @(Get-GuiSelectedShares -ShareIds $ShareIds)
    if ($shares.Count -eq 0) { return }
    if ($shares.Count -eq 1) { Invoke-GuiDisconnectShare -ShareId ([string]$shares[0].Id) -OnStatus $OnStatus; return }
    Invoke-GuiDisconnectShareList -Shares @($shares | Where-Object { $_.Enabled }) -Disabled @($shares | Where-Object { -not $_.Enabled } | ForEach-Object { [string]$_.Name }) `
        -Label 'Disconnect selected' -OnStatus $OnStatus -OnBusy $OnBusy
}

function Invoke-GuiToggleSelectedConnections {
    <# .SYNOPSIS
        Enter on the share list: one share toggles; for several, connects them, or disconnects them
        when all enabled ones are connected already.
    #>
    param([string[]]$ShareIds, [Parameter(Mandatory = $true)][scriptblock]$OnStatus, [Parameter(Mandatory = $true)][scriptblock]$OnBusy)
    $shares = @(Get-GuiSelectedShares -ShareIds $ShareIds)
    if ($shares.Count -eq 0) { return }
    if ($shares.Count -eq 1) { Invoke-GuiToggleShareConnection -ShareId ([string]$shares[0].Id) -OnStatus $OnStatus; return }
    $enabled = @($shares | Where-Object { $_.Enabled })
    $allConnected = $enabled.Count -gt 0 -and @($enabled | Where-Object { -not (Test-GuiShareConnection -DriveLetter $_.DriveLetter) }).Count -eq 0
    if ($allConnected) { Invoke-GuiDisconnectSelectedShares -ShareIds $ShareIds -OnStatus $OnStatus -OnBusy $OnBusy }
    else { Invoke-GuiConnectSelectedShares -ShareIds $ShareIds -OnStatus $OnStatus -OnBusy $OnBusy }
}

function Invoke-GuiConnectShareList {
    <# .SYNOPSIS
        Connects the given shares one by one with progress in the status bar, then shows a summary.
        Label starts the status and log messages (Connect All, Connect selected).
    #>
    param([object[]]$Shares = @(), [string[]]$Disabled = @(), [string]$Label = 'Connect All',
        [Parameter(Mandatory = $true)][scriptblock]$OnStatus, [Parameter(Mandatory = $true)][scriptblock]$OnBusy)
    $shares = @($Shares | Where-Object { $_ })
    $connectedShares = @()
    $failedShares = @()
    $skippedShares = @()
    $shareCount = $shares.Count
    Write-ActionLog -Message "${Label}: Starting bulk connection ($shareCount enabled shares)" -Category 'Connection'
    $netUseTimeout = Get-GuiNetUseTimeout

    & $OnBusy $true "${Label}: preparing $shareCount share(s)..."
    try {
        $index = 0
        foreach ($share in $shares) {
            $index++
            $shareName = if ($share.Name) { $share.Name } else { "Unknown" }
            & $OnStatus "${Label} ($index/$shareCount): checking $shareName..." 0
            Invoke-GuiPump

            if (Test-GuiShareConnection -DriveLetter $share.DriveLetter) {
                Write-ActionLog -Message "${Label}: Skipping $shareName (already connected)" -Level DEBUG -Category 'Connection'
                $skippedShares += $shareName
                & $OnStatus "${Label} ($index/$shareCount): already connected: $shareName" 0
                Invoke-GuiPump
                continue
            }
            if (-not (Get-CredentialForShare -Username $share.Username)) {
                & $OnStatus "${Label} ($index/$shareCount): credentials needed for $shareName" 0
                Invoke-GuiPump
            }
            $cred = Get-GuiShareCredential -Share $share `
                -Prompt "No saved credentials found for $($share.Username) (Share: $shareName).`n`nWould you like to enter credentials now?"
            if (-not $cred) {
                Write-ActionLog -Message "${Label}: No credentials for $shareName" -Level WARN -Category 'Connection'
                Write-ActionLog -Message "${Label}: No credentials for $shareName (Username: $($share.Username))" -Level DEBUG -Category 'Connection'
                $failedShares += $shareName
                continue
            }
            try {
                & $OnStatus "${Label} ($index/$shareCount): mapping $shareName to $($share.DriveLetter): (timeout ${netUseTimeout}s)..." 0
                Invoke-GuiPump
                $connectResult = Connect-GuiNetworkShare -SharePath $share.SharePath -DriveLetter $share.DriveLetter -Credential $cred
                if ($connectResult.Success -or (Test-GuiShareConnection -DriveLetter $share.DriveLetter)) {
                    $connectedShares += $shareName
                    $config = Get-CachedConfig -Force
                    $shareObj = $config.Shares | Where-Object { $_.Id -eq $share.Id }
                    if ($shareObj) {
                        $shareObj.LastConnected = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
                        Save-AllShares -Config $config | Out-Null
                    }
                    & $OnStatus "${Label} ($index/$shareCount): connected $shareName" 0
                    Invoke-GuiPump
                    Write-ActionLog -Message "${Label}: Connected $shareName" -Category 'Connection'
                } else {
                    $failedShares += $shareName
                    $errorText = if ($connectResult.ErrorMessage) { $connectResult.ErrorMessage } else { "connection did not verify" }
                    & $OnStatus "${Label} ($index/$shareCount): failed $shareName - $errorText" 0
                    Invoke-GuiPump
                    Write-ActionLog -Message "${Label}: Connection failed for $shareName - $errorText" -Level WARN -Category 'Connection'
                }
            } catch {
                $failedShares += $shareName
                & $OnStatus "${Label} ($index/$shareCount): error on $shareName" 0
                Invoke-GuiPump
                Write-ActionLog -Message "${Label}: Exception for $shareName - $_" -Level ERROR -Category 'Connection'
            }
        }
    }
    finally {
        & $OnBusy $false $null
    }

    $success = $connectedShares.Count; $failed = $failedShares.Count; $skipped = $skippedShares.Count
    Write-ActionLog -Message "${Label}: Complete (success: $success, failed: $failed, skipped: $skipped)" -Category 'Connection'
    & $OnStatus "${Label}: $success connected, $failed failed, $skipped skipped" 5000
    if ($success + $failed + $skipped + @($Disabled).Count -gt 0) {
        $summary = Format-GuiBulkSummary -DoneLabel 'Connected' -Done $connectedShares -SkippedLabel 'already connected' -Skipped $skippedShares -Failed $failedShares -Disabled $Disabled
        $icon = if ($failed -gt 0) { 'Warning' } else { 'Information' }
        [void](Show-GuiMessage -Message $summary -Title $Label -Icon $icon)
    }
}

function Invoke-GuiDisconnectAllShares {
    param([Parameter(Mandatory = $true)][scriptblock]$OnStatus, [Parameter(Mandatory = $true)][scriptblock]$OnBusy)
    $answer = Show-GuiMessage -Message "Disconnect all connected shares?" -Title "Confirm" -Buttons YesNo -Icon Question -YesText 'Disconnect all' -NoText 'Cancel'
    if ($answer -ne 'Yes') { return }
    Invoke-GuiDisconnectShareList -Shares @(Get-ShareConfiguration) -Label 'Disconnect All' -OnStatus $OnStatus -OnBusy $OnBusy
}

function Invoke-GuiDisconnectShareList {
    <# .SYNOPSIS
        Disconnects the given shares one by one with progress in the status bar, then shows a summary.
    #>
    param([object[]]$Shares = @(), [string[]]$Disabled = @(), [string]$Label = 'Disconnect All',
        [Parameter(Mandatory = $true)][scriptblock]$OnStatus, [Parameter(Mandatory = $true)][scriptblock]$OnBusy)
    $shares = @($Shares | Where-Object { $_ })
    $disconnectedShares = @()
    $skippedShares = @()
    $failedShares = @()
    $shareCount = $shares.Count
    Write-ActionLog -Message "${Label}: Starting bulk disconnection ($shareCount total shares)" -Category 'Connection'

    & $OnBusy $true "${Label}: preparing $shareCount share(s)..."
    try {
        $index = 0
        foreach ($share in $shares) {
            $index++
            $shareName = if ($share.Name) { $share.Name } else { "Unknown" }
            & $OnStatus "${Label} ($index/$shareCount): disconnecting $shareName..." 0
            Invoke-GuiPump
            $disconnectResult = Disconnect-GuiNetworkShare -DriveLetter $share.DriveLetter
            if ($disconnectResult.Success) {
                $disconnectedShares += $shareName
                & $OnStatus "${Label} ($index/$shareCount): disconnected $shareName" 0
                Invoke-GuiPump
                Write-ActionLog -Message "${Label}: Disconnected $shareName" -Category 'Connection'
            } elseif ($disconnectResult.ErrorType -eq "NotMapped") {
                $skippedShares += $shareName
                & $OnStatus "${Label} ($index/$shareCount): not mapped: $shareName" 0
                Invoke-GuiPump
            } else {
                $failedShares += $shareName
                $errorText = if ($disconnectResult.ErrorMessage) { $disconnectResult.ErrorMessage } else { "disconnect failed" }
                & $OnStatus "${Label} ($index/$shareCount): failed $shareName - $errorText" 0
                Invoke-GuiPump
                Write-ActionLog -Message "${Label}: Failed $shareName - $errorText" -Level WARN -Category 'Connection'
            }
        }
    }
    finally {
        & $OnBusy $false $null
    }

    $disconnected = $disconnectedShares.Count; $skipped = $skippedShares.Count; $failed = $failedShares.Count
    Write-ActionLog -Message "${Label}: Complete (disconnected: $disconnected, skipped: $skipped, failed: $failed)" -Category 'Connection'
    & $OnStatus "${Label}: $disconnected disconnected, $skipped not mapped, $failed failed" 5000
    if ($disconnected + $skipped + $failed + @($Disabled).Count -gt 0) {
        $summary = Format-GuiBulkSummary -DoneLabel 'Disconnected' -Done $disconnectedShares -SkippedLabel 'not connected' -Skipped $skippedShares -Failed $failedShares -Disabled $Disabled
        $icon = if ($failed -gt 0) { 'Warning' } else { 'Information' }
        [void](Show-GuiMessage -Message $summary -Title $Label -Icon $icon)
    }
}

function Invoke-GuiToggleShareEnabled {
    param([Parameter(Mandatory = $true)][string]$ShareId)
    $config = Get-CachedConfig -Force
    $shareObj = $config.Shares | Where-Object { $_.Id -eq $ShareId }
    if (-not $shareObj) { return }
    $shareObj.Enabled = -not $shareObj.Enabled
    Save-AllShares -Config $config | Out-Null
}

function Set-GuiSharesEnabled {
    <# .SYNOPSIS
        Enables or disables several shares with one save. Returns the number changed.
    #>
    param([string[]]$ShareIds, [Parameter(Mandatory = $true)][bool]$Enabled)
    $ids = @($ShareIds | Where-Object { $_ })
    $config = Get-CachedConfig -Force
    $changed = 0
    foreach ($shareObj in @($config.Shares | Where-Object { $ids -contains [string]$_.Id })) {
        if ([bool]$shareObj.Enabled -ne $Enabled) { $shareObj.Enabled = $Enabled; $changed++ }
    }
    if ($changed -gt 0 -and -not (Save-AllShares -Config $config)) { return 0 }
    Write-ActionLog -Message "$(if ($Enabled) { 'Enabled' } else { 'Disabled' }) $changed share(s)" -Category 'Config'
    return $changed
}

function Set-GuiSharesFavorite {
    <# .SYNOPSIS
        Adds several shares to the favorites, or removes them. Returns the number changed.
    #>
    param([string[]]$ShareIds, [Parameter(Mandatory = $true)][bool]$IsFavorite)
    $changed = 0
    foreach ($share in @(Get-GuiSelectedShares -ShareIds $ShareIds)) {
        $current = if ($share.PSObject.Properties['IsFavorite']) { [bool]$share.IsFavorite } else { $false }
        if ($current -ne $IsFavorite) { [void](Set-ShareFavorite -ShareId ([string]$share.Id) -IsFavorite $IsFavorite); $changed++ }
    }
    return $changed
}

function Test-GuiCredentialSaved {
    <# .SYNOPSIS
        Whether there is at least one saved credential, so there is something to export.
    #>
    return @((Import-CredentialStore).Entries | Where-Object { $_ -and -not [string]::IsNullOrWhiteSpace([string]$_.Username) }).Count -gt 0
}

function Get-GuiCommandState {
    <# .SYNOPSIS
        Which commands of the main window can be used now, for its buttons and menus. Rows are all
        shares (Enabled, IsConnected and, while it is being checked, State = Checking), not only the
        ones the filters show, because Connect all and Disconnect all work on all of them. Pure.
    #>
    param([object[]]$Rows = @(), [bool]$Busy, [bool]$HasCredentials)
    $rows = @($Rows | Where-Object { $_ })
    # Until every state is known, Connect all and Disconnect all would only flicker.
    $settled = -not $Busy -and @($rows | Where-Object { $_.State -eq 'Checking' }).Count -eq 0
    return [PSCustomObject]@{
        # Everything that waits until running work is done: add, refresh, credentials, preferences...
        Change = -not $Busy
        ConnectAll = $settled -and @($rows | Where-Object { $_.Enabled -and -not $_.IsConnected }).Count -gt 0
        DisconnectAll = $settled -and @($rows | Where-Object { $_.IsConnected }).Count -gt 0
        ExportCredentials = -not $Busy -and $HasCredentials
    }
}

function Get-GuiSelectionActions {
    <# .SYNOPSIS
        What the share menu offers for a selection of rows (Id, Enabled, IsConnected, IsFavorite):
        whether Connect and Disconnect apply, and whether Enable and Favorite add or remove. Pure.
    #>
    param([object[]]$Rows = @())
    $rows = @($Rows | Where-Object { $_ })
    $enabled = @($rows | Where-Object { $_.Enabled })
    return [PSCustomObject]@{
        Count = $rows.Count
        CanConnect = @($enabled | Where-Object { -not $_.IsConnected }).Count -gt 0
        CanDisconnect = @($enabled | Where-Object { $_.IsConnected }).Count -gt 0
        # One connected drive at a time, so a large selection does not open a pile of windows.
        CanOpen = $rows.Count -eq 1 -and [bool]$rows[0].IsConnected
        # Disable when every selected share is enabled, otherwise enable the rest.
        Enable = $rows.Count -gt 0 -and $enabled.Count -lt $rows.Count
        # Remove from favorites when every selected share is one, otherwise add the rest.
        Favorite = @($rows | Where-Object { -not $_.IsFavorite }).Count -gt 0
    }
}

function Invoke-GuiOpenShare {
    <# .SYNOPSIS
        Opens the drive of a connected share in Explorer.
    #>
    param([Parameter(Mandatory = $true)][string]$ShareId, [Parameter(Mandatory = $true)][scriptblock]$OnStatus)
    $target = Get-GuiShareTarget -ShareId $ShareId -OnStatus $OnStatus
    if (-not $target) { return }
    if (-not (Test-GuiShareConnection -DriveLetter $target.Share.DriveLetter)) {
        & $OnStatus "Connect $($target.Name) first, then open it." 4000
        return
    }
    try {
        Start-Process -FilePath (Join-Path $env:SystemRoot 'explorer.exe') -ArgumentList "$($target.Share.DriveLetter):\" -ErrorAction Stop
        & $OnStatus "Opened $($target.Share.DriveLetter): in Explorer" 2500
    } catch {
        Write-ActionLog -Message "Could not open Explorer: $_" -Level WARN -Category 'GUI'
        & $OnStatus "Could not open Explorer for $($target.Name)" 4000
    }
}

function Set-GuiClipboardText {
    <# .SYNOPSIS
        Copies text to the clipboard. Another app can hold the clipboard for a moment, so it retries,
        and returns $false instead of throwing.
    #>
    param([Parameter(Mandatory = $true)][string]$Text)
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        [System.Windows.Forms.Clipboard]::SetDataObject($Text, $true, 10, 100)
        return $true
    } catch {
        Write-ActionLog -Message "Copy to the clipboard failed: $_" -Level DEBUG -Category 'GUI'
        return $false
    }
}

function Copy-GuiSharePath {
    <# .SYNOPSIS
        Copies the network paths of the selected shares, one per line.
    #>
    param([string[]]$ShareIds, [Parameter(Mandatory = $true)][scriptblock]$OnStatus)
    $paths = @(Get-GuiSelectedShares -ShareIds $ShareIds | ForEach-Object { [string]$_.SharePath } | Where-Object { $_ })
    if ($paths.Count -eq 0) { return }
    if (Set-GuiClipboardText -Text ($paths -join "`r`n")) {
        & $OnStatus $(if ($paths.Count -eq 1) { 'Path copied' } else { "$($paths.Count) paths copied" }) 2500
    } else {
        & $OnStatus 'The clipboard is in use by another app. Try again.' 4000
    }
}

function Invoke-GuiToggleShareFavorite {
    param([Parameter(Mandatory = $true)][string]$ShareId)
    $config = Get-CachedConfig -Force
    $shareObj = $config.Shares | Where-Object { $_.Id -eq $ShareId }
    if (-not $shareObj) { return }
    $currentFav = if ($shareObj.PSObject.Properties['IsFavorite']) { [bool]$shareObj.IsFavorite } else { $false }
    Set-ShareFavorite -ShareId $ShareId -IsFavorite (-not $currentFav)
}

function Invoke-GuiRemoveShares {
    <# .SYNOPSIS
        Confirms and removes shares. Returns $true when shares were removed.
    #>
    param([string[]]$ShareIds)
    $ids = @($ShareIds | Where-Object { $_ })
    if ($ids.Count -eq 0) { return $false }
    $confirmMsg = if ($ids.Count -eq 1) {
        $share = Get-ShareConfiguration -ShareId $ids[0]
        "Delete share '$($share.Name)'?"
    } else {
        $names = @(Get-GuiSelectedShares -ShareIds $ids | ForEach-Object { [string]$_.Name })
        "Delete these $($ids.Count) shares?`n  $($names -join ', ')`n`nConnected drives are not disconnected."
    }
    $answer = Show-GuiMessage -Message $confirmMsg -Title "Confirm Delete" -Buttons YesNo -Icon Warning -YesText 'Delete' -NoText 'Cancel'
    if ($answer -ne 'Yes') { return $false }
    foreach ($shareId in $ids) { Remove-ShareConfiguration -ShareId $shareId }
    return $true
}

function Invoke-GuiCredentialImport {
    param([bool]$MergeMode)
    $ofd = New-Object System.Windows.Forms.OpenFileDialog
    $ofd.Title = "Select Credentials Backup File"
    $ofd.Filter = "JSON Files (*.json)|*.json|All Files (*.*)|*.*"
    $ofd.InitialDirectory = $baseFolder
    if ($ofd.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { return }
    if (-not $MergeMode) {
        $answer = Show-GuiMessage -Message "Replace all stored credentials with this file?`n`nThis action cannot be undone." `
            -Title "Confirm Replace" -Buttons YesNo -Icon Warning -YesText 'Replace' -NoText 'Cancel'
        if ($answer -ne 'Yes') { return }
    }
    Import-Credentials -ImportPath $ofd.FileName -Merge:$MergeMode
}

function Invoke-GuiOpenDocumentation {
    if (-not (Open-ShareManagerDocumentation)) {
        [void](Show-GuiMessage -Message "Could not open your web browser. The documentation is at:`n$($script:DocumentationUrl)" -Title 'Documentation' -Icon Warning)
    }
}

function Show-GuiAbout {
    $hostText = "PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition))"
    $styleText = if ($script:GuiFlavor -eq 'Fluent') { 'Modern (Windows 11 style)' } else { Get-PreferenceValue -Name 'Theme' -Default 'Classic' }
    [void](Show-GuiMessage -Message "Share Manager v$version`nAuthor: $author`n`nRunning on $hostText`nInterface: $styleText" -Title "About Share Manager")
}

#endregion

#region Fluent Interface (WPF, PowerShell 7.5+)

# Windows 11 styling comes from WPF ThemeMode: Mica, accent color, rounded controls and
# automatic light/dark mode. XAML uses XML character references so this file stays ASCII.

function ConvertTo-GuiShareRow {
    <# .SYNOPSIS
        Builds the display row for one share. Pure function.
    #>
    param([Parameter(Mandatory = $true)]$Share, [Nullable[bool]]$IsConnected)
    $enabled = if ($Share.PSObject.Properties['Enabled']) { [bool]$Share.Enabled } else { $true }
    $category = if ($Share.PSObject.Properties['Category'] -and -not [string]::IsNullOrWhiteSpace($Share.Category)) { [string]$Share.Category } else { 'General' }
    $isFavorite = if ($Share.PSObject.Properties['IsFavorite']) { [bool]$Share.IsFavorite } else { $false }
    $description = if ($Share.PSObject.Properties['Description']) { [string]$Share.Description } else { '' }
    $lastConnected = if ($Share.PSObject.Properties['LastConnected'] -and $Share.LastConnected) { [string]$Share.LastConnected } else { 'Never' }
    $connectionCount = if ($Share.PSObject.Properties['ConnectionCount']) { [int]$Share.ConnectionCount } else { 0 }
    if (-not $enabled) {
        $state = 'Disabled'
        $statusText = if ($IsConnected) { 'Disabled, connected' } else { 'Disabled' }
    } elseif ($null -eq $IsConnected) {
        $state = 'Checking'; $statusText = 'Checking...'
    } elseif ($IsConnected) {
        $state = 'Connected'; $statusText = 'Connected'
    } else {
        $state = 'Disconnected'; $statusText = 'Not connected'
    }
    $tip = "Last connected: $lastConnected`nConnections: $connectionCount"
    if ($description) { $tip = "$description`n$tip" }
    return [PSCustomObject]@{
        Id = [string]$Share.Id
        Name = [string]$Share.Name
        Drive = "$($Share.DriveLetter):"
        DriveLetter = [string]$Share.DriveLetter
        Category = $category
        Path = [string]$Share.SharePath
        Description = $description
        State = $state
        StatusText = $statusText
        IsConnected = [bool]$IsConnected
        Enabled = $enabled
        IsFavorite = $isFavorite
        RowOpacity = if ($enabled) { 1.0 } else { 0.55 }
        ToolTip = $tip
    }
}

function Select-GuiShareRows {
    <# .SYNOPSIS
        Applies the category, favorites and search filters to share rows. Pure function.
    #>
    param([object[]]$Rows, [string]$Category, [bool]$FavoritesOnly, [string]$SearchText)
    $result = @($Rows | Where-Object { $_ })
    if ($Category) { $result = @($result | Where-Object { $_.Category -eq $Category }) }
    if ($FavoritesOnly) { $result = @($result | Where-Object { $_.IsFavorite }) }
    if (-not [string]::IsNullOrWhiteSpace($SearchText)) {
        $needle = $SearchText.Trim()
        $result = @($result | Where-Object {
            $_.Name.IndexOf($needle, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
            $_.Path.IndexOf($needle, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
            $_.Drive.IndexOf($needle, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
            $_.Description.IndexOf($needle, [StringComparison]::OrdinalIgnoreCase) -ge 0
        })
    }
    return $result
}

function Get-SortedGuiShareRows {
    <# .SYNOPSIS
        Sorts share rows by a column. Status orders connected, not connected, disabled. Pure function.
    #>
    param([object[]]$Rows, [string]$Column = 'Name', [bool]$Descending)
    $rank = @{ Connected = 0; Checking = 1; Disconnected = 1; Disabled = 2 }
    $primary = switch ($Column) {
        'State' { @{ Expression = { $rank[$_.State] }; Descending = $Descending } }
        'Drive' { @{ Expression = { $_.DriveLetter }; Descending = $Descending } }
        'Category' { @{ Expression = { $_.Category }; Descending = $Descending } }
        'Path' { @{ Expression = { $_.Path }; Descending = $Descending } }
        default { @{ Expression = { $_.Name }; Descending = $Descending } }
    }
    return @($Rows | Where-Object { $_ } | Sort-Object -Property $primary, @{ Expression = { $_.Name }; Descending = $false })
}

function Get-FluentMessageButtonSpec {
    <# .SYNOPSIS
        Lists the buttons of a Fluent message: Result (returned value) and Text (label). Pure function.
    #>
    param([string]$Buttons = 'OK', [string]$YesText, [string]$NoText)
    $yes = [PSCustomObject]@{ Result = 'Yes'; Text = $(if ($YesText) { $YesText } else { 'Yes' }) }
    $no = [PSCustomObject]@{ Result = 'No'; Text = $(if ($NoText) { $NoText } else { 'No' }) }
    switch ($Buttons) {
        'YesNo' { $yes; $no }
        'YesNoCancel' { $yes; $no; [PSCustomObject]@{ Result = 'Cancel'; Text = 'Cancel' } }
        'OKCancel' { [PSCustomObject]@{ Result = 'OK'; Text = $(if ($YesText) { $YesText } else { 'OK' }) }; [PSCustomObject]@{ Result = 'Cancel'; Text = 'Cancel' } }
        default { [PSCustomObject]@{ Result = 'OK'; Text = 'OK' } }
    }
}

function Show-FluentMessage {
    <# .SYNOPSIS
        Windows 11 style message dialog. Returns OK, Yes, No or Cancel.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [string]$Title = 'Share Manager',
        [ValidateSet('OK', 'OKCancel', 'YesNo', 'YesNoCancel')][string]$Buttons = 'OK',
        [ValidateSet('None', 'Information', 'Warning', 'Error', 'Question')][string]$Icon = 'Information',
        [ValidateSet('First', 'Second')][string]$DefaultButton = 'First',
        [string]$YesText,
        [string]$NoText
    )
    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Share Manager" Width="460" SizeToContent="Height" ResizeMode="NoResize"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <Grid Margin="24,20,24,24">
      <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
      <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
      <TextBlock x:Name="Glyph" FontFamily="Segoe Fluent Icons, Segoe MDL2 Assets" FontSize="24" Margin="0,4,16,0" VerticalAlignment="Top"/>
      <TextBlock x:Name="Heading" Grid.Column="1" FontSize="20" FontWeight="SemiBold" TextWrapping="Wrap"/>
      <ScrollViewer Grid.Row="1" Grid.Column="1" MaxHeight="360" Margin="0,10,0,0" VerticalScrollBarVisibility="Auto">
        <TextBlock x:Name="Body" TextWrapping="Wrap"/>
      </ScrollViewer>
    </Grid>
    <Border Grid.Row="1" Padding="24,20" BorderThickness="0,1,0,0"
            Background="{DynamicResource SolidBackgroundFillColorBaseBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
      <StackPanel x:Name="ButtonPanel" Orientation="Horizontal" HorizontalAlignment="Right"/>
    </Border>
  </Grid>
</Window>
'@
    $dialog = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $dialog.FindName('Heading').Text = $Title
    $dialog.FindName('Body').Text = $Message
    $glyph = $dialog.FindName('Glyph')
    $iconMap = @{
        Information = @([char]0xE946, 'AccentFillColorDefaultBrush')
        Question = @([char]0xE9CE, 'AccentFillColorDefaultBrush')
        Warning = @([char]0xE7BA, 'SystemFillColorCautionBrush')
        Error = @([char]0xEA39, 'SystemFillColorCriticalBrush')
    }
    if ($iconMap.ContainsKey($Icon)) {
        $glyph.Text = [string]$iconMap[$Icon][0]
        $glyph.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, $iconMap[$Icon][1])
    } else {
        $glyph.Visibility = [System.Windows.Visibility]::Collapsed
    }

    $specs = @(Get-FluentMessageButtonSpec -Buttons $Buttons -YesText $YesText -NoText $NoText)
    $defaultIndex = if ($DefaultButton -eq 'Second' -and $specs.Count -gt 1) { 1 } else { 0 }
    $cancelResult = switch ($Buttons) { 'YesNo' { 'No' } 'OK' { 'OK' } default { 'Cancel' } }
    $dialog.Tag = $cancelResult
    $panel = $dialog.FindName('ButtonPanel')
    for ($i = 0; $i -lt $specs.Count; $i++) {
        $button = New-Object System.Windows.Controls.Button
        $button.Content = $specs[$i].Text
        $button.Tag = $specs[$i].Result
        $button.MinWidth = 96
        $button.Margin = [System.Windows.Thickness]::new($(if ($i -gt 0) { 8 } else { 0 }), 0, 0, 0)
        if ($i -eq $defaultIndex) {
            $button.IsDefault = $true
            $button.SetResourceReference([System.Windows.FrameworkElement]::StyleProperty, 'AccentButtonStyle')
        }
        if ($specs[$i].Result -eq $cancelResult) { $button.IsCancel = $true }
        $button.Add_Click({ param($eventSender) $dialog.Tag = [string]$eventSender.Tag; $dialog.Close() })
        [void]$panel.Children.Add($button)
    }

    [void](Show-FluentWindowDialog -Window $dialog)
    return [string]$dialog.Tag
}

function Show-FluentShortcuts {
    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Keyboard shortcuts" Width="520" SizeToContent="Height" ResizeMode="NoResize"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <Grid Margin="24,20,24,24">
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <TextBlock Text="Keyboard shortcuts" FontSize="20" FontWeight="SemiBold" Margin="0,0,0,8"/>
    <ScrollViewer Grid.Row="1" VerticalScrollBarVisibility="Auto">
      <StackPanel x:Name="Groups"/>
    </ScrollViewer>
    <Button x:Name="CloseButton" Grid.Row="2" Content="Close" HorizontalAlignment="Right" MinWidth="96" Margin="0,16,0,0" IsDefault="True" IsCancel="True"/>
  </Grid>
</Window>
'@
    $window = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $groups = [ordered]@{
        'Navigation and filters' = @(@('Ctrl+N', 'Add a share'), @('Ctrl+F', 'Search'), @('Esc', 'Clear search'), @('F5 or Ctrl+R', 'Refresh'), @('Ctrl+Shift+F', 'Reset filters'))
        'Shares' = @(@('Enter or double-click', 'Connect or disconnect'), @('Ctrl+O', 'Open in Explorer'), @('Ctrl+C', 'Copy path'), @('Ctrl+A', 'Select all'), @('Ctrl+Shift+A', 'Connect all'), @('Ctrl+D', 'Disconnect all'), @('Delete', 'Delete selected shares'))
        'Other' = @(@('Ctrl+Shift+K', 'Credential Center'), @('Ctrl+L', 'Switch to CLI'), @('F1', 'Keyboard shortcuts'))
    }
    $groupPanel = $window.FindName('Groups')
    foreach ($groupName in $groups.Keys) {
        $header = New-Object System.Windows.Controls.TextBlock
        $header.Text = $groupName
        $header.FontWeight = [System.Windows.FontWeights]::SemiBold
        $header.Margin = [System.Windows.Thickness]::new(0, 12, 0, 6)
        [void]$groupPanel.Children.Add($header)
        foreach ($entry in $groups[$groupName]) {
            $row = New-Object System.Windows.Controls.Grid
            $row.Margin = [System.Windows.Thickness]::new(0, 2, 0, 2)
            $col = New-Object System.Windows.Controls.ColumnDefinition
            $col.Width = [System.Windows.GridLength]::new(190)
            $row.ColumnDefinitions.Add($col)
            $row.ColumnDefinitions.Add((New-Object System.Windows.Controls.ColumnDefinition))
            $keyCap = New-Object System.Windows.Controls.Border
            $keyCap.CornerRadius = [System.Windows.CornerRadius]::new(4)
            $keyCap.BorderThickness = [System.Windows.Thickness]::new(1)
            $keyCap.Padding = [System.Windows.Thickness]::new(8, 2, 8, 2)
            $keyCap.HorizontalAlignment = [System.Windows.HorizontalAlignment]::Left
            $keyCap.SetResourceReference([System.Windows.Controls.Border]::BackgroundProperty, 'ControlFillColorDefaultBrush')
            $keyCap.SetResourceReference([System.Windows.Controls.Border]::BorderBrushProperty, 'ControlStrokeColorDefaultBrush')
            $keyText = New-Object System.Windows.Controls.TextBlock
            $keyText.Text = $entry[0]
            $keyText.FontSize = 12
            $keyCap.Child = $keyText
            $action = New-Object System.Windows.Controls.TextBlock
            $action.Text = $entry[1]
            $action.VerticalAlignment = [System.Windows.VerticalAlignment]::Center
            $action.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, 'TextFillColorSecondaryBrush')
            [System.Windows.Controls.Grid]::SetColumn($action, 1)
            [void]$row.Children.Add($keyCap)
            [void]$row.Children.Add($action)
            [void]$groupPanel.Children.Add($row)
        }
    }
    $window.FindName('CloseButton').Add_Click({ $window.Close() })
    [void](Show-FluentWindowDialog -Window $window)
}



function Set-FluentDisabledLook {
    <# .SYNOPSIS
        Makes unavailable buttons, check boxes and menu items clearly faded, also when they become
        unavailable later. The Windows 11 theme only dims their text a little, and icons keep their
        color. Call it when the window is loaded.
    #>
    param([Parameter(Mandatory = $true)][System.Windows.DependencyObject]$Root)
    $fade = {
        param($item)
        # The theme already dims the text of a menu item; only its icon needs it.
        $target = if ($item -is [System.Windows.Controls.MenuItem]) { $item.Icon -as [System.Windows.UIElement] } else { $item }
        if ($target) { $target.Opacity = if ($item.IsEnabled) { 1.0 } else { $script:FLUENT_DISABLED_OPACITY } }
        # An unavailable accent button turns gray, but an icon and label in it keep the text color meant
        # for the accent color, unreadable on gray. Other buttons use this text color already.
        if ($item -is [System.Windows.Controls.Button] -and $item.Content -is [System.Windows.FrameworkElement]) {
            $textColor = [System.Windows.Documents.TextElement]::ForegroundProperty
            if ($item.IsEnabled) { $item.Content.ClearValue($textColor) } else { $item.Content.SetResourceReference($textColor, 'TextFillColorPrimaryBrush') }
        }
    }
    $pending = New-Object System.Collections.Stack
    $pending.Push($Root)
    while ($pending.Count -gt 0) {
        $node = $pending.Pop()
        if ($node -is [System.Windows.Controls.Primitives.ButtonBase] -or $node -is [System.Windows.Controls.MenuItem]) {
            & $fade $node
            $node.Add_IsEnabledChanged($fade)
        }
        # A context menu is not a child of the control it belongs to.
        if ($node -is [System.Windows.FrameworkElement] -and $node.ContextMenu) { $pending.Push($node.ContextMenu) }
        foreach ($child in [System.Windows.LogicalTreeHelper]::GetChildren($node)) {
            if ($child -is [System.Windows.DependencyObject]) { $pending.Push($child) }
        }
    }
}

function Set-FluentWindowFit {
    <# .SYNOPSIS
        Keeps a window inside the work area of its screen: no wider or taller than the screen (a
        portrait screen, high display scaling) and not past its edges, also when it is centred on a
        narrow owner. Call it when the window is loaded, before it is drawn.
    #>
    param([Parameter(Mandatory = $true)][System.Windows.Window]$Window)
    try {
        $handle = (New-Object System.Windows.Interop.WindowInteropHelper($Window)).Handle
        $screenArea = [System.Windows.Forms.Screen]::FromHandle($handle).WorkingArea
        $dpi = [System.Windows.Media.VisualTreeHelper]::GetDpi($Window)
        $areaLeft = $screenArea.X / $dpi.DpiScaleX; $areaTop = $screenArea.Y / $dpi.DpiScaleY
        $areaWidth = $screenArea.Width / $dpi.DpiScaleX; $areaHeight = $screenArea.Height / $dpi.DpiScaleY
        $width = $Window.ActualWidth; $height = $Window.ActualHeight
        # A minimum size larger than the screen would push the window past its edges.
        if ($Window.MinWidth -gt $areaWidth - 16) { $Window.MinWidth = [Math]::Max(0, $areaWidth - 16) }
        if ($Window.MinHeight -gt $areaHeight - 16) { $Window.MinHeight = [Math]::Max(0, $areaHeight - 16) }
        if ($width -gt $areaWidth - 16) {
            $width = [Math]::Max($Window.MinWidth, $areaWidth - 16)
            $Window.Width = $width
        }
        if ($height -gt $areaHeight - 16) {
            $height = [Math]::Max($Window.MinHeight, $areaHeight - 16)
            # Windows that size to their content keep doing so, up to the screen height.
            if ($Window.SizeToContent -eq 'Height' -or $Window.SizeToContent -eq 'WidthAndHeight') { $Window.MaxHeight = $height }
            else { $Window.Height = $height }
        }
        # Pull a window that sticks out back onto the screen. One placed wholly off screen on purpose
        # (screenshots, tests) stays where it is.
        $overlaps = $Window.Left -lt $areaLeft + $areaWidth -and $Window.Left + $width -gt $areaLeft -and
            $Window.Top -lt $areaTop + $areaHeight -and $Window.Top + $height -gt $areaTop
        if ($overlaps) {
            $Window.Left = [Math]::Min([Math]::Max($Window.Left, $areaLeft), $areaLeft + [Math]::Max(0, $areaWidth - $width))
            $Window.Top = [Math]::Min([Math]::Max($Window.Top, $areaTop), $areaTop + [Math]::Max(0, $areaHeight - $height))
        }
    } catch {
        Write-ActionLog -Message "Could not fit the window to the screen: $_" -Level DEBUG -Category 'GUI'
    }
}

function Show-FluentGUI {
    <# .SYNOPSIS
        Shows the Fluent main window. Returns $false, before showing anything, if it cannot be built.
    #>
    Write-ActionLog -Message "Entering GUI mode (Fluent)" -Level INFO -Category 'Startup'
    Write-StartupStep -Text 'Building the window'
    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Share Manager" Width="980" Height="640" MinWidth="480" MinHeight="480"
        WindowStartupLocation="CenterScreen" ThemeMode="System" FontSize="14">
  <Window.Resources>
    <FontFamily x:Key="IconFont">Segoe Fluent Icons, Segoe MDL2 Assets</FontFamily>
    <Style x:Key="Icon" TargetType="TextBlock">
      <Setter Property="FontFamily" Value="{StaticResource IconFont}"/>
      <Setter Property="FontSize" Value="14"/>
      <Setter Property="VerticalAlignment" Value="Center"/>
    </Style>
    <Style x:Key="MenuIcon" TargetType="TextBlock" BasedOn="{StaticResource Icon}">
      <Setter Property="FontSize" Value="16"/>
    </Style>
  </Window.Resources>
  <Grid>
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="*"/>
      <RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>

    <!-- Narrow windows (portrait screens) move the filters below the title; see Update-FluentLayout. -->
    <Grid x:Name="HeaderGrid" Grid.Row="0" Margin="24,16,24,16">
      <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
      <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
      <StackPanel x:Name="TitlePanel" VerticalAlignment="Center">
        <TextBlock Text="Network shares" FontSize="28" FontWeight="SemiBold"/>
        <TextBlock x:Name="SummaryText" Margin="0,2,0,0" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
      </StackPanel>
      <DockPanel x:Name="FilterPanel" Grid.Column="1" VerticalAlignment="Center" LastChildFill="True">
        <ComboBox x:Name="CategoryBox" DockPanel.Dock="Left" Width="170" Margin="0,0,8,0" ToolTip="Filter by category"/>
        <ToggleButton x:Name="FavoritesToggle" DockPanel.Dock="Right" ToolTip="Show favorites only">
          <StackPanel Orientation="Horizontal">
            <TextBlock Style="{StaticResource Icon}" Text="&#xE734;" Margin="0,0,8,0"/>
            <TextBlock x:Name="FavoritesLabel" Text="Favorites"/>
          </StackPanel>
        </ToggleButton>
        <Grid x:Name="SearchGrid" Width="240" Margin="0,0,8,0">
          <TextBox x:Name="SearchBox" Padding="34,6,10,6" VerticalContentAlignment="Center" ToolTip="Search names, paths, drives and descriptions (Ctrl+F)"/>
          <TextBlock Style="{StaticResource Icon}" Text="&#xE721;" Margin="12,0,0,0" HorizontalAlignment="Left" IsHitTestVisible="False" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
          <TextBlock x:Name="SearchPlaceholder" Text="Search shares" Margin="36,0,0,0" VerticalAlignment="Center" IsHitTestVisible="False" Foreground="{DynamicResource TextFillColorTertiaryBrush}"/>
        </Grid>
      </DockPanel>
    </Grid>

    <!-- Narrow windows show the command buttons as icons only, with their tooltips. -->
    <Grid x:Name="CommandGrid" Grid.Row="1" Margin="24,0,24,12">
      <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
      <StackPanel x:Name="CommandPanel" Orientation="Horizontal">
        <Button x:Name="AddButton" Style="{StaticResource AccentButtonStyle}" Margin="0,0,8,0" ToolTip="Add a share (Ctrl+N)">
          <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE710;" Margin="0,0,8,0"/><TextBlock x:Name="AddLabel" Text="Add share"/></StackPanel>
        </Button>
        <Button x:Name="ConnectAllButton" Margin="0,0,8,0" ToolTip="Connect all enabled shares (Ctrl+Shift+A)">
          <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8CE;" Margin="0,0,8,0"/><TextBlock x:Name="ConnectAllLabel" Text="Connect all"/></StackPanel>
        </Button>
        <Button x:Name="DisconnectAllButton" Margin="0,0,8,0" ToolTip="Disconnect all connected shares (Ctrl+D)">
          <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8CD;" Margin="0,0,8,0"/><TextBlock x:Name="DisconnectAllLabel" Text="Disconnect all"/></StackPanel>
        </Button>
        <Button x:Name="RefreshButton" ToolTip="Refresh (F5)">
          <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE72C;" Margin="0,0,8,0"/><TextBlock x:Name="RefreshLabel" Text="Refresh"/></StackPanel>
        </Button>
      </StackPanel>
      <StackPanel x:Name="CommandRightPanel" Grid.Column="1" Orientation="Horizontal">
        <Button x:Name="CredentialsButton" Margin="0,0,8,0" ToolTip="Credential Center (Ctrl+Shift+K)">
          <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8D7;" Margin="0,0,8,0"/><TextBlock x:Name="CredentialsLabel" Text="Credentials"/></StackPanel>
        </Button>
        <Button x:Name="MoreButton" ToolTip="More options">
          <TextBlock Style="{StaticResource Icon}" Text="&#xE712;" Margin="2,3,2,3"/>
          <Button.ContextMenu>
            <ContextMenu>
              <MenuItem x:Name="MoreCredentialCenter" Header="Credential Center" InputGestureText="Ctrl+Shift+K">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8D7;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MoreCredentialBackups" Header="Credential backups"/>
              <MenuItem x:Name="MoreCredentialTransfer" Header="Import or export credentials">
                <MenuItem x:Name="MoreExportCredentials" Header="Export credentials backup..."/>
                <MenuItem x:Name="MoreImportMerge" Header="Import and merge..."/>
                <MenuItem x:Name="MoreImportReplace" Header="Import and replace..."/>
              </MenuItem>
              <Separator/>
              <MenuItem x:Name="MorePreferences" Header="Preferences">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE713;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MoreBackup" Header="Backup and restore">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE81C;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem Header="Logs">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8A5;"/></MenuItem.Icon>
                <MenuItem x:Name="MoreLogText" Header="Open text log"/>
                <MenuItem x:Name="MoreLogEvents" Header="Open structured log"/>
                <MenuItem x:Name="MoreLogFolder" Header="Open logs folder"/>
              </MenuItem>
              <Separator/>
              <MenuItem x:Name="MoreDocs" Header="Documentation">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE897;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MoreShortcuts" Header="Keyboard shortcuts" InputGestureText="F1">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE765;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MoreUpdates" Header="Check for updates">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE896;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MoreAbout" Header="About Share Manager">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE946;"/></MenuItem.Icon>
              </MenuItem>
              <Separator/>
              <MenuItem x:Name="MoreSwitchCli" Header="Switch to CLI" InputGestureText="Ctrl+L">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE756;"/></MenuItem.Icon>
              </MenuItem>
            </ContextMenu>
          </Button.ContextMenu>
        </Button>
      </StackPanel>
    </Grid>

    <Border Grid.Row="2" Margin="24,0,24,0" CornerRadius="8" BorderThickness="1"
            Background="{DynamicResource CardBackgroundFillColorDefaultBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
      <Grid>
        <ListView x:Name="ShareList" SelectionMode="Extended" BorderThickness="0" Background="Transparent" Margin="4">
          <ListView.ContextMenu>
            <ContextMenu x:Name="ShareMenu">
              <MenuItem x:Name="CtxConnect" Header="Connect">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8CE;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="CtxDisconnect" Header="Disconnect">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8CD;"/></MenuItem.Icon>
              </MenuItem>
              <Separator/>
              <MenuItem x:Name="CtxOpen" Header="Open in Explorer" InputGestureText="Ctrl+O">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE838;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="CtxCopyPath" Header="Copy path" InputGestureText="Ctrl+C">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8C8;"/></MenuItem.Icon>
              </MenuItem>
              <Separator/>
              <MenuItem x:Name="CtxEdit" Header="Edit...">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE70F;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="CtxToggleEnabled" Header="Disable">
                <MenuItem.Icon><TextBlock x:Name="CtxToggleEnabledIcon" Style="{StaticResource MenuIcon}" Text="&#xE769;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="CtxFavorite" Header="Add to favorites">
                <MenuItem.Icon><TextBlock x:Name="CtxFavoriteIcon" Style="{StaticResource MenuIcon}" Text="&#xE734;"/></MenuItem.Icon>
              </MenuItem>
              <Separator/>
              <MenuItem x:Name="CtxDelete" Header="Delete..." InputGestureText="Del">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE74D;"/></MenuItem.Icon>
              </MenuItem>
            </ContextMenu>
          </ListView.ContextMenu>
          <ListView.View>
            <GridView>
              <GridViewColumn Width="160">
                <GridViewColumn.Header><GridViewColumnHeader Tag="State" Content="Status"/></GridViewColumn.Header>
                <GridViewColumn.CellTemplate>
                  <DataTemplate>
                    <StackPanel Orientation="Horizontal" Opacity="{Binding RowOpacity}">
                      <Ellipse Width="8" Height="8" Margin="0,0,10,0" VerticalAlignment="Center" StrokeThickness="1.5">
                        <Ellipse.Style>
                          <Style TargetType="Ellipse">
                            <Setter Property="Fill" Value="{DynamicResource TextFillColorDisabledBrush}"/>
                            <Style.Triggers>
                              <DataTrigger Binding="{Binding State}" Value="Connected">
                                <Setter Property="Fill" Value="{DynamicResource SystemFillColorSuccessBrush}"/>
                              </DataTrigger>
                              <DataTrigger Binding="{Binding State}" Value="Disconnected">
                                <Setter Property="Fill" Value="Transparent"/>
                                <Setter Property="Stroke" Value="{DynamicResource TextFillColorSecondaryBrush}"/>
                              </DataTrigger>
                            </Style.Triggers>
                          </Style>
                        </Ellipse.Style>
                      </Ellipse>
                      <TextBlock Text="{Binding StatusText}"/>
                    </StackPanel>
                  </DataTemplate>
                </GridViewColumn.CellTemplate>
              </GridViewColumn>
              <GridViewColumn Width="210">
                <GridViewColumn.Header><GridViewColumnHeader Tag="Name" Content="Name"/></GridViewColumn.Header>
                <GridViewColumn.CellTemplate>
                  <DataTemplate>
                    <StackPanel Orientation="Horizontal" Opacity="{Binding RowOpacity}" ToolTip="{Binding ToolTip}">
                      <TextBlock Text="{Binding Name}" FontWeight="SemiBold"/>
                      <TextBlock FontFamily="Segoe Fluent Icons, Segoe MDL2 Assets" Text="&#xE735;" FontSize="12" Margin="8,0,0,0"
                                 VerticalAlignment="Center" Foreground="{DynamicResource SystemFillColorCautionBrush}" ToolTip="Favorite">
                        <TextBlock.Style>
                          <Style TargetType="TextBlock">
                            <Setter Property="Visibility" Value="Collapsed"/>
                            <Style.Triggers>
                              <DataTrigger Binding="{Binding IsFavorite}" Value="True"><Setter Property="Visibility" Value="Visible"/></DataTrigger>
                            </Style.Triggers>
                          </Style>
                        </TextBlock.Style>
                      </TextBlock>
                    </StackPanel>
                  </DataTemplate>
                </GridViewColumn.CellTemplate>
              </GridViewColumn>
              <GridViewColumn Width="80">
                <GridViewColumn.Header><GridViewColumnHeader Tag="Drive" Content="Drive"/></GridViewColumn.Header>
                <GridViewColumn.CellTemplate>
                  <DataTemplate><TextBlock Text="{Binding Drive}" Opacity="{Binding RowOpacity}"/></DataTemplate>
                </GridViewColumn.CellTemplate>
              </GridViewColumn>
              <GridViewColumn Width="130">
                <GridViewColumn.Header><GridViewColumnHeader Tag="Category" Content="Category"/></GridViewColumn.Header>
                <GridViewColumn.CellTemplate>
                  <DataTemplate><TextBlock Text="{Binding Category}" Opacity="{Binding RowOpacity}"/></DataTemplate>
                </GridViewColumn.CellTemplate>
              </GridViewColumn>
              <GridViewColumn x:Name="PathColumn" Width="300">
                <GridViewColumn.Header><GridViewColumnHeader Tag="Path" Content="Path"/></GridViewColumn.Header>
                <GridViewColumn.CellTemplate>
                  <DataTemplate>
                    <TextBlock Text="{Binding Path}" Opacity="{Binding RowOpacity}" TextTrimming="CharacterEllipsis"
                               Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
                  </DataTemplate>
                </GridViewColumn.CellTemplate>
              </GridViewColumn>
            </GridView>
          </ListView.View>
        </ListView>
        <StackPanel x:Name="EmptyState" HorizontalAlignment="Center" VerticalAlignment="Center" MaxWidth="380" Visibility="Collapsed">
          <TextBlock x:Name="EmptyGlyph" Style="{StaticResource Icon}" Text="&#xE8CE;" FontSize="40" HorizontalAlignment="Center"
                     Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
          <TextBlock x:Name="EmptyTitle" FontSize="20" FontWeight="SemiBold" HorizontalAlignment="Center" Margin="0,12,0,4"/>
          <TextBlock x:Name="EmptyBody" TextWrapping="Wrap" TextAlignment="Center" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
          <Button x:Name="EmptyAction" Style="{StaticResource AccentButtonStyle}" HorizontalAlignment="Center" Margin="0,16,0,0" Padding="16,6"/>
        </StackPanel>
        <!-- Drawn over the top edge of the list: showing it never moves other content. -->
        <ProgressBar x:Name="BusyBar" IsIndeterminate="True" VerticalAlignment="Top" Height="3" MinHeight="0"
                     Margin="10,1,10,0" IsHitTestVisible="False" Visibility="Collapsed"/>
      </Grid>
    </Border>

    <Grid Grid.Row="3" Margin="24,8,24,12">
      <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
      <TextBlock x:Name="StatusText" FontSize="12" VerticalAlignment="Center" TextTrimming="CharacterEllipsis"
                 Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
      <TextBlock x:Name="VersionText" Grid.Column="1" FontSize="12" VerticalAlignment="Center"
                 Foreground="{DynamicResource TextFillColorTertiaryBrush}"/>
    </Grid>
  </Grid>
</Window>
'@
    try {
        Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
        $window = [System.Windows.Markup.XamlReader]::Parse($xaml)
        $ui = @{}
        foreach ($name in @('SummaryText', 'CategoryBox', 'SearchBox', 'SearchPlaceholder', 'FavoritesToggle', 'AddButton',
                'ConnectAllButton', 'DisconnectAllButton', 'RefreshButton', 'CredentialsButton', 'MoreButton', 'ShareList',
                'ShareMenu', 'CtxConnect', 'CtxDisconnect', 'CtxOpen', 'CtxCopyPath', 'CtxEdit', 'CtxToggleEnabled', 'CtxToggleEnabledIcon', 'CtxFavorite',
                'CtxFavoriteIcon', 'CtxDelete', 'PathColumn', 'EmptyState', 'EmptyGlyph', 'EmptyTitle', 'EmptyBody', 'EmptyAction',
                'BusyBar', 'StatusText', 'VersionText', 'MoreCredentialCenter', 'MoreCredentialBackups', 'MoreCredentialTransfer', 'MoreExportCredentials',
                'MoreImportMerge', 'MoreImportReplace', 'MorePreferences', 'MoreBackup', 'MoreLogText', 'MoreLogEvents',
                'MoreLogFolder', 'MoreDocs', 'MoreShortcuts', 'MoreUpdates', 'MoreAbout', 'MoreSwitchCli', 'HeaderGrid', 'TitlePanel',
                'FilterPanel', 'SearchGrid', 'FavoritesLabel', 'CommandGrid', 'CommandPanel', 'CommandRightPanel', 'AddLabel',
                'ConnectAllLabel', 'DisconnectAllLabel', 'RefreshLabel', 'CredentialsLabel')) {
            $ui[$name] = $window.FindName($name)
            if ($null -eq $ui[$name]) { throw "Fluent window element '$name' is missing." }
        }
        $window.Title = "Share Manager"
        $ui.VersionText.Text = "v$version  |  PowerShell $($PSVersionTable.PSVersion.Major).$($PSVersionTable.PSVersion.Minor)"
        $script:FluentMainWindow = $window
        $script:FluentSort = @{ Column = 'Name'; Descending = $false }
        $script:FluentListScroll = $null
        $script:FluentFiltersUpdating = $false
        $script:FluentStatusSummary = 'Ready'

        # ---- Status and busy state -------------------------------------------------------
        $statusTimer = New-Object System.Windows.Threading.DispatcherTimer
        $statusTimer.Add_Tick({
            $statusTimer.Stop()
            $ui.StatusText.Text = $script:FluentStatusSummary
        })
        function Show-FluentStatus {
            param([string]$Message, [int]$DurationMs = 3200)
            if ([string]::IsNullOrWhiteSpace($Message)) { return }
            $statusTimer.Stop()
            $ui.StatusText.Text = $Message
            if ($DurationMs -gt 0) {
                $statusTimer.Interval = [TimeSpan]::FromMilliseconds([Math]::Max(500, $DurationMs))
                $statusTimer.Start()
            }
        }
        $guiStatus = { param([string]$Message, [int]$DurationMs) Show-FluentStatus -Message $Message -DurationMs $DurationMs }
        $script:FluentRows = @()
        $script:FluentConnectionStates = @{}

        # Network work runs on the background runner. While it runs, the list stays usable
        # (scroll, search, filter, sort); commands that change shares wait until it finishes.
        function Update-FluentCommandState {
            $busy = Test-GuiBusy
            $can = Get-GuiCommandState -Rows $script:FluentRows -Busy $busy -HasCredentials (Test-GuiCredentialSaved)
            foreach ($name in 'AddButton', 'RefreshButton', 'CredentialsButton', 'EmptyAction', 'MoreCredentialCenter', 'MoreCredentialBackups',
                    'MoreCredentialTransfer', 'MoreImportMerge', 'MoreImportReplace', 'MorePreferences', 'MoreBackup', 'MoreUpdates', 'MoreSwitchCli') {
                $ui[$name].IsEnabled = $can.Change
            }
            $ui.ConnectAllButton.IsEnabled = $can.ConnectAll
            $ui.DisconnectAllButton.IsEnabled = $can.DisconnectAll
            $ui.MoreExportCredentials.IsEnabled = $can.ExportCredentials
            # A reconnect in the background can start while the share menu is open.
            if ($ui.ShareMenu.IsOpen) { Update-FluentShareMenu }
            $ui.BusyBar.Visibility = if ($busy) { 'Visible' } else { 'Collapsed' }
            [System.Windows.Input.Mouse]::OverrideCursor = if ($busy) { [System.Windows.Input.Cursors]::AppStarting } else { $null }
        }
        $script:GuiBusyChanged = { param([bool]$Busy) $null = $Busy; Update-FluentCommandState }
        $guiBusy = {
            param([bool]$InProgress, [string]$Message)
            $script:GuiBulkOperationInProgress = $InProgress
            Update-GuiBusyState
            if ($InProgress -and $Message) { Show-FluentStatus -Message $Message -DurationMs 0 }
        }
        function Invoke-FluentCommand {
            param([Parameter(Mandatory = $true)][scriptblock]$Action)
            # A command can wait on the runner while the window keeps handling input; don't start a second one.
            if ((Test-GuiBusy) -or $script:FluentCommandRunning) {
                Show-FluentStatus -Message 'Please wait until the current operation finishes.' -DurationMs 2500
                return
            }
            $script:FluentCommandRunning = $true
            try { & $Action } finally { $script:FluentCommandRunning = $false }
        }
        $script:FluentCommandRunning = $false

        # ---- Share list ---------------------------------------------------------------------
        function Get-FluentSelectedIds { return @($ui.ShareList.SelectedItems | ForEach-Object { $_.Id }) }
        function Get-FluentListScrollViewer {
            if ($script:FluentListScroll) { return $script:FluentListScroll }
            $queue = New-Object System.Collections.Generic.Queue[object]
            $queue.Enqueue($ui.ShareList)
            while ($queue.Count -gt 0) {
                $node = $queue.Dequeue()
                if ($node -is [System.Windows.Controls.ScrollViewer]) { $script:FluentListScroll = $node; return $node }
                $count = [System.Windows.Media.VisualTreeHelper]::GetChildrenCount($node)
                for ($i = 0; $i -lt $count; $i++) { $queue.Enqueue([System.Windows.Media.VisualTreeHelper]::GetChild($node, $i)) }
            }
            return $null
        }
        function Get-FluentPrimaryRow { if ($ui.ShareList.SelectedItems.Count -gt 0) { return $ui.ShareList.SelectedItems[0] } return $null }

        function Update-FluentShareList {
            <# Reloads shares and checks connections in the background. -Cached only reapplies filters. #>
            param([switch]$Cached)
            $selectedIds = @(Get-FluentSelectedIds)
            $allShares = @(Get-ShareConfiguration)
            if (-not $Cached) {
                $script:FluentConnectionStates = Get-GuiConnectionStates -DriveLetters @($allShares | ForEach-Object { [string]$_.DriveLetter })
            }

            # Rebuild the category list only when it changed, so the open filter does not flicker.
            $wantedCategories = @('All categories') + @(Get-ShareCategories | ForEach-Object { [string]$_ })
            if ((@($ui.CategoryBox.Items) -join "`n") -cne ($wantedCategories -join "`n")) {
                $script:FluentFiltersUpdating = $true
                try {
                    $currentCategory = [string]$ui.CategoryBox.SelectedItem
                    $ui.CategoryBox.Items.Clear()
                    foreach ($category in $wantedCategories) { [void]$ui.CategoryBox.Items.Add($category) }
                    if ($currentCategory -and $ui.CategoryBox.Items.Contains($currentCategory)) { $ui.CategoryBox.SelectedItem = $currentCategory }
                    else { $ui.CategoryBox.SelectedIndex = 0 }
                } finally { $script:FluentFiltersUpdating = $false }
            }

            $rows = @(foreach ($share in $allShares) {
                $letter = [string]$share.DriveLetter
                $known = $script:FluentConnectionStates.ContainsKey($letter)
                ConvertTo-GuiShareRow -Share $share -IsConnected $(if ($known) { [bool]$script:FluentConnectionStates[$letter] } else { $null })
            })
            $script:FluentRows = $rows
            $category = if ($ui.CategoryBox.SelectedIndex -gt 0) { [string]$ui.CategoryBox.SelectedItem } else { $null }
            $favoritesOnly = [bool]$ui.FavoritesToggle.IsChecked
            $searchText = $ui.SearchBox.Text
            $visible = @(Select-GuiShareRows -Rows $rows -Category $category -FavoritesOnly $favoritesOnly -SearchText $searchText)
            $visible = @(Get-SortedGuiShareRows -Rows $visible -Column $script:FluentSort.Column -Descending $script:FluentSort.Descending)

            $scroll = Get-FluentListScrollViewer
            $offset = if ($scroll) { $scroll.VerticalOffset } else { 0 }
            $ui.ShareList.ItemsSource = $visible
            foreach ($row in $visible) { if ($selectedIds -contains $row.Id) { [void]$ui.ShareList.SelectedItems.Add($row) } }
            if ($scroll -and $offset -gt 0) { $ui.ShareList.UpdateLayout(); $scroll.ScrollToVerticalOffset($offset) }

            $connected = @($rows | Where-Object { $_.IsConnected }).Count
            $checking = @($rows | Where-Object { $_.State -eq 'Checking' }).Count
            $ui.SummaryText.Text = if ($rows.Count -eq 0) { 'No shares configured' }
                elseif ($checking -gt 0) { "Checking $($rows.Count) share$(if ($rows.Count -ne 1) { 's' })..." }
                else { "$connected of $($rows.Count) connected" }
            $filters = @()
            if ($category) { $filters += 'category' }
            if ($favoritesOnly) { $filters += 'favorites' }
            if (-not [string]::IsNullOrWhiteSpace($searchText)) { $filters += 'search' }
            $script:FluentStatusSummary = if ($filters.Count -gt 0) { "Showing $($visible.Count) of $($rows.Count)  |  Filtered by " + ($filters -join ', ') } else { 'Ready' }
            if (-not $statusTimer.IsEnabled) { $ui.StatusText.Text = $script:FluentStatusSummary }

            Update-FluentCommandState

            if ($visible.Count -eq 0) {
                $ui.EmptyState.Visibility = 'Visible'
                if ($rows.Count -eq 0) {
                    $ui.EmptyGlyph.Text = [string][char]0xE8CE
                    $ui.EmptyTitle.Text = 'No shares yet'
                    $ui.EmptyBody.Text = 'Add a network share to map it to a drive letter.'
                    $ui.EmptyAction.Content = 'Add share'
                    $ui.EmptyAction.Tag = 'Add'
                } else {
                    $ui.EmptyGlyph.Text = [string][char]0xE71C
                    $ui.EmptyTitle.Text = 'No matching shares'
                    $ui.EmptyBody.Text = 'No shares match the current filters.'
                    $ui.EmptyAction.Content = 'Reset filters'
                    $ui.EmptyAction.Tag = 'Reset'
                }
            } else {
                $ui.EmptyState.Visibility = 'Collapsed'
            }
        }

        function Reset-FluentFilters {
            $script:FluentFiltersUpdating = $true
            try {
                $ui.CategoryBox.SelectedIndex = 0
                $ui.FavoritesToggle.IsChecked = $false
                $ui.SearchBox.Text = ''
            } finally { $script:FluentFiltersUpdating = $false }
            Update-FluentShareList -Cached
            Show-FluentStatus -Message 'Filters reset' -DurationMs 2200
        }

        function Invoke-FluentRefresh {
            Invoke-FluentCommand {
                Clear-ConfigCache
                Show-FluentStatus -Message 'Checking connections...' -DurationMs 0
                Update-FluentShareList
                Show-FluentStatus -Message 'Share list refreshed' -DurationMs 2200
            }
        }

        function Invoke-FluentAdd {
            Invoke-FluentCommand {
                $result = Show-FluentShareEditor
                if (-not $result) { return }
                Update-FluentShareList -Cached
                if ($result.Action -eq 'Added') { Complete-GuiShareAdd -ShareId $result.ShareId -OnStatus $guiStatus }
                Update-FluentShareList
            }
        }
        function Invoke-FluentEdit {
            $row = Get-FluentPrimaryRow
            if (-not $row) { return }
            Invoke-FluentCommand {
                $result = Show-FluentShareEditor -ShareId $row.Id
                if (-not $result) { return }
                if ($result.Action -eq 'Deleted') { Show-FluentStatus -Message "Deleted: $($row.Name)" -DurationMs 3000; Update-FluentShareList -Cached }
                else { Show-FluentStatus -Message 'Changes saved' -DurationMs 2500; Update-FluentShareList }
            }
        }
        function Invoke-FluentToggleConnection {
            $ids = @(Get-FluentSelectedIds)
            if ($ids.Count -eq 0) { return }
            Invoke-FluentCommand { Invoke-GuiToggleSelectedConnections -ShareIds $ids -OnStatus $guiStatus -OnBusy $guiBusy; Update-FluentShareList }
        }
        function Invoke-FluentOpenShare {
            $ids = @(Get-FluentSelectedIds)
            if ($ids.Count -ne 1) { return }
            Invoke-FluentCommand { Invoke-GuiOpenShare -ShareId $ids[0] -OnStatus $guiStatus }
        }
        function Invoke-FluentDelete {
            Invoke-FluentCommand { if (Invoke-GuiRemoveShares -ShareIds (Get-FluentSelectedIds)) { Update-FluentShareList -Cached } }
        }
        function Invoke-FluentSwitchToCli {
            if (Test-GuiBusy) { Show-FluentStatus -Message 'Please wait until the current operation finishes.' -DurationMs 2500; return }
            Start-ShareManagerProcess -Mode CLI
            $window.Close()
        }

        # ---- Filters and search -----------------------------------------------------------
        $searchDelay = New-Object System.Windows.Threading.DispatcherTimer
        $searchDelay.Interval = [TimeSpan]::FromMilliseconds(250)
        $searchDelay.Add_Tick({ $searchDelay.Stop(); Update-FluentShareList -Cached })
        $ui.SearchBox.Add_TextChanged({
            $ui.SearchPlaceholder.Visibility = if ($ui.SearchBox.Text.Length -gt 0) { 'Collapsed' } else { 'Visible' }
            if ($script:FluentFiltersUpdating) { return }
            $searchDelay.Stop()
            $searchDelay.Start()
        })
        $ui.CategoryBox.Add_SelectionChanged({ if (-not $script:FluentFiltersUpdating) { Update-FluentShareList -Cached } })
        $ui.FavoritesToggle.Add_Click({ Update-FluentShareList -Cached })

        # ---- Commands -----------------------------------------------------------------------
        $ui.AddButton.Add_Click({ Invoke-FluentAdd })
        $ui.ConnectAllButton.Add_Click({ Invoke-FluentCommand { Invoke-GuiConnectAllShares -OnStatus $guiStatus -OnBusy $guiBusy; Update-FluentShareList } })
        $ui.DisconnectAllButton.Add_Click({ Invoke-FluentCommand { Invoke-GuiDisconnectAllShares -OnStatus $guiStatus -OnBusy $guiBusy; Update-FluentShareList } })
        $ui.RefreshButton.Add_Click({ Invoke-FluentRefresh })
        $ui.CredentialsButton.Add_Click({ Invoke-FluentCommand { Show-CredentialsDialog -StartPage Credentials } })
        $ui.EmptyAction.Add_Click({ if ($ui.EmptyAction.Tag -eq 'Reset') { Reset-FluentFilters } else { Invoke-FluentAdd } })
        $ui.MoreButton.Add_Click({
            $menu = $ui.MoreButton.ContextMenu
            $menu.PlacementTarget = $ui.MoreButton
            $menu.Placement = [System.Windows.Controls.Primitives.PlacementMode]::Bottom
            $menu.IsOpen = $true
        })
        # Credentials can be saved or removed without the share list changing.
        $ui.MoreButton.ContextMenu.Add_Opened({ Update-FluentCommandState })
        $ui.MoreCredentialCenter.Add_Click({ Invoke-FluentCommand { Show-CredentialsDialog -StartPage Credentials } })
        $ui.MoreCredentialBackups.Add_Click({ Invoke-FluentCommand { Show-CredentialsDialog -StartPage Backup } })
        $ui.MoreExportCredentials.Add_Click({ Invoke-FluentCommand { Export-Credentials } })
        $ui.MoreImportMerge.Add_Click({ Invoke-FluentCommand { Invoke-GuiCredentialImport -MergeMode $true } })
        $ui.MoreImportReplace.Add_Click({ Invoke-FluentCommand { Invoke-GuiCredentialImport -MergeMode $false } })
        $ui.MorePreferences.Add_Click({ Invoke-FluentCommand { Show-PreferencesDialog; Update-FluentShareList -Cached } })
        $ui.MoreBackup.Add_Click({ Invoke-FluentCommand { Show-BackupDialog; Update-FluentShareList } })
        $ui.MoreLogText.Add_Click({ Invoke-LogFileOpen -Target text })
        $ui.MoreLogEvents.Add_Click({ Invoke-LogFileOpen -Target events })
        $ui.MoreLogFolder.Add_Click({ Invoke-LogFileOpen -Target folder })
        $ui.MoreShortcuts.Add_Click({ Show-FluentShortcuts })
        $ui.MoreDocs.Add_Click({ Invoke-GuiOpenDocumentation })
        $ui.MoreUpdates.Add_Click({ Invoke-FluentCommand { Update-ShareManager -UseGUI } })
        $ui.MoreAbout.Add_Click({ Show-GuiAbout })
        $ui.MoreSwitchCli.Add_Click({ Invoke-FluentSwitchToCli })

        # ---- Share context menu -------------------------------------------------------------
        # Every action works on all selected shares; with several, the labels say so.
        function Update-FluentShareMenu {
            $actions = Get-GuiSelectionActions -Rows @($ui.ShareList.SelectedItems)
            $many = $actions.Count -gt 1
            $busy = Test-GuiBusy
            $ui.CtxEdit.IsEnabled = $actions.Count -eq 1 -and -not $busy
            $ui.CtxToggleEnabled.IsEnabled = $actions.Count -gt 0 -and -not $busy
            $ui.CtxFavorite.IsEnabled = $actions.Count -gt 0 -and -not $busy
            $ui.CtxDelete.IsEnabled = $actions.Count -gt 0 -and -not $busy
            $ui.CtxConnect.IsEnabled = $actions.CanConnect -and -not $busy
            $ui.CtxDisconnect.IsEnabled = $actions.CanDisconnect -and -not $busy
            $ui.CtxOpen.IsEnabled = $actions.CanOpen -and -not $busy
            $ui.CtxCopyPath.IsEnabled = $actions.Count -gt 0
            $ui.CtxCopyPath.Header = if ($many) { "Copy $($actions.Count) paths" } else { 'Copy path' }
            $suffix = if ($many) { " $($actions.Count) shares" } else { '' }
            $ui.CtxConnect.Header = "Connect$suffix"
            $ui.CtxDisconnect.Header = "Disconnect$suffix"
            $ui.CtxDelete.Header = "Delete$suffix..."
            $ui.CtxToggleEnabled.Header = "$(if ($actions.Enable) { 'Enable' } else { 'Disable' })$suffix"
            $ui.CtxToggleEnabledIcon.Text = if ($actions.Enable) { [string][char]0xE768 } else { [string][char]0xE769 }
            $ui.CtxFavorite.Header = if ($actions.Favorite) { "Add$suffix to favorites" } else { "Remove$suffix from favorites" }
            $ui.CtxFavoriteIcon.Text = if ($actions.Favorite) { [string][char]0xE734 } else { [string][char]0xE735 }
        }
        $ui.ShareMenu.Add_Opened({ Update-FluentShareMenu })
        $ui.CtxConnect.Add_Click({
            $ids = @(Get-FluentSelectedIds)
            if ($ids.Count -eq 0) { return }
            Invoke-FluentCommand { Invoke-GuiConnectSelectedShares -ShareIds $ids -OnStatus $guiStatus -OnBusy $guiBusy; Update-FluentShareList }
        })
        $ui.CtxDisconnect.Add_Click({
            $ids = @(Get-FluentSelectedIds)
            if ($ids.Count -eq 0) { return }
            Invoke-FluentCommand { Invoke-GuiDisconnectSelectedShares -ShareIds $ids -OnStatus $guiStatus -OnBusy $guiBusy; Update-FluentShareList }
        })
        $ui.CtxOpen.Add_Click({ Invoke-FluentOpenShare })
        $ui.CtxCopyPath.Add_Click({ Copy-GuiSharePath -ShareIds (Get-FluentSelectedIds) -OnStatus $guiStatus })
        $ui.CtxEdit.Add_Click({ Invoke-FluentEdit })
        $ui.CtxToggleEnabled.Add_Click({
            $ids = @(Get-FluentSelectedIds)
            if ($ids.Count -eq 0) { return }
            $enable = (Get-GuiSelectionActions -Rows @($ui.ShareList.SelectedItems)).Enable
            Invoke-FluentCommand {
                $changed = Set-GuiSharesEnabled -ShareIds $ids -Enabled $enable
                if ($ids.Count -gt 1) { Show-FluentStatus -Message "$(if ($enable) { 'Enabled' } else { 'Disabled' }) $changed share(s)" -DurationMs 2500 }
                Update-FluentShareList -Cached
            }
        })
        $ui.CtxFavorite.Add_Click({
            $ids = @(Get-FluentSelectedIds)
            if ($ids.Count -eq 0) { return }
            $favorite = (Get-GuiSelectionActions -Rows @($ui.ShareList.SelectedItems)).Favorite
            Invoke-FluentCommand { [void](Set-GuiSharesFavorite -ShareIds $ids -IsFavorite $favorite); Update-FluentShareList -Cached }
        })
        $ui.CtxDelete.Add_Click({ Invoke-FluentDelete })

        # Double-click a row (not the header or empty space) to connect or disconnect.
        $ui.ShareList.Add_MouseDoubleClick({
            param($eventSender, $e)
            $null = $eventSender
            $node = $e.OriginalSource -as [System.Windows.DependencyObject]
            while ($node -and -not ($node -is [System.Windows.Controls.ListViewItem])) {
                $node = if ($node -is [System.Windows.Media.Visual] -or $node -is [System.Windows.Media.Media3D.Visual3D]) {
                    [System.Windows.Media.VisualTreeHelper]::GetParent($node)
                } else { [System.Windows.LogicalTreeHelper]::GetParent($node) }
            }
            if ($node) { Invoke-FluentToggleConnection }
        })

        # Sort by clicking a column header; the active column shows an arrow.
        $ui.ShareList.AddHandler([System.Windows.Controls.GridViewColumnHeader]::ClickEvent, [System.Windows.RoutedEventHandler]{
            param($eventSender, $e)
            $null = $eventSender
            $header = $e.OriginalSource -as [System.Windows.Controls.GridViewColumnHeader]
            if (-not $header -or -not $header.Tag) { return }
            $column = [string]$header.Tag
            if ($script:FluentSort.Column -eq $column) { $script:FluentSort.Descending = -not $script:FluentSort.Descending }
            else { $script:FluentSort = @{ Column = $column; Descending = $false } }
            $sortArrows = [char[]]@([char]0x2191, [char]0x2193)
            foreach ($gridColumn in $ui.ShareList.View.Columns) {
                $h = $gridColumn.Header
                $baseText = ([string]$h.Content).TrimEnd($sortArrows).TrimEnd()
                $h.Content = if ([string]$h.Tag -eq $column) { $baseText + $(if ($script:FluentSort.Descending) { " $([char]0x2193)" } else { " $([char]0x2191)" }) } else { $baseText }
            }
            Update-FluentShareList -Cached
        })

        # ---- Narrow windows (portrait screens) --------------------------------------------
        # The widths the title, filters and command buttons need at full size, measured once.
        $script:FluentNaturalWidth = $null
        $updateLayout = {
            if (-not $script:FluentNaturalWidth) {
                $infinite = New-Object System.Windows.Size([double]::PositiveInfinity, [double]::PositiveInfinity)
                $widths = @{}
                foreach ($part in @('TitlePanel', 'FilterPanel', 'CommandPanel', 'CommandRightPanel')) { $ui[$part].Measure($infinite); $widths[$part] = $ui[$part].DesiredSize.Width }
                $script:FluentNaturalWidth = @{ Header = $widths.TitlePanel + $widths.FilterPanel + 24; Command = $widths.CommandPanel + $widths.CommandRightPanel + 16; CommandPanel = $widths.CommandPanel }
            }
            $width = $ui.HeaderGrid.ActualWidth
            if ($width -le 0) { return }
            # Filters below the title, the search box filling the line.
            $stacked = $width -lt $script:FluentNaturalWidth.Header
            [System.Windows.Controls.Grid]::SetRow($ui.FilterPanel, [int]$stacked)
            [System.Windows.Controls.Grid]::SetColumn($ui.FilterPanel, $(if ($stacked) { 0 } else { 1 }))
            [System.Windows.Controls.Grid]::SetColumnSpan($ui.FilterPanel, $(if ($stacked) { 2 } else { 1 }))
            $ui.FilterPanel.Margin = if ($stacked) { New-Object System.Windows.Thickness(0, 12, 0, 0) } else { New-Object System.Windows.Thickness(0) }
            $ui.SearchGrid.Width = if ($stacked) { [double]::NaN } else { 240 }
            # Icon-only buttons; Add share keeps its text while it fits.
            $compact = $ui.CommandGrid.ActualWidth -lt $script:FluentNaturalWidth.Command
            foreach ($label in @($ui.ConnectAllLabel, $ui.DisconnectAllLabel, $ui.RefreshLabel, $ui.CredentialsLabel)) {
                $label.Visibility = if ($compact) { 'Collapsed' } else { 'Visible' }
                $label.Parent.Children[0].Margin = if ($compact) { New-Object System.Windows.Thickness(0) } else { New-Object System.Windows.Thickness(0, 0, 8, 0) }
            }
            $tight = $compact -and $ui.CommandGrid.ActualWidth -lt ($script:FluentNaturalWidth.CommandPanel * 0.6 + 120)
            $ui.AddLabel.Visibility = if ($tight) { 'Collapsed' } else { 'Visible' }
            $ui.AddLabel.Parent.Children[0].Margin = if ($tight) { New-Object System.Windows.Thickness(0) } else { New-Object System.Windows.Thickness(0, 0, 8, 0) }
        }
        $window.Add_SizeChanged({ & $updateLayout })
        # Open no larger than the screen it opens on (portrait screens, high scaling).
        $window.Add_Loaded({
            Set-FluentWindowFit -Window $window
            Set-FluentDisabledLook -Root $window
            & $updateLayout
        })

        # Path column fills the remaining width.
        # In a narrow window the Category column is hidden (the category filter stays) and the
        # other columns get narrower, so the list fits without scrolling sideways.
        $ui.ShareList.Add_SizeChanged({
            $columns = $ui.ShareList.View.Columns
            $available = $ui.ShareList.ActualWidth - 40
            $narrow = $available -lt 700
            $columns[0].Width = if ($narrow) { 136 } else { 160 }
            $columns[2].Width = if ($narrow) { 64 } else { 80 }
            $columns[3].Width = if ($narrow) { 0 } else { 130 }
            $columns[1].Width = if ($narrow) { [Math]::Max(110, [Math]::Floor(($available - 200) * 0.45)) } else { 210 }
            $fixed = 0
            foreach ($gridColumn in $columns) { if ($gridColumn -ne $ui.PathColumn) { $fixed += $gridColumn.Width } }
            $ui.PathColumn.Width = [Math]::Max(80, $available - $fixed)
        })

        # ---- Keyboard ---------------------------------------------------------------------
        $window.Add_PreviewKeyDown({
            param($eventSender, $e)
            $null = $eventSender
            $mods = [System.Windows.Input.Keyboard]::Modifiers
            $ctrl = ($mods -band [System.Windows.Input.ModifierKeys]::Control) -ne 0
            $shift = ($mods -band [System.Windows.Input.ModifierKeys]::Shift) -ne 0
            $key = if ($e.Key -eq [System.Windows.Input.Key]::System) { $e.SystemKey } else { $e.Key }
            $inText = [System.Windows.Input.Keyboard]::FocusedElement -is [System.Windows.Controls.Primitives.TextBoxBase]
            $handled = $true
            switch ($key) {
                'N' { if ($ctrl -and -not $shift) { Invoke-FluentAdd } else { $handled = $false } }
                'F' {
                    if ($ctrl -and $shift) { Reset-FluentFilters }
                    elseif ($ctrl) { [void]$ui.SearchBox.Focus(); $ui.SearchBox.SelectAll() }
                    else { $handled = $false }
                }
                'R' { if ($ctrl) { Invoke-FluentRefresh } else { $handled = $false } }
                'F5' { Invoke-FluentRefresh }
                'A' {
                    if ($ctrl -and $shift) { $ui.ConnectAllButton.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent))) }
                    elseif ($ctrl -and -not $inText) { $ui.ShareList.SelectAll(); [void]$ui.ShareList.Focus() }
                    else { $handled = $false }
                }
                'D' { if ($ctrl) { $ui.DisconnectAllButton.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent))) } else { $handled = $false } }
                'K' { if ($ctrl -and $shift) { Invoke-FluentCommand { Show-CredentialsDialog -StartPage Credentials } } else { $handled = $false } }
                'L' { if ($ctrl) { Invoke-FluentSwitchToCli } else { $handled = $false } }
                'O' { if ($ctrl -and -not $shift) { Invoke-FluentOpenShare } else { $handled = $false } }
                'C' {
                    if ($ctrl -and -not $shift -and -not $inText -and $ui.ShareList.SelectedItems.Count -gt 0) { Copy-GuiSharePath -ShareIds (Get-FluentSelectedIds) -OnStatus $guiStatus }
                    else { $handled = $false }
                }
                'F1' { Show-FluentShortcuts }
                'Delete' { if (-not $inText -and $ui.ShareList.SelectedItems.Count -gt 0) { Invoke-FluentDelete } else { $handled = $false } }
                'Return' { if (-not $inText -and $ui.ShareList.IsKeyboardFocusWithin -and $ui.ShareList.SelectedItems.Count -gt 0) { Invoke-FluentToggleConnection } else { $handled = $false } }
                'Escape' { if ($inText -and $ui.SearchBox.Text) { $ui.SearchBox.Text = '' } else { $handled = $false } }
                default { $handled = $false }
            }
            if ($handled) { $e.Handled = $true }
        })

        # ---- Lifecycle --------------------------------------------------------------------
        $window.Dispatcher.Add_UnhandledException({
            param($eventSender, $e)
            $null = $eventSender
            $e.Handled = $true
            [System.Windows.Input.Mouse]::OverrideCursor = $null
            Write-ActionLog -Message "Unhandled GUI error: $($e.Exception.Message)" -Level ERROR -Category 'GUI'
            [void](Show-GuiMessage -Message "Something went wrong: $($e.Exception.Message)" -Title 'Share Manager' -Icon Error)
        })
        $window.Add_Closing({
            param($eventSender, $e)
            $null = $eventSender
            if ((Test-GuiBusy) -or $script:FluentCommandRunning) {
                $e.Cancel = $true
                Show-FluentStatus -Message 'Wait for the current operation to finish, then close Share Manager.' -DurationMs 3500
                return
            }
            $script:GuiBusyChanged = $null
            Write-ActionLog -Message "User closed GUI" -Level INFO -Category 'Startup'
            $statusTimer.Stop()
            $searchDelay.Stop()
            $keepConnectedTimer.Stop()
        })
        # Reconnect dropped drives (opt-in): re-check now and then, quietly, while nothing else runs.
        $script:GuiKeepConnectedPending = @()
        $keepConnectedTimer = New-Object System.Windows.Threading.DispatcherTimer
        $keepConnectedTimer.Interval = [TimeSpan]::FromSeconds($script:KEEP_CONNECTED_INTERVAL_SECONDS)
        $keepConnectedTimer.Add_Tick({
            if ((Test-GuiBusy) -or $script:FluentCommandRunning) { return }
            if (-not (Get-PreferenceValue -Name 'KeepConnected' -Default $false -AsBoolean)) { return }
            Invoke-FluentCommand {
                $check = Invoke-GuiKeepConnectedCheck -Previous $script:FluentConnectionStates -OnStatus $guiStatus `
                    -Refresh { $null = Update-FluentShareList; $script:FluentConnectionStates }
                if ($check.Reconnected -gt 0) { Update-FluentShareList -Cached }
            }
        })
        $keepConnectedTimer.Start()
        # Open at once with "Checking..." rows, then check connections on the background runner.
        $window.Add_ContentRendered({
            # Take the front before the startup window closes, while Windows still allows it.
            $window.Activate() | Out-Null
            [void](Set-GuiForeground -Handle (New-Object System.Windows.Interop.WindowInteropHelper($window)).Handle)
            Complete-StartupSplash
            [void]$ui.ShareList.Focus()
            if ($script:FluentRows.Count -gt 0) {
                Show-FluentStatus -Message 'Checking connections...' -DurationMs 0
                Update-FluentShareList
                $ui.StatusText.Text = $script:FluentStatusSummary
            }
            $hint = Get-DesktopShortcutHint
            if ($hint) { Show-FluentStatus -Message $hint -DurationMs 8000 }
        })

        Write-StartupStep -Text 'Loading your shares'
        Update-FluentShareList -Cached
    } catch {
        Write-ActionLog -Message "Fluent interface could not be built: $_" -Level WARN -Category 'GUI'
        $script:FluentMainWindow = $null
        $script:GuiBusyChanged = $null
        return $false
    }

    Start-GuiRunner
    Write-StartupStep -Text 'Drawing the window'
    Hide-ConsoleWindow
    try {
        [void]$window.ShowDialog()
    } finally {
        [System.Windows.Input.Mouse]::OverrideCursor = $null
        $script:FluentMainWindow = $null
        $script:GuiBusyChanged = $null
        Stop-GuiRunner
    }
    return $true
}

#endregion

#region Fluent Dialogs

# Windows 11 style versions of the share, credential, preference and backup dialogs. The
# WinForms dialog functions hand over to these while the Fluent interface is active.

function Get-FluentOwnerWindow {
    <# .SYNOPSIS
        Returns the window a new Fluent dialog should belong to: the active one, else the newest visible one.
    #>
    try {
        $app = [System.Windows.Application]::Current
        if ($app) {
            $visible = @($app.Windows | Where-Object { $_.IsVisible })
            $active = @($visible | Where-Object { $_.IsActive })
            if ($active.Count) { return $active[0] }
            if ($visible.Count) { return $visible[-1] }
        }
    } catch {
        Write-ActionLog -Message "Could not find a dialog owner: $_" -Level DEBUG -Category 'GUI'
    }
    if ($script:FluentMainWindow -and $script:FluentMainWindow.IsVisible) { return $script:FluentMainWindow }
    return $null
}

function Show-FluentWindowDialog {
    param([Parameter(Mandatory = $true)][System.Windows.Window]$Window)
    $owner = Get-FluentOwnerWindow
    if ($owner -and $owner -ne $Window) {
        $Window.Owner = $owner
        $Window.WindowStartupLocation = [System.Windows.WindowStartupLocation]::CenterOwner
    } else {
        $Window.WindowStartupLocation = [System.Windows.WindowStartupLocation]::CenterScreen
    }
    $Window.Add_Loaded({ param($loadedWindow) Set-FluentWindowFit -Window $loadedWindow; Set-FluentDisabledLook -Root $loadedWindow })
    return $Window.ShowDialog()
}

function New-FluentDialog {
    <# .SYNOPSIS
        Builds a dialog: heading, optional subtitle, an error bar, the body and a footer.
        Body and footer are XAML; elements with x:Name are found with FindName.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Title,
        [string]$Subtitle,
        [Parameter(Mandatory = $true)][string]$Body,
        [Parameter(Mandatory = $true)][string]$Footer,
        [int]$Width = 520,
        [int]$MaxHeight = 760
    )
    $xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Width="$Width" SizeToContent="Height" MaxHeight="$MaxHeight" ResizeMode="NoResize"
        ShowInTaskbar="False" ThemeMode="System" FontSize="14">
  <Window.Resources>
    <Style x:Key="Icon" TargetType="TextBlock">
      <Setter Property="FontFamily" Value="Segoe Fluent Icons, Segoe MDL2 Assets"/>
      <Setter Property="VerticalAlignment" Value="Center"/>
    </Style>
    <Style x:Key="Field" TargetType="StackPanel"><Setter Property="Margin" Value="0,0,0,16"/></Style>
    <Style x:Key="FieldLabel" TargetType="TextBlock"><Setter Property="Margin" Value="0,0,0,6"/></Style>
    <Style x:Key="Hint" TargetType="TextBlock">
      <Setter Property="FontSize" Value="12"/>
      <Setter Property="Margin" Value="0,4,0,0"/>
      <Setter Property="TextWrapping" Value="Wrap"/>
      <Setter Property="Foreground" Value="{DynamicResource TextFillColorSecondaryBrush}"/>
    </Style>
    <Style x:Key="FieldError" TargetType="TextBlock">
      <Setter Property="FontSize" Value="12"/>
      <Setter Property="Margin" Value="0,4,0,0"/>
      <Setter Property="TextWrapping" Value="Wrap"/>
      <Setter Property="Visibility" Value="Collapsed"/>
      <Setter Property="Foreground" Value="{DynamicResource SystemFillColorCriticalBrush}"/>
    </Style>
    <Style x:Key="Section" TargetType="TextBlock">
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Margin" Value="0,12,0,8"/>
    </Style>
    <Style x:Key="Card" TargetType="Border">
      <Setter Property="CornerRadius" Value="6"/>
      <Setter Property="Padding" Value="16,10"/>
      <Setter Property="Margin" Value="0,0,0,4"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Background" Value="{DynamicResource CardBackgroundFillColorDefaultBrush}"/>
      <Setter Property="BorderBrush" Value="{DynamicResource CardStrokeColorDefaultBrush}"/>
    </Style>
  </Window.Resources>
  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <ScrollViewer VerticalScrollBarVisibility="Auto">
      <StackPanel Margin="24,20,24,8">
        <TextBlock x:Name="Heading" FontSize="20" FontWeight="SemiBold" TextWrapping="Wrap"/>
        <TextBlock x:Name="Subtitle" Margin="0,4,0,0" TextWrapping="Wrap" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
        <Border x:Name="ErrorBar" Visibility="Collapsed" CornerRadius="4" Padding="12,8" Margin="0,12,0,0" BorderThickness="1"
                Background="{DynamicResource SystemFillColorCriticalBackgroundBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
          <StackPanel Orientation="Horizontal">
            <TextBlock Style="{StaticResource Icon}" Text="&#xEA39;" Margin="0,0,10,0" Foreground="{DynamicResource SystemFillColorCriticalBrush}"/>
            <TextBlock x:Name="ErrorText" TextWrapping="Wrap" MaxWidth="$($Width - 110)"/>
          </StackPanel>
        </Border>
        <StackPanel x:Name="Body" Margin="0,16,0,0">
$Body
        </StackPanel>
      </StackPanel>
    </ScrollViewer>
    <Border Grid.Row="1" Padding="24,16" BorderThickness="0,1,0,0"
            Background="{DynamicResource SolidBackgroundFillColorBaseBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
$Footer
    </Border>
  </Grid>
</Window>
"@
    $window = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $window.Title = $Title
    $window.FindName('Heading').Text = $Title
    $subtitleBlock = $window.FindName('Subtitle')
    if ($Subtitle) { $subtitleBlock.Text = $Subtitle } else { $subtitleBlock.Visibility = 'Collapsed' }
    return $window
}

function Set-FluentDialogError {
    <# .SYNOPSIS
        Shows (or clears, with no message) the error bar of a New-FluentDialog window.
    #>
    param([Parameter(Mandatory = $true)]$Window, [string]$Message, $Focus)
    $bar = $Window.FindName('ErrorBar')
    if ([string]::IsNullOrWhiteSpace($Message)) { $bar.Visibility = 'Collapsed'; return }
    $Window.FindName('ErrorText').Text = $Message
    $bar.Visibility = 'Visible'
    $bar.BringIntoView()
    if ($Focus) { [void]$Focus.Focus() }
}

function Set-FluentFieldError {
    <# .SYNOPSIS
        Marks a field as invalid: a red border and the message under it, in the TextBlock named after
        the field plus "Error" (NameBox -> NameBoxError). With no message it clears the mark.
    #>
    param([Parameter(Mandatory = $true)]$Window, [Parameter(Mandatory = $true)]$Field, [string]$Message)
    $label = $Window.FindName("$($Field.Name)Error")
    if ([string]::IsNullOrWhiteSpace($Message)) {
        $Field.ClearValue([System.Windows.Controls.Control]::BorderBrushProperty)
        if ($label) { $label.Visibility = 'Collapsed' }
        return
    }
    $Field.SetResourceReference([System.Windows.Controls.Control]::BorderBrushProperty, 'SystemFillColorCriticalBrush')
    if ($label) { $label.Text = $Message; $label.Visibility = 'Visible' }
}

function ConvertTo-XmlText {
    param([string]$Text)
    return [System.Security.SecurityElement]::Escape([string]$Text)
}

function Test-GuiShareInput {
    <# .SYNOPSIS
        Validates share fields for Add or Edit. Returns Error and Field when invalid, Cancelled when the
        user declined a path correction (already reported), otherwise the normalized Path.
    #>
    param(
        [ValidateSet('Add', 'Edit')][string]$Mode = 'Add',
        [string]$ShareId,
        [string]$Name,
        [string]$Path,
        [string]$DriveLetter,
        [string]$Username
    )
    $fail = { param($Message, $Field) [PSCustomObject]@{ Error = $Message; Field = $Field; Cancelled = $false; Path = $null } }
    if ([string]::IsNullOrWhiteSpace($Name)) { return (& $fail 'Enter a name for the share.' 'Name') }
    if ([string]::IsNullOrWhiteSpace($Path)) { return (& $fail 'Enter the network path, for example \\server\share.' 'Path') }
    $resolved = Resolve-GuiUncPathInput -Path $Path
    if ($null -eq $resolved) { return [PSCustomObject]@{ Error = $null; Field = 'Path'; Cancelled = $true; Path = $null } }
    if ($DriveLetter -notmatch '^[A-Za-z]$') { return (& $fail 'Choose a drive letter.' 'Drive') }
    $letter = $DriveLetter.ToUpperInvariant()
    if ([string]::IsNullOrWhiteSpace($Username)) { return (& $fail 'Enter the username for this share.' 'Username') }

    $shares = @((Import-AllShares).Shares)
    if ($Mode -eq 'Add') {
        if (Test-Path "${letter}:") {
            $psDrive = Get-PSDrive -Name $letter -ErrorAction SilentlyContinue
            if ($psDrive) {
                $driveType = if ($psDrive.Provider.Name -eq 'FileSystem' -and $psDrive.Root -match '^[A-Z]:\\$') { 'a local drive' } else { 'a mapped drive' }
                return (& $fail "Drive ${letter}: is already used by $driveType. Choose another letter." 'Drive')
            }
        }
        $conflict = @($shares | Where-Object { $_.DriveLetter -eq $letter })[0]
        if ($conflict) { return (& $fail "Drive ${letter}: is already assigned to '$($conflict.Name)'." 'Drive') }
        $pathConflict = @($shares | Where-Object { $_.SharePath -eq $resolved })[0]
        if ($pathConflict) { return (& $fail "This path is already set up as '$($pathConflict.Name)' (drive $($pathConflict.DriveLetter):)." 'Path') }
    } else {
        # A new letter must be free among all other shares, enabled or not, as Update-ShareConfiguration requires.
        $current = @($shares | Where-Object { $_.Id -eq $ShareId })[0]
        if (-not $current -or [string]$current.DriveLetter -ne $letter) {
            $conflict = @($shares | Where-Object { $_.Id -ne $ShareId -and $_.DriveLetter -eq $letter })[0]
            if ($conflict) { return (& $fail "Drive ${letter}: is already assigned to '$($conflict.Name)'." 'Drive') }
        }
    }
    return [PSCustomObject]@{ Error = $null; Field = $null; Cancelled = $false; Path = $resolved }
}

function Get-GuiDriveLetterChoices {
    <# .SYNOPSIS
        Lists drive letters D-Z with what uses them. Returns Letter, Label and InUse.
    #>
    param([string]$ShareId)
    $owners = @{}
    foreach ($share in @(Get-ShareConfiguration)) {
        if ($share.Id -ne $ShareId -and $share.DriveLetter) { $owners[[string]$share.DriveLetter] = [string]$share.Name }
    }
    $local = @{}
    try { foreach ($drive in [System.IO.DriveInfo]::GetDrives()) { $local[$drive.Name.Substring(0, 1).ToUpperInvariant()] = $drive.DriveType } } catch { $null = $_ }
    foreach ($code in 68..90) {
        $letter = [string][char]$code
        $note = if ($owners.ContainsKey($letter)) { $owners[$letter] } elseif ($local.ContainsKey($letter) -and $local[$letter] -ne 'Network') { 'in use' } else { $null }
        [PSCustomObject]@{
            Letter = $letter
            Label = if ($note) { "${letter}:   ($note)" } else { "${letter}:" }
            InUse = [bool]$note
        }
    }
}

function Complete-GuiShareAdd {
    <# .SYNOPSIS
        After adding a share: makes sure a credential exists and offers to connect, retrying on
        authentication errors. Mapping runs on the background runner.
    #>
    param([Parameter(Mandatory = $true)][string]$ShareId, [scriptblock]$OnStatus = { param($Message, $DurationMs) $null = $Message, $DurationMs })
    $share = Get-ShareConfiguration -ShareId $ShareId
    if (-not $share) { return }
    $username = [string]$share.Username
    $cred = $null
    try { $cred = Get-CredentialForShare -Username $username } catch { Write-ActionLog -Message "Error checking credentials: $_" -Level WARN -Category 'Credentials' }
    if (-not $cred) {
        $answer = Show-GuiMessage -Message "No password is saved for $username yet. Save one now? It is needed to connect." -Title 'Credentials needed' `
            -Buttons YesNo -Icon Question -YesText 'Enter password' -NoText 'Later'
        if ($answer -eq 'Yes') {
            $cred = Show-CredentialForm -Username $username -Message "Enter password for $username"
            if ($cred) { Save-Credential -Credential $cred }
        }
    }
    if (-not $cred) {
        [void](Show-GuiMessage -Message "Share '$($share.Name)' was added, but no password is saved. Add one before connecting." -Title 'Share added' -Icon Warning)
        return
    }
    if (-not $share.Enabled) { & $OnStatus "Share added: $($share.Name)" 3000; return }

    $answer = Show-GuiMessage -Message "Share '$($share.Name)' was added. Connect it to drive $($share.DriveLetter): now?" -Title 'Share added' `
        -Buttons YesNo -Icon Question -YesText 'Connect' -NoText 'Not now'
    if ($answer -ne 'Yes') { & $OnStatus "Share added: $($share.Name)" 3000; return }

    $maxAttempts = 3
    for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
        & $OnStatus "Connecting $($share.Name) to $($share.DriveLetter):..." 0
        $result = Connect-GuiNetworkShare -SharePath $share.SharePath -DriveLetter $share.DriveLetter -Credential $cred
        if ($result.Success) {
            $config = Get-CachedConfig -Force
            $shareObj = $config.Shares | Where-Object { $_.Id -eq $ShareId }
            if ($shareObj) {
                $shareObj.LastConnected = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
                Save-AllShares -Config $config | Out-Null
            }
            & $OnStatus "Connected: $($share.Name)" 3000
            return
        }
        if ($result.ErrorType -eq 'Authentication' -and $attempt -lt $maxAttempts) {
            $retry = Show-GuiMessage -Message "The server did not accept the password for $username. Try a different password?" -Title 'Sign-in failed' `
                -Buttons YesNo -Icon Warning -YesText 'Enter password' -NoText 'Cancel'
            if ($retry -ne 'Yes') { break }
            $cred = Show-CredentialForm -Username $username -Message "Enter password for $username (attempt $($attempt + 1) of $maxAttempts)"
            if (-not $cred) { break }
            Save-Credential -Credential $cred
            continue
        }
        [void](Show-GuiMessage -Message "Connection failed: $($result.ErrorMessage)" -Title 'Connection failed' -Icon Error)
        break
    }
    & $OnStatus "Not connected: $($share.Name)" 3000
}

function Show-FluentCredentialPrompt {
    <# .SYNOPSIS
        Asks for a username and password. Returns a PSCredential or $null. The password stays a SecureString.
    #>
    param([string]$Username = '', [string]$Message = 'Enter credentials', [switch]$ShowUsernameDropdown, [switch]$LockUsername)
    $body = @'
<StackPanel Style="{StaticResource Field}">
  <TextBlock Text="Username" Style="{StaticResource FieldLabel}"/>
  <ComboBox x:Name="UserBox" IsEditable="True"/>
</StackPanel>
<StackPanel Style="{StaticResource Field}">
  <TextBlock Text="Password" Style="{StaticResource FieldLabel}"/>
  <PasswordBox x:Name="PasswordBox"/>
  <TextBlock Text="Saved encrypted for your Windows account on this PC." Style="{StaticResource Hint}"/>
</StackPanel>
'@
    $footer = @'
<StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
  <Button x:Name="OkButton" Content="OK" Style="{StaticResource AccentButtonStyle}" IsDefault="True" MinWidth="96"/>
  <Button x:Name="CancelButton" Content="Cancel" IsCancel="True" MinWidth="96" Margin="8,0,0,0"/>
</StackPanel>
'@
    $window = New-FluentDialog -Title $Message -Body $body -Footer $footer -Width 440
    $userBox = $window.FindName('UserBox')
    $passwordBox = $window.FindName('PasswordBox')
    if ($ShowUsernameDropdown) { foreach ($user in @(Get-RecentUsernames)) { [void]$userBox.Items.Add([string]$user) } }
    $userBox.Text = $Username
    if ($LockUsername) { $userBox.IsEnabled = $false }
    $window.Tag = $null
    $window.FindName('OkButton').Add_Click({
        if ([string]::IsNullOrWhiteSpace($userBox.Text)) { Set-FluentDialogError -Window $window -Message 'Enter a username.' -Focus $userBox; return }
        if ($passwordBox.SecurePassword.Length -eq 0) { Set-FluentDialogError -Window $window -Message 'Enter the password.' -Focus $passwordBox; return }
        $secure = $passwordBox.SecurePassword.Copy()
        $secure.MakeReadOnly()
        $window.Tag = New-Object System.Management.Automation.PSCredential($userBox.Text.Trim(), $secure)
        $window.Close()
    })
    $window.Add_ContentRendered({ if ($Username -and -not $LockUsername) { [void]$passwordBox.Focus() } elseif ($LockUsername) { [void]$passwordBox.Focus() } else { [void]$userBox.Focus() } })
    [void](Show-FluentWindowDialog -Window $window)
    return $window.Tag
}

function Show-FluentShareEditor {
    <# .SYNOPSIS
        Add or edit a share. Returns Action (Added, Saved, Deleted) and ShareId, or $null when cancelled.
    #>
    param([string]$ShareId, [switch]$FromSetup)
    $editing = [bool]$ShareId
    $share = $null
    if ($editing) {
        $share = Get-ShareConfiguration -ShareId $ShareId
        if (-not $share) { [void](Show-GuiMessage -Message 'This share no longer exists.' -Title 'Share not found' -Icon Warning); return $null }
    }
    $body = @'
<StackPanel Style="{StaticResource Field}">
  <TextBlock Text="Name" Style="{StaticResource FieldLabel}"/>
  <TextBox x:Name="NameBox"/>
  <TextBlock x:Name="NameBoxError" Style="{StaticResource FieldError}"/>
  <TextBlock Text="A friendly name, such as Office files or Photos." Style="{StaticResource Hint}"/>
</StackPanel>
<StackPanel Style="{StaticResource Field}">
  <TextBlock Text="Network path" Style="{StaticResource FieldLabel}"/>
  <TextBox x:Name="PathBox"/>
  <TextBlock x:Name="PathBoxError" Style="{StaticResource FieldError}"/>
  <TextBlock Text="For example \\server\share or \\192.168.1.100\backup" Style="{StaticResource Hint}"/>
</StackPanel>
<Grid Margin="0,0,0,16">
  <Grid.ColumnDefinitions><ColumnDefinition Width="170"/><ColumnDefinition Width="16"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
  <StackPanel>
    <TextBlock Text="Drive letter" Style="{StaticResource FieldLabel}"/>
    <ComboBox x:Name="DriveBox" DisplayMemberPath="Label" MaxDropDownHeight="320"/>
    <TextBlock x:Name="DriveBoxError" Style="{StaticResource FieldError}"/>
  </StackPanel>
  <StackPanel Grid.Column="2">
    <TextBlock Text="Category" Style="{StaticResource FieldLabel}"/>
    <ComboBox x:Name="CategoryBox" IsEditable="True"/>
  </StackPanel>
</Grid>
<StackPanel Style="{StaticResource Field}">
  <TextBlock Text="Username" Style="{StaticResource FieldLabel}"/>
  <Grid>
    <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
    <ComboBox x:Name="UserBox" IsEditable="True"/>
    <Button x:Name="PasswordButton" Grid.Column="1" Content="Change password..." Margin="8,0,0,0" Visibility="Collapsed"/>
  </Grid>
  <TextBlock x:Name="UserBoxError" Style="{StaticResource FieldError}"/>
  <TextBlock Text="For example john, DOMAIN\john or john@example.com. Shares with the same username share one saved password." Style="{StaticResource Hint}"/>
</StackPanel>
<StackPanel Style="{StaticResource Field}">
  <TextBlock Text="Description (optional)" Style="{StaticResource FieldLabel}"/>
  <TextBox x:Name="DescriptionBox"/>
</StackPanel>
<CheckBox x:Name="EnabledBox" Content="Enabled"/>
<TextBlock Text="Disabled shares are skipped by Connect all and at sign-in." Style="{StaticResource Hint}" Margin="28,0,0,12"/>
'@
    $footer = @'
<Grid>
  <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
  <Button x:Name="DeleteButton" HorizontalAlignment="Left" Visibility="Collapsed">
    <StackPanel Orientation="Horizontal">
      <TextBlock Style="{StaticResource Icon}" Text="&#xE74D;" Margin="0,0,8,0" Foreground="{DynamicResource SystemFillColorCriticalBrush}"/>
      <TextBlock Text="Delete share"/>
    </StackPanel>
  </Button>
  <StackPanel Grid.Column="1" Orientation="Horizontal">
    <Button x:Name="SaveButton" Style="{StaticResource AccentButtonStyle}" IsDefault="True" MinWidth="110"/>
    <Button x:Name="CancelButton" Content="Cancel" IsCancel="True" MinWidth="96" Margin="8,0,0,0"/>
  </StackPanel>
</Grid>
'@
    $title = if ($editing) { "Edit $($share.Name)" } else { 'Add a network share' }
    $subtitle = if ($editing) { $null } else { 'Map a shared folder from a NAS or server to a drive letter.' }
    $window = New-FluentDialog -Title $title -Subtitle $subtitle -Body $body -Footer $footer -Width 560
    $f = @{}
    foreach ($name in 'NameBox', 'PathBox', 'DriveBox', 'CategoryBox', 'UserBox', 'PasswordButton', 'DescriptionBox', 'EnabledBox', 'DeleteButton', 'SaveButton') { $f[$name] = $window.FindName($name) }

    foreach ($category in @(Get-ShareCategories -IncludeSuggestions)) { [void]$f.CategoryBox.Items.Add([string]$category) }
    foreach ($user in @(Get-RecentUsernames)) { [void]$f.UserBox.Items.Add([string]$user) }
    $choices = @(Get-GuiDriveLetterChoices -ShareId $ShareId)
    foreach ($choice in $choices) { [void]$f.DriveBox.Items.Add($choice) }
    if ($editing) {
        $f.NameBox.Text = [string]$share.Name
        $f.PathBox.Text = [string]$share.SharePath
        $f.UserBox.Text = [string]$share.Username
        $f.DescriptionBox.Text = [string]$share.Description
        $f.CategoryBox.Text = if ($share.PSObject.Properties['Category'] -and $share.Category) { [string]$share.Category } else { 'General' }
        $f.EnabledBox.IsChecked = [bool]$share.Enabled
        $current = @($choices | Where-Object { $_.Letter -eq [string]$share.DriveLetter })[0]
        if (-not $current -and $share.DriveLetter) {
            $current = [PSCustomObject]@{ Letter = [string]$share.DriveLetter; Label = "$($share.DriveLetter):"; InUse = $false }
            [void]$f.DriveBox.Items.Insert(0, $current)
        }
        $f.DriveBox.SelectedItem = $current
        $f.SaveButton.Content = 'Save'
        $f.PasswordButton.Visibility = 'Visible'
        if (-not $FromSetup) { $f.DeleteButton.Visibility = 'Visible' }
    } else {
        $f.CategoryBox.Text = 'General'
        $f.EnabledBox.IsChecked = $true
        $f.DriveBox.SelectedItem = @($choices | Where-Object { -not $_.InUse } | Select-Object -Last 1)[0]
        $f.SaveButton.Content = 'Add share'
    }
    $window.Tag = $null

    $f.PasswordButton.Add_Click({
        if ([string]::IsNullOrWhiteSpace($f.UserBox.Text)) { Set-FluentDialogError -Window $window -Message 'Enter or choose a username first.' -Focus $f.UserBox; return }
        if (Confirm-ShareCredential -Username $f.UserBox.Text.Trim() -Gui -ReplaceExisting -ShareId $ShareId) {
            Set-FluentDialogError -Window $window -Message $null
            [void](Show-GuiMessage -Message 'Password saved. Other changes are saved when you choose Save.' -Title 'Password saved')
        }
    })
    $f.DeleteButton.Add_Click({
        $answer = Show-GuiMessage -Message "Delete '$($share.Name)'? The drive is not disconnected." -Title 'Delete share' -Buttons YesNo -Icon Warning -YesText 'Delete' -NoText 'Cancel' -DefaultButton Second
        if ($answer -ne 'Yes') { return }
        Remove-ShareConfiguration -ShareId $ShareId
        $window.Tag = [PSCustomObject]@{ Action = 'Deleted'; ShareId = $ShareId }
        $window.Close()
    })
    # A field's mark clears as soon as it is changed.
    $clearMark = [System.Windows.Controls.TextChangedEventHandler]{ param($source) Set-FluentFieldError -Window $window -Field $source }
    foreach ($box in $f.NameBox, $f.PathBox, $f.UserBox) { $box.AddHandler([System.Windows.Controls.Primitives.TextBoxBase]::TextChangedEvent, $clearMark) }
    $f.DriveBox.Add_SelectionChanged({ param($source) Set-FluentFieldError -Window $window -Field $source })
    $f.SaveButton.Add_Click({
        $drive = if ($f.DriveBox.SelectedItem) { [string]$f.DriveBox.SelectedItem.Letter } else { '' }
        Set-FluentDialogError -Window $window -Message $null
        # Mark every empty required field at once, then the first problem found by the full check.
        $marked = New-Object System.Collections.Generic.List[object]
        foreach ($required in @(
                @{ Box = $f.NameBox; Empty = [string]::IsNullOrWhiteSpace($f.NameBox.Text); Message = 'Enter a name for the share.' },
                @{ Box = $f.PathBox; Empty = [string]::IsNullOrWhiteSpace($f.PathBox.Text); Message = 'Enter the network path, for example \\server\share.' },
                @{ Box = $f.DriveBox; Empty = -not $drive; Message = 'Choose a drive letter.' },
                @{ Box = $f.UserBox; Empty = [string]::IsNullOrWhiteSpace($f.UserBox.Text); Message = 'Enter the username for this share.' })) {
            if ($required.Empty) { Set-FluentFieldError -Window $window -Field $required.Box -Message $required.Message; $marked.Add($required.Box) }
            else { Set-FluentFieldError -Window $window -Field $required.Box }
        }
        if ($marked.Count -eq 0) {
            $mode = if ($editing) { 'Edit' } else { 'Add' }
            $check = Test-GuiShareInput -Mode $mode -ShareId $ShareId -Name $f.NameBox.Text -Path $f.PathBox.Text -DriveLetter $drive -Username $f.UserBox.Text
            if ($check.Cancelled) { [void]$f.PathBox.Focus(); return }
            if ($check.Error) {
                $target = switch ($check.Field) { 'Name' { $f.NameBox } 'Path' { $f.PathBox } 'Drive' { $f.DriveBox } default { $f.UserBox } }
                Set-FluentFieldError -Window $window -Field $target -Message $check.Error
                $marked.Add($target)
            }
        }
        if ($marked.Count -gt 0) {
            $marked[0].BringIntoView()
            [void]$marked[0].Focus()
            return
        }
        $f.PathBox.Text = $check.Path
        $username = $f.UserBox.Text.Trim()
        $category = $f.CategoryBox.Text.Trim()
        $enabled = [bool]$f.EnabledBox.IsChecked
        if ($editing) {
            if (-not (Confirm-ShareCredential -Username $username -Gui -KeepExisting -ShareId $ShareId)) { return }
            $saved = Update-ShareConfiguration -ShareId $ShareId -Name $f.NameBox.Text.Trim() -SharePath $check.Path -DriveLetter $drive.ToUpperInvariant() `
                -Username $username -Description $f.DescriptionBox.Text -Enabled $enabled
            if (-not $saved) { return }
            if ($category) { [void](Set-ShareCategory -ShareId $ShareId -Category $category) }
            $window.Tag = [PSCustomObject]@{ Action = 'Saved'; ShareId = $ShareId }
        } else {
            if (-not (Confirm-ShareCredential -Username $username -Gui)) { return }
            $added = Add-ShareConfiguration -Name $f.NameBox.Text.Trim() -SharePath $check.Path -DriveLetter $drive.ToUpperInvariant() `
                -Username $username -Description $f.DescriptionBox.Text -Enabled $enabled
            if (-not $added) { return }
            if ($category) { [void](Set-ShareCategory -ShareId $added.Id -Category $category) }
            $window.Tag = [PSCustomObject]@{ Action = 'Added'; ShareId = [string]$added.Id }
        }
        $window.Close()
    })
    $window.Add_ContentRendered({ [void]$f.NameBox.Focus(); $f.NameBox.SelectAll() })
    [void](Show-FluentWindowDialog -Window $window)
    return $window.Tag
}

function Show-FluentPreferencesForm {
    <# .SYNOPSIS
        Fluent version of Show-PreferencesForm. Returns the preference object, or $null when cancelled.
    #>
    param([PSCustomObject]$CurrentPrefs, [bool]$IsInitial)
    $read = { param($Name, $Default) if ($CurrentPrefs -and $CurrentPrefs.PSObject.Properties[$Name] -and $null -ne $CurrentPrefs.$Name) { $CurrentPrefs.$Name } else { $Default } }
    $prefs = [PSCustomObject]@{
        UnmapOldMapping = [bool](& $read 'UnmapOldMapping' $false)
        PreferredMode = [string](& $read 'PreferredMode' 'Prompt')
        PersistentMapping = [bool](& $read 'PersistentMapping' $false)
        KeepConnected = [bool](& $read 'KeepConnected' $false)
        Theme = [string](& $read 'Theme' 'Classic')
        FluentStyle = [bool](& $read 'FluentStyle' $true)
        SyncShareNameToDriveLabel = [bool](& $read 'SyncShareNameToDriveLabel' $true)
        UncProbeTimeoutSeconds = [int](& $read 'UncProbeTimeoutSeconds' 3)
        NetUseTimeoutSeconds = [int](& $read 'NetUseTimeoutSeconds' 15)
    }
    $card = {
        param($Title, $Description, $Control)
        @"
<Border Style="{StaticResource Card}">
  <Grid>
    <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
    <StackPanel Margin="0,0,16,0" VerticalAlignment="Center">
      <TextBlock Text="$(ConvertTo-XmlText $Title)"/>
      <TextBlock Text="$(ConvertTo-XmlText $Description)" Style="{StaticResource Hint}" Margin="0,2,0,0"/>
    </StackPanel>
    <ContentControl Grid.Column="1" VerticalAlignment="Center">$Control</ContentControl>
  </Grid>
</Border>
"@
    }
    $body = '<TextBlock Text="Connections" Style="{StaticResource Section}" Margin="0,0,0,8"/>' +
        (& $card 'Reconnect at sign-in' 'Map drives persistently so Windows reconnects them when you sign in.' '<CheckBox x:Name="PersistBox" MinWidth="0"/>') +
        (& $card 'Reconnect dropped drives' 'While Share Manager is open, reconnect drives that drop, for example after sleep or a VPN change. Drives you disconnect here stay disconnected.' '<CheckBox x:Name="KeepBox" MinWidth="0"/>') +
        (& $card 'Replace an existing mapping' 'If the drive letter is already mapped, disconnect it before connecting.' '<CheckBox x:Name="UnmapBox" MinWidth="0"/>') +
        (& $card 'Show share names in Explorer' 'Label mapped drives with the share name.' '<CheckBox x:Name="SyncBox" MinWidth="0"/>') +
        (& $card 'Reachability check' 'Seconds to wait when checking whether a server responds (1-30).' '<TextBox x:Name="ProbeBox" Width="72" TextAlignment="Right"/>') +
        (& $card 'Connection timeout' 'Seconds to wait for Windows to map a drive (5-120).' '<TextBox x:Name="NetUseBox" Width="72" TextAlignment="Right"/>') +
        '<TextBlock Text="Startup" Style="{StaticResource Section}"/>' +
        (& $card 'Start Share Manager in' 'Used when Share Manager starts without a mode.' '<ComboBox x:Name="ModeBox" Width="170"><ComboBoxItem Content="Ask each time" Tag="Prompt"/><ComboBoxItem Content="Window (GUI)" Tag="GUI"/><ComboBoxItem Content="Terminal (CLI)" Tag="CLI"/></ComboBox>')
    if (-not $IsInitial) {
        $body += '<TextBlock Text="Appearance" Style="{StaticResource Section}"/>' +
            (& $card 'Theme' 'Changes apply after a restart.' '<ComboBox x:Name="ThemeBox" Width="170"><ComboBoxItem Content="Modern" Tag="Modern"/><ComboBoxItem Content="Classic" Tag="Classic"/></ComboBox>') +
            (& $card 'Windows 11 style' 'Modern uses this design when PowerShell 7.5 or later is available. Turn it off to keep Modern in the standard Windows style.' '<CheckBox x:Name="FluentBox" MinWidth="0"/>') +
            '<TextBlock x:Name="HostText" Style="{StaticResource Hint}" Margin="2,4,0,0"/>' +
            '<Button x:Name="PwshButton" HorizontalAlignment="Left" Margin="0,8,0,0" Visibility="Collapsed"/>'
    }
    $body += @"
<TextBlock Text="Shortcut" Style="{StaticResource Section}"/>
<Border Style="{StaticResource Card}">
  <Grid>
    <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
    <StackPanel Margin="0,0,16,0" VerticalAlignment="Center">
      <TextBlock Text="Desktop shortcut"/>
      <TextBlock x:Name="ShortcutText" Style="{StaticResource Hint}" TextWrapping="Wrap" Margin="0,2,0,0"/>
    </StackPanel>
    <Button x:Name="ShortcutButton" Grid.Column="1" VerticalAlignment="Center" MinWidth="96"/>
  </Grid>
</Border>
"@
    $footer = @'
<StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
  <Button x:Name="SaveButton" Content="Save" Style="{StaticResource AccentButtonStyle}" IsDefault="True" MinWidth="96"/>
  <Button x:Name="CancelButton" Content="Cancel" IsCancel="True" MinWidth="96" Margin="8,0,0,0"/>
</StackPanel>
'@
    $window = New-FluentDialog -Title 'Preferences' -Body $body -Footer $footer -Width 600 -MaxHeight 860
    $c = @{}
    foreach ($name in 'PersistBox', 'UnmapBox', 'SyncBox', 'KeepBox', 'ProbeBox', 'NetUseBox', 'ModeBox', 'ThemeBox', 'FluentBox', 'HostText', 'PwshButton', 'CancelButton', 'ShortcutText', 'ShortcutButton') { $c[$name] = $window.FindName($name) }
    $showShortcutState = {
        $view = Get-DesktopShortcutView -Status (Get-DesktopShortcutStatus)
        $c.ShortcutText.Text = $view.Text
        $c.ShortcutButton.Content = $view.ButtonText
        $c.ShortcutButton.Tag = $view.Action
    }
    & $showShortcutState
    $c.ShortcutButton.Add_Click({
        $message = Invoke-DesktopShortcutAction -Action ([string]$c.ShortcutButton.Tag)
        & $showShortcutState
        if ($message -match 'could not') { Set-FluentDialogError -Window $window -Message $message }
        else { $c.ShortcutText.Text = "$message $($c.ShortcutText.Text)" }
    })
    $c.PersistBox.IsChecked = $prefs.PersistentMapping
    $c.UnmapBox.IsChecked = $prefs.UnmapOldMapping
    $c.SyncBox.IsChecked = $prefs.SyncShareNameToDriveLabel
    $c.KeepBox.IsChecked = $prefs.KeepConnected
    $c.ProbeBox.Text = [string]$prefs.UncProbeTimeoutSeconds
    $c.NetUseBox.Text = [string]$prefs.NetUseTimeoutSeconds
    $c.ModeBox.SelectedItem = @($c.ModeBox.Items | Where-Object { $_.Tag -eq $prefs.PreferredMode })[0]
    if (-not $c.ModeBox.SelectedItem) { $c.ModeBox.SelectedIndex = 0 }
    if ($IsInitial) { $c.CancelButton.Visibility = 'Collapsed' }
    if ($c.ThemeBox) {
        $c.ThemeBox.SelectedIndex = if ($prefs.Theme -eq 'Modern') { 0 } else { 1 }
        $c.FluentBox.IsChecked = $prefs.FluentStyle
        # The Windows 11 style is part of Modern; with Classic the whole row is unavailable.
        $showFluentRow = {
            $c.FluentBox.IsEnabled = [string]$c.ThemeBox.SelectedItem.Tag -eq 'Modern'
            $c.FluentBox.Parent.Parent.Children[0].Opacity = if ($c.FluentBox.IsEnabled) { 1.0 } else { $script:FLUENT_DISABLED_OPACITY }
        }
        & $showFluentRow
        $c.ThemeBox.Add_SelectionChanged({ & $showFluentRow; & $showFluentChoice })
        $c.FluentBox.Add_Click({ & $showFluentChoice })
        $requirement = Get-FluentRequirement
        $pwsh = $null
        if ($script:GuiFlavor -eq 'Fluent') {
            $c.HostText.Text = "Running the Windows 11 interface on PowerShell $($PSVersionTable.PSVersion.Major).$($PSVersionTable.PSVersion.Minor)."
        } else {
            $pwsh = Get-PowerShell7Installation
            if ($pwsh -and $pwsh.Version -ge $requirement.PowerShell) {
                $c.HostText.Text = "Modern opens the Windows 11 interface (PowerShell $($pwsh.Version))."
            } else {
                $c.HostText.Text = if ($pwsh) { "The Windows 11 interface needs PowerShell 7.5 or later (found $($pwsh.Version))." } else { 'The Windows 11 interface needs PowerShell 7.5 or later.' }
                $c.PwshButton.Content = if ($pwsh) { 'Update PowerShell 7...' } else { 'Install PowerShell 7...' }
                $c.PwshButton.Tag = if ($pwsh) { 'Upgrade' } else { 'Install' }
                $c.PwshButton.Visibility = 'Visible'
            }
        }
        $hostState = @{ Text = $c.HostText.Text; ShowButton = ($c.PwshButton.Visibility -eq 'Visible') }
        $showFluentChoice = {
            $on = [bool]$c.FluentBox.IsChecked -or [string]$c.ThemeBox.SelectedItem.Tag -ne 'Modern'
            $c.HostText.Text = if ($on) { $hostState.Text } else { 'Modern uses the standard Windows style.' }
            $c.PwshButton.Visibility = if ($on -and $hostState.ShowButton) { 'Visible' } else { 'Collapsed' }
        }
        & $showFluentChoice
        $c.PwshButton.Add_Click({
            if (Invoke-PowerShell7Setup -Upgrade:($c.PwshButton.Tag -eq 'Upgrade')) {
                $script:PowerShell7InstalledThisSession = $true
                $hostState.Text = 'PowerShell 7 is ready. Save, then restart to use it.'
                $hostState.ShowButton = $false
                $c.FluentBox.IsChecked = $true
                $c.ThemeBox.SelectedIndex = 0
                & $showFluentChoice
            }
        })
    }
    $window.Tag = $null
    $window.FindName('SaveButton').Add_Click({
        $probe = 0; $netUse = 0
        if (-not [int]::TryParse($c.ProbeBox.Text.Trim(), [ref]$probe) -or $probe -lt 1 -or $probe -gt 30) {
            Set-FluentDialogError -Window $window -Message 'Reachability check: enter a whole number of seconds from 1 to 30.' -Focus $c.ProbeBox; return
        }
        if (-not [int]::TryParse($c.NetUseBox.Text.Trim(), [ref]$netUse) -or $netUse -lt 5 -or $netUse -gt 120) {
            Set-FluentDialogError -Window $window -Message 'Connection timeout: enter a whole number of seconds from 5 to 120.' -Focus $c.NetUseBox; return
        }
        $prefs.PersistentMapping = [bool]$c.PersistBox.IsChecked
        $prefs.UnmapOldMapping = [bool]$c.UnmapBox.IsChecked
        $prefs.SyncShareNameToDriveLabel = [bool]$c.SyncBox.IsChecked
        $prefs.KeepConnected = [bool]$c.KeepBox.IsChecked
        $prefs.UncProbeTimeoutSeconds = $probe
        $prefs.NetUseTimeoutSeconds = $netUse
        $prefs.PreferredMode = [string]$c.ModeBox.SelectedItem.Tag
        if ($c.ThemeBox) { $prefs.Theme = [string]$c.ThemeBox.SelectedItem.Tag; $prefs.FluentStyle = [bool]$c.FluentBox.IsChecked }
        $window.Tag = $prefs
        $window.Close()
    })
    [void](Show-FluentWindowDialog -Window $window)
    return $window.Tag
}

function New-FluentOptionButtonXaml {
    <# .SYNOPSIS
        XAML for a large button with an icon, a title and a description. Glyph is an XML character reference.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Glyph,
        [Parameter(Mandatory = $true)][string]$Title,
        [Parameter(Mandatory = $true)][string]$Description,
        [string]$Margin = '0,0,0,8'
    )
    return @"
<Button x:Name="$Name" HorizontalAlignment="Stretch" HorizontalContentAlignment="Stretch" VerticalContentAlignment="Top" Padding="16,12" Margin="$Margin">
  <Grid>
    <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
    <TextBlock Style="{StaticResource Icon}" Text="$Glyph" FontSize="20" Margin="0,0,16,0" VerticalAlignment="Top"/>
    <StackPanel Grid.Column="1">
      <TextBlock Text="$(ConvertTo-XmlText $Title)" FontWeight="SemiBold"/>
      <TextBlock Text="$(ConvertTo-XmlText $Description)" Style="{StaticResource Hint}" Margin="0,2,0,0"/>
    </StackPanel>
  </Grid>
</Button>
"@
}

function Show-FluentBackupDialog {
    <# .SYNOPSIS
        Export, merge or replace the share configuration. Returns $true when shares changed.
    #>
    $option = { param($Name, $Glyph, $Title, $Description) New-FluentOptionButtonXaml -Name $Name -Glyph $Glyph -Title $Title -Description $Description }
    $body = (& $option 'ExportButton' '&#xEDE1;' 'Export configuration' 'Save all shares and preferences to a file. Passwords are not included.') +
        (& $option 'MergeButton' '&#xE8B5;' 'Import and merge' 'Add shares from a backup file and update shares that already exist.') +
        (& $option 'ReplaceButton' '&#xE895;' 'Import and replace' 'Replace all current shares with the ones in a backup file.')
    $footer = '<Button x:Name="CloseButton" Content="Close" IsCancel="True" IsDefault="True" MinWidth="96" HorizontalAlignment="Right"/>'
    $window = New-FluentDialog -Title 'Backup and restore' -Subtitle 'Backups contain shares and preferences. Restored shares need their passwords again.' -Body $body -Footer $footer -Width 540
    $window.Tag = $false
    $pickFile = {
        param([switch]$Save)
        $dialog = if ($Save) { New-Object Microsoft.Win32.SaveFileDialog } else { New-Object Microsoft.Win32.OpenFileDialog }
        $dialog.Filter = 'JSON files (*.json)|*.json|All files (*.*)|*.*'
        if ($Save) { $dialog.DefaultExt = 'json'; $dialog.FileName = "ShareManager_Backup_$(Get-Date -Format 'yyyyMMdd_HHmmss').json" }
        if ($dialog.ShowDialog($window)) { return $dialog.FileName }
        return $null
    }
    $import = {
        param([bool]$Merge)
        $path = & $pickFile
        if (-not $path) { return }
        $result = Import-ShareConfiguration -ImportPath $path -Merge $Merge
        if (-not $result.Success) { return }
        Clear-ConfigCache
        $window.Tag = $true
        $message = if ($Merge) {
            $text = "Added $($result.Added) share(s)."
            if ($result.Skipped -gt 0) { $text += " Updated $($result.Skipped) existing share(s)." }
            $text
        } else { "Imported $($result.Added) share(s)." }
        [void](Show-GuiMessage -Message $message -Title $(if ($Merge) { 'Import complete' } else { 'Configuration replaced' }))
        $window.Close()
    }
    $window.FindName('ExportButton').Add_Click({
        $path = & $pickFile -Save
        if ($path -and (Export-ShareConfiguration -ExportPath $path)) {
            [void](Show-GuiMessage -Message "Configuration saved to:`n$path" -Title 'Export complete')
        }
    })
    $window.FindName('MergeButton').Add_Click({ & $import $true })
    $window.FindName('ReplaceButton').Add_Click({
        $answer = Show-GuiMessage -Message 'All current shares will be removed and replaced with the shares in the backup file.' -Title 'Replace all shares?' `
            -Buttons YesNo -Icon Warning -YesText 'Choose file...' -NoText 'Cancel' -DefaultButton Second
        if ($answer -eq 'Yes') { & $import $false }
    })
    [void](Show-FluentWindowDialog -Window $window)
    return [bool]$window.Tag
}

function Show-FluentFirstRunChoice {
    <# .SYNOPSIS
        Fluent version of the first-setup window. Returns Action (Add, Restore, Edit, Remove,
        Preferences, Finish or Cancel) and, for Edit and Remove, ShareId.
    #>
    param([PSCustomObject]$Preferences, [string]$PreferredShareId)
    $shares = @(Get-ShareConfiguration)
    $mode = if ($Preferences) { [string]$Preferences.PreferredMode } else { 'GUI' }
    $modeText = switch ($mode) { 'CLI' { 'Opens in the terminal (CLI)' } 'Prompt' { 'Asks for GUI or CLI at start' } default { 'Opens in a window (GUI)' } }
    $themeText = if ($Preferences -and $Preferences.Theme -eq 'Classic') { 'Classic theme' } else { 'Modern theme' }

    $body = '<UniformGrid Columns="2">' +
        (New-FluentOptionButtonXaml -Name 'AddButton' -Glyph '&#xE710;' -Title 'Add a share' -Description 'Map a network folder to a drive letter.' -Margin '0,0,4,0') +
        (New-FluentOptionButtonXaml -Name 'RestoreButton' -Glyph '&#xE777;' -Title 'Restore a backup' -Description 'Import shares from a Share Manager backup.' -Margin '4,0,0,0') +
        '</UniformGrid>' + @'
<Grid Margin="0,20,0,8">
  <TextBlock Text="Your shares" FontWeight="SemiBold"/>
  <TextBlock x:Name="CountText" HorizontalAlignment="Right" FontSize="12" VerticalAlignment="Center" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
</Grid>
'@
    if ($shares.Count -gt 0) {
        $body += @'
<Border Style="{StaticResource Card}" Padding="4">
  <ListView x:Name="ShareList" SelectionMode="Single" BorderThickness="0" Background="Transparent" MaxHeight="190">
    <ListView.View>
      <GridView>
        <GridViewColumn Header="Name" Width="170" DisplayMemberBinding="{Binding Name}"/>
        <GridViewColumn Header="Drive" Width="70" DisplayMemberBinding="{Binding Drive}"/>
        <GridViewColumn Header="Network path" Width="240" DisplayMemberBinding="{Binding Path}"/>
      </GridView>
    </ListView.View>
  </ListView>
</Border>
<StackPanel Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,8,0,0">
  <Button x:Name="EditButton" MinWidth="96">
    <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE70F;" Margin="0,0,8,0"/><TextBlock Text="Edit..."/></StackPanel>
  </Button>
  <Button x:Name="RemoveButton" MinWidth="96" Margin="8,0,0,0">
    <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE74D;" Margin="0,0,8,0"/><TextBlock Text="Remove"/></StackPanel>
  </Button>
</StackPanel>
'@
    } else {
        $body += @'
<Border Style="{StaticResource Card}" Padding="16,14">
  <StackPanel Orientation="Horizontal">
    <TextBlock Style="{StaticResource Icon}" Text="&#xE8B7;" FontSize="18" Margin="0,0,12,0" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
    <TextBlock Text="No shares yet. You can finish setup now and add them later." TextWrapping="Wrap" VerticalAlignment="Center" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
  </StackPanel>
</Border>
'@
    }
    $body += @'
<TextBlock Text="Preferences" Style="{StaticResource Section}" Margin="0,20,0,8"/>
<Border Style="{StaticResource Card}">
  <Grid>
    <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
    <StackPanel Margin="0,0,16,0" VerticalAlignment="Center">
      <TextBlock x:Name="ModeText"/>
      <TextBlock x:Name="ThemeText" Style="{StaticResource Hint}" Margin="0,2,0,0"/>
    </StackPanel>
    <Button x:Name="PrefButton" Grid.Column="1" Content="Change..." MinWidth="96" VerticalAlignment="Center"/>
  </Grid>
</Border>
'@
    $footer = @'
<StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
  <Button x:Name="FinishButton" Content="Finish setup" Style="{StaticResource AccentButtonStyle}" MinWidth="120"/>
  <Button x:Name="CancelButton" Content="Cancel" IsCancel="True" MinWidth="96" Margin="8,0,0,0"/>
</StackPanel>
'@
    $window = New-FluentDialog -Title 'Set up Share Manager' -Subtitle 'Add the network shares you use, or restore them from a backup. You can change everything later.' `
        -Body $body -Footer $footer -Width 580 -MaxHeight 820
    # First setup has no main window yet: keep it reachable from the taskbar.
    $window.ShowInTaskbar = $true
    $window.Title = "Share Manager v$version - First setup"
    $c = @{}
    foreach ($name in 'AddButton', 'RestoreButton', 'CountText', 'ShareList', 'EditButton', 'RemoveButton', 'ModeText', 'ThemeText', 'PrefButton', 'FinishButton') { $c[$name] = $window.FindName($name) }
    $c.CountText.Text = "$($shares.Count) configured"
    $c.ModeText.Text = $modeText
    $c.ThemeText.Text = $themeText
    # With nothing added yet, Enter adds a share; afterwards it finishes setup.
    if ($shares.Count -gt 0) { $c.FinishButton.IsDefault = $true } else { $c.AddButton.IsDefault = $true }

    $choose = { param([string]$Action, [string]$ShareId) $window.Tag = [PSCustomObject]@{ Action = $Action; ShareId = $ShareId }; $window.Close() }
    $c.AddButton.Add_Click({ & $choose 'Add' })
    $c.RestoreButton.Add_Click({ & $choose 'Restore' })
    $c.PrefButton.Add_Click({ & $choose 'Preferences' })
    $c.FinishButton.Add_Click({ & $choose 'Finish' })
    if ($c.ShareList) {
        $rows = @($shares | ForEach-Object { [PSCustomObject]@{ Id = [string]$_.Id; Name = [string]$_.Name; Drive = "$($_.DriveLetter):"; Path = [string]$_.SharePath } })
        $c.ShareList.ItemsSource = $rows
        $preferred = @($rows | Where-Object { $_.Id -eq $PreferredShareId })[0]
        $c.ShareList.SelectedItem = if ($preferred) { $preferred } else { $rows[-1] }
        $updateButtons = { $has = $null -ne $c.ShareList.SelectedItem; $c.EditButton.IsEnabled = $has; $c.RemoveButton.IsEnabled = $has }
        & $updateButtons
        $c.ShareList.Add_SelectionChanged({ & $updateButtons })
        $c.ShareList.Add_MouseDoubleClick({ if ($c.ShareList.SelectedItem) { & $choose 'Edit' $c.ShareList.SelectedItem.Id } })
        $c.EditButton.Add_Click({ if ($c.ShareList.SelectedItem) { & $choose 'Edit' $c.ShareList.SelectedItem.Id } })
        $c.RemoveButton.Add_Click({ if ($c.ShareList.SelectedItem) { & $choose 'Remove' $c.ShareList.SelectedItem.Id } })
    }
    $window.Add_Closing({
        param($closingWindow, $e)
        $null = $closingWindow
        if ((-not $window.Tag -or $window.Tag.Action -eq 'Cancel') -and $shares.Count -gt 0) {
            $answer = Show-GuiMessage -Message 'Shares you added are saved. Setup will resume the next time you open Share Manager.' -Title 'Close setup?' `
                -Buttons YesNo -Icon Question -YesText 'Close setup' -NoText 'Keep going'
            if ($answer -ne 'Yes') { $e.Cancel = $true; return }
        }
        if (-not $window.Tag) { $window.Tag = [PSCustomObject]@{ Action = 'Cancel'; ShareId = $null } }
    })
    $window.Add_ContentRendered({
        # The first window after the startup window: take the front, then close that one.
        $window.Activate() | Out-Null
        [void](Set-GuiForeground -Handle (New-Object System.Windows.Interop.WindowInteropHelper($window)).Handle)
        Complete-StartupSplash
    })
    [void](Show-FluentWindowDialog -Window $window)
    return $window.Tag
}


function Show-FluentCredentialCenter {
    <# .SYNOPSIS
        Manage saved credentials and credential backups.
    #>
    param([ValidateSet('Credentials', 'Backup')][string]$StartPage = 'Credentials')
    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Credential Center" Width="820" Height="580" MinWidth="420" MinHeight="460"
        ShowInTaskbar="False" ThemeMode="System" FontSize="14">
  <Window.Resources>
    <Style x:Key="Icon" TargetType="TextBlock">
      <Setter Property="FontFamily" Value="Segoe Fluent Icons, Segoe MDL2 Assets"/>
      <Setter Property="VerticalAlignment" Value="Center"/>
    </Style>
    <Style x:Key="Hint" TargetType="TextBlock">
      <Setter Property="FontSize" Value="12"/>
      <Setter Property="TextWrapping" Value="Wrap"/>
      <Setter Property="Foreground" Value="{DynamicResource TextFillColorSecondaryBrush}"/>
    </Style>
  </Window.Resources>
  <Grid Margin="24,20,24,16">
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <StackPanel>
      <TextBlock Text="Credential Center" FontSize="20" FontWeight="SemiBold"/>
      <TextBlock Text="Passwords are encrypted with Windows DPAPI for your account on this PC. Shares with the same username use one saved password."
                 Style="{StaticResource Hint}" FontSize="14" Margin="0,4,0,12"/>
    </StackPanel>
    <TabControl x:Name="Tabs" Grid.Row="1">
      <TabItem x:Name="CredentialsTab" Header="Saved credentials">
        <Grid Margin="0,12,0,0">
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
          <Grid x:Name="ToolbarGrid" Margin="0,0,0,8">
            <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
            <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
            <StackPanel x:Name="ToolbarButtons" Orientation="Horizontal">
              <Button x:Name="AddButton" Style="{StaticResource AccentButtonStyle}" Margin="0,0,8,0">
                <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE710;" Margin="0,0,8,0"/><TextBlock Text="Add"/></StackPanel>
              </Button>
              <Button x:Name="UpdateButton" Margin="0,0,8,0">
                <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8AC;" Margin="0,0,8,0"/><TextBlock Text="Change password"/></StackPanel>
              </Button>
              <Button x:Name="RemoveButton" Margin="0,0,8,0">
                <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE74D;" Margin="0,0,8,0"/><TextBlock Text="Remove"/></StackPanel>
              </Button>
              <Button x:Name="UnusedButton" ToolTip="Remove credentials that no share uses">
                <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE894;" Margin="0,0,8,0"/><TextBlock Text="Remove unused"/></StackPanel>
              </Button>
            </StackPanel>
            <Grid x:Name="SearchGrid" Grid.Column="1" Width="220" Margin="16,0,0,0">
              <TextBox x:Name="SearchBox" Padding="34,6,10,6" VerticalContentAlignment="Center" ToolTip="Search usernames"/>
              <TextBlock Style="{StaticResource Icon}" Text="&#xE721;" Margin="12,0,0,0" HorizontalAlignment="Left" IsHitTestVisible="False" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
              <TextBlock x:Name="SearchHint" Text="Search usernames" Margin="36,0,0,0" VerticalAlignment="Center" IsHitTestVisible="False" Foreground="{DynamicResource TextFillColorTertiaryBrush}"/>
            </Grid>
          </Grid>
          <Border Grid.Row="1" CornerRadius="8" BorderThickness="1"
                  Background="{DynamicResource CardBackgroundFillColorDefaultBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
            <Grid>
              <ListView x:Name="CredentialList" SelectionMode="Single" BorderThickness="0" Background="Transparent" Margin="4">
                <ListView.ContextMenu>
                  <ContextMenu>
                    <MenuItem x:Name="CtxUpdate" Header="Change password..."/>
                    <MenuItem x:Name="CtxRemove" Header="Remove"/>
                  </ContextMenu>
                </ListView.ContextMenu>
                <ListView.View>
                  <GridView>
                    <GridViewColumn Header="Username" Width="240">
                      <GridViewColumn.CellTemplate><DataTemplate><TextBlock Text="{Binding Username}" FontWeight="SemiBold" Opacity="{Binding RowOpacity}"/></DataTemplate></GridViewColumn.CellTemplate>
                    </GridViewColumn>
                    <GridViewColumn Header="Used by" Width="330">
                      <GridViewColumn.CellTemplate><DataTemplate><TextBlock Text="{Binding UsedBy}" TextTrimming="CharacterEllipsis" Opacity="{Binding RowOpacity}" ToolTip="{Binding UsedBy}"/></DataTemplate></GridViewColumn.CellTemplate>
                    </GridViewColumn>
                    <GridViewColumn Header="Encryption" Width="110">
                      <GridViewColumn.CellTemplate><DataTemplate><TextBlock Text="{Binding Encryption}" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/></DataTemplate></GridViewColumn.CellTemplate>
                    </GridViewColumn>
                  </GridView>
                </ListView.View>
              </ListView>
              <TextBlock x:Name="EmptyText" HorizontalAlignment="Center" VerticalAlignment="Center" Visibility="Collapsed"
                         Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
            </Grid>
          </Border>
          <TextBlock x:Name="DetailText" Grid.Row="2" Style="{StaticResource Hint}" FontSize="13" Margin="2,8,0,0"/>
        </Grid>
      </TabItem>
      <TabItem x:Name="BackupTab" Header="Backup">
        <StackPanel Margin="0,12,0,0">
          <TextBlock Text="Credential backups stay encrypted and can only be restored by this Windows account on this PC."
                     Style="{StaticResource Hint}" FontSize="14" Margin="0,0,0,12"/>
          <Button x:Name="ExportButton" HorizontalAlignment="Stretch" HorizontalContentAlignment="Stretch" Padding="16,12" Margin="0,0,0,8">
            <Grid>
              <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
              <TextBlock Style="{StaticResource Icon}" Text="&#xEDE1;" FontSize="20" Margin="0,0,16,0"/>
              <StackPanel Grid.Column="1"><TextBlock Text="Export credentials" FontWeight="SemiBold"/><TextBlock Text="Save a copy of the encrypted credential store." Style="{StaticResource Hint}"/></StackPanel>
            </Grid>
          </Button>
          <Button x:Name="MergeButton" HorizontalAlignment="Stretch" HorizontalContentAlignment="Stretch" Padding="16,12" Margin="0,0,0,8">
            <Grid>
              <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
              <TextBlock Style="{StaticResource Icon}" Text="&#xE8B5;" FontSize="20" Margin="0,0,16,0"/>
              <StackPanel Grid.Column="1"><TextBlock Text="Import and merge" FontWeight="SemiBold"/><TextBlock Text="Add usernames from a backup and keep the ones you have." Style="{StaticResource Hint}"/></StackPanel>
            </Grid>
          </Button>
          <Button x:Name="ReplaceButton" HorizontalAlignment="Stretch" HorizontalContentAlignment="Stretch" Padding="16,12" Margin="0,0,0,8">
            <Grid>
              <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
              <TextBlock Style="{StaticResource Icon}" Text="&#xE895;" FontSize="20" Margin="0,0,16,0"/>
              <StackPanel Grid.Column="1"><TextBlock Text="Import and replace" FontWeight="SemiBold"/><TextBlock Text="Replace every saved credential with the ones in a backup." Style="{StaticResource Hint}"/></StackPanel>
            </Grid>
          </Button>
          <Button x:Name="FolderButton" HorizontalAlignment="Left" Margin="0,8,0,0">
            <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE838;" Margin="0,0,8,0"/><TextBlock Text="Open data folder"/></StackPanel>
          </Button>
        </StackPanel>
      </TabItem>
    </TabControl>
    <Grid Grid.Row="2" Margin="0,16,0,0">
      <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
      <TextBlock x:Name="SummaryText" Style="{StaticResource Hint}" VerticalAlignment="Center"/>
      <Button x:Name="CloseButton" Grid.Column="1" Content="Close" IsCancel="True" MinWidth="96"/>
    </Grid>
  </Grid>
</Window>
'@
    $window = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $c = @{}
    foreach ($name in 'Tabs', 'BackupTab', 'SearchHint', 'AddButton', 'UpdateButton', 'RemoveButton', 'UnusedButton', 'SearchBox', 'CredentialList', 'CtxUpdate', 'CtxRemove',
            'EmptyText', 'DetailText', 'ExportButton', 'MergeButton', 'ReplaceButton', 'FolderButton', 'SummaryText', 'CloseButton') {
        $c[$name] = $window.FindName($name)
    }

    # Narrow windows (portrait screens): the search box moves below the buttons, the buttons drop
    # their labels when even they do not fit, and the columns share the width that is there.
    $toolbar = @{ Grid = $window.FindName('ToolbarGrid'); Buttons = $window.FindName('ToolbarButtons'); Search = $window.FindName('SearchGrid'); Width = 0 }
    foreach ($button in $toolbar.Buttons.Children) { if (-not $button.ToolTip) { $button.ToolTip = $button.Content.Children[1].Text } }
    $toolbar.Grid.Add_SizeChanged({
        if ($toolbar.Width -le 0) {
            $toolbar.Buttons.Measure((New-Object System.Windows.Size([double]::PositiveInfinity, [double]::PositiveInfinity)))
            $toolbar.Width = $toolbar.Buttons.DesiredSize.Width
        }
        $available = $toolbar.Grid.ActualWidth
        if ($available -lt $toolbar.Width + 236) {
            [System.Windows.Controls.Grid]::SetRow($toolbar.Search, 1); [System.Windows.Controls.Grid]::SetColumn($toolbar.Search, 0)
            [System.Windows.Controls.Grid]::SetColumnSpan($toolbar.Search, 2)
            $toolbar.Search.Width = [double]::NaN; $toolbar.Search.Margin = '0,8,0,0'
        } else {
            [System.Windows.Controls.Grid]::SetRow($toolbar.Search, 0); [System.Windows.Controls.Grid]::SetColumn($toolbar.Search, 1)
            [System.Windows.Controls.Grid]::SetColumnSpan($toolbar.Search, 1)
            $toolbar.Search.Width = 220; $toolbar.Search.Margin = '16,0,0,0'
        }
        $compact = $available -lt $toolbar.Width
        foreach ($button in $toolbar.Buttons.Children) {
            $button.Content.Children[1].Visibility = if ($compact) { 'Collapsed' } else { 'Visible' }
            $button.Content.Children[0].Margin = if ($compact) { '0' } else { '0,0,8,0' }
        }
    })
    $c.CredentialList.Add_SizeChanged({
        $columns = $c.CredentialList.View.Columns
        $available = [Math]::Max(0, $c.CredentialList.ActualWidth - 32)
        $encryption = if ($available -ge 520) { 110 } else { 0 }
        $user = [Math]::Max(120, [Math]::Min(240, ($available - $encryption) * 0.4))
        $columns[0].Width = $user
        $columns[1].Width = [Math]::Max(80, $available - $encryption - $user)
        $columns[2].Width = $encryption
    })

    function Get-FluentCredentialRows {
        $usage = @{}
        foreach ($share in @(Get-ShareConfiguration)) {
            if (-not $share -or [string]::IsNullOrWhiteSpace([string]$share.Username)) { continue }
            $key = ([string]$share.Username).ToLowerInvariant()
            if (-not $usage.ContainsKey($key)) { $usage[$key] = New-Object System.Collections.Generic.List[string] }
            $usage[$key].Add("$($share.Name) ($($share.DriveLetter):)")
        }
        $store = Import-CredentialStore
        $rows = foreach ($entry in @($store.Entries | Where-Object { $_ -and -not [string]::IsNullOrWhiteSpace([string]$_.Username) })) {
            $username = [string]$entry.Username
            $users = $usage[$username.ToLowerInvariant()]
            [PSCustomObject]@{
                Username = $username
                Encryption = if ($entry.PSObject.Properties['EncryptionType'] -and $entry.EncryptionType) { [string]$entry.EncryptionType } else { 'DPAPI' }
                ShareCount = if ($users) { $users.Count } else { 0 }
                UsedBy = if ($users) { ($users | Sort-Object) -join ', ' } else { 'Not used by any share' }
                RowOpacity = if ($users) { 1.0 } else { 0.6 }
            }
        }
        return @($rows | Sort-Object Username)
    }

    function Update-FluentCredentialList {
        param([string]$Select)
        $all = @(Get-FluentCredentialRows)
        $needle = $c.SearchBox.Text.Trim()
        $visible = @(if ($needle) { $all | Where-Object { $_.Username.IndexOf($needle, [StringComparison]::OrdinalIgnoreCase) -ge 0 } } else { $all })
        $previous = if ($Select) { $Select } elseif ($c.CredentialList.SelectedItem) { $c.CredentialList.SelectedItem.Username } else { $null }
        $c.CredentialList.ItemsSource = $visible
        if ($previous) { $c.CredentialList.SelectedItem = @($visible | Where-Object { $_.Username -eq $previous })[0] }
        $c.EmptyText.Text = if ($all.Count -eq 0) { 'No saved credentials yet.' } else { 'No usernames match the search.' }
        $c.EmptyText.Visibility = if ($visible.Count -eq 0) { 'Visible' } else { 'Collapsed' }
        $unused = @($all | Where-Object { $_.ShareCount -eq 0 }).Count
        $c.SummaryText.Text = "$($all.Count) saved credential(s)" + $(if ($unused) { ", $unused unused" } else { '' })
        $c.UnusedButton.IsEnabled = ($unused -gt 0)
        $c.ExportButton.IsEnabled = ($all.Count -gt 0)
        Update-FluentCredentialSelection
    }

    function Update-FluentCredentialSelection {
        $row = $c.CredentialList.SelectedItem
        foreach ($control in @($c.UpdateButton, $c.RemoveButton, $c.CtxUpdate, $c.CtxRemove)) { $control.IsEnabled = [bool]$row }
        $c.DetailText.Text = if (-not $row) { 'Select a credential to see which shares use it.' }
            elseif ($row.ShareCount -eq 0) { "$($row.Username) is not used by any share." }
            else { "$($row.Username) is used by $($row.ShareCount) share(s): $($row.UsedBy)" }
    }

    function Invoke-FluentCredentialCapture {
        param([string]$Username)
        $editing = [bool]$Username
        $message = if ($editing) { "Change password for $Username" } else { 'Add a credential' }
        $cred = Show-FluentCredentialPrompt -Username $Username -Message $message -ShowUsernameDropdown:(-not $editing) -LockUsername:$editing
        if (-not $cred) { return }
        if (Save-Credential -Credential $cred -PassThru) {
            Update-FluentCredentialList -Select $cred.UserName
            $c.SummaryText.Text = "Saved the password for $($cred.UserName)."
        }
    }

    function Invoke-FluentCredentialRemove {
        $row = $c.CredentialList.SelectedItem
        if (-not $row) { return }
        $note = if ($row.ShareCount -gt 0) { "`n`nStill used by: $($row.UsedBy). Those shares will ask for a password next time." } else { '' }
        $answer = Show-GuiMessage -Message "Remove the saved password for $($row.Username)?$note" -Title 'Remove credential' -Buttons YesNo -Icon Warning -YesText 'Remove' -NoText 'Cancel' -DefaultButton Second
        if ($answer -ne 'Yes') { return }
        [void](Remove-Credential -Username $row.Username)
        Update-FluentCredentialList
        $c.SummaryText.Text = "Removed the credential for $($row.Username)."
    }

    function Invoke-FluentCredentialImport {
        param([bool]$Merge)
        $dialog = New-Object Microsoft.Win32.OpenFileDialog
        $dialog.Title = 'Select a credentials backup'
        $dialog.Filter = 'JSON files (*.json)|*.json|All files (*.*)|*.*'
        $dialog.InitialDirectory = $baseFolder
        if (-not $dialog.ShowDialog($window)) { return }
        if (-not $Merge) {
            $answer = Show-GuiMessage -Message 'Every saved credential will be replaced with the ones in this backup. This cannot be undone.' -Title 'Replace all credentials?' `
                -Buttons YesNo -Icon Warning -YesText 'Replace' -NoText 'Cancel' -DefaultButton Second
            if ($answer -ne 'Yes') { return }
        }
        Import-Credentials -ImportPath $dialog.FileName -Merge:$Merge
        Update-FluentCredentialList
    }

    $c.AddButton.Add_Click({ Invoke-FluentCredentialCapture })
    $c.UpdateButton.Add_Click({ if ($c.CredentialList.SelectedItem) { Invoke-FluentCredentialCapture -Username $c.CredentialList.SelectedItem.Username } })
    $c.CtxUpdate.Add_Click({ if ($c.CredentialList.SelectedItem) { Invoke-FluentCredentialCapture -Username $c.CredentialList.SelectedItem.Username } })
    $c.RemoveButton.Add_Click({ Invoke-FluentCredentialRemove })
    $c.CtxRemove.Add_Click({ Invoke-FluentCredentialRemove })
    $c.CredentialList.Add_MouseDoubleClick({ if ($c.CredentialList.SelectedItem) { Invoke-FluentCredentialCapture -Username $c.CredentialList.SelectedItem.Username } })
    $c.CredentialList.Add_SelectionChanged({ Update-FluentCredentialSelection })
    $c.CredentialList.Add_KeyDown({
        param($eventSender, $e)
        $null = $eventSender
        if ($e.Key -eq [System.Windows.Input.Key]::Delete) { Invoke-FluentCredentialRemove; $e.Handled = $true }
    })
    $c.SearchBox.Add_TextChanged({
        $c.SearchHint.Visibility = if ($c.SearchBox.Text.Length -gt 0) { 'Collapsed' } else { 'Visible' }
        Update-FluentCredentialList
    })
    $c.UnusedButton.Add_Click({
        $unused = @(Get-FluentCredentialRows | Where-Object { $_.ShareCount -eq 0 } | ForEach-Object { $_.Username })
        if ($unused.Count -eq 0) { return }
        $answer = Show-GuiMessage -Message ("Remove $($unused.Count) credential(s) that no share uses?`n`n" + ($unused -join ', ')) -Title 'Remove unused credentials' `
            -Buttons YesNo -Icon Question -YesText 'Remove' -NoText 'Cancel'
        if ($answer -ne 'Yes') { return }
        foreach ($username in $unused) { [void](Remove-Credential -Username $username) }
        Update-FluentCredentialList
        $c.SummaryText.Text = "Removed $($unused.Count) unused credential(s)."
    })
    $c.ExportButton.Add_Click({
        $dialog = New-Object Microsoft.Win32.SaveFileDialog
        $dialog.Filter = 'JSON files (*.json)|*.json'
        $dialog.DefaultExt = 'json'
        $dialog.InitialDirectory = $baseFolder
        $dialog.FileName = "creds_backup_$((Get-Date).ToString('yyyy-MM-dd_HHmmss')).json"
        if ($dialog.ShowDialog($window)) { Export-Credentials -ExportPath $dialog.FileName }
    })
    $c.MergeButton.Add_Click({ Invoke-FluentCredentialImport -Merge $true })
    $c.ReplaceButton.Add_Click({ Invoke-FluentCredentialImport -Merge $false })
    $c.FolderButton.Add_Click({ Invoke-LogFileOpen -Target folder })
    $c.CloseButton.Add_Click({ $window.Close() })
    if ($StartPage -eq 'Backup') { $c.Tabs.SelectedItem = $c.BackupTab }
    Update-FluentCredentialList
    [void](Show-FluentWindowDialog -Window $window)
}

function Show-FluentProgress {
    <# .SYNOPSIS
        Shows a small progress window until the async result completes.
    #>
    param([string]$Title, [string]$Message, [Parameter(Mandatory = $true)][System.IAsyncResult]$AsyncResult)
    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        Width="420" SizeToContent="Height" ResizeMode="NoResize"
        ShowInTaskbar="False" ThemeMode="System" FontSize="14">
  <StackPanel Margin="24,20,24,24">
    <TextBlock Name="MessageText" TextWrapping="Wrap" Margin="0,0,0,16"/>
    <ProgressBar IsIndeterminate="True"/>
  </StackPanel>
</Window>
'@
    $window = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $window.Title = $Title
    $window.FindName('MessageText').Text = $Message
    $poll = New-Object System.Windows.Threading.DispatcherTimer
    $poll.Interval = [TimeSpan]::FromMilliseconds(100)
    $poll.Add_Tick({ if ($AsyncResult.IsCompleted) { $poll.Stop(); $window.Close() } })
    $window.Add_ContentRendered({ $poll.Start() })
    $window.Add_Closing({ param($eventSender, $e) $null = $eventSender; if (-not $AsyncResult.IsCompleted) { $e.Cancel = $true } })
    [void](Show-FluentWindowDialog -Window $window)
    $poll.Stop()
}

#endregion

#region WinForms Interface

function Show-GUI {
    Write-ActionLog -Message "Entering GUI mode" -Level INFO -Category 'Startup'
    Write-StartupStep -Text 'Building the window'

    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing

    # Read theme preference
    $cfgTheme = try { (Import-AllShares).Preferences.Theme } catch { "Classic" }
    if (-not $cfgTheme) { $cfgTheme = "Classic" }

    # Track sort state for visual arrows
    $script:SortColumn = -1
    $script:SortAscending = $true

    # Provide a simple comparer for ListView sorting (defined once per session)
    if (-not ("ListViewItemComparer" -as [type])) {
        $lvComparerCode = @"
using System;
using System.Windows.Forms;
using System.Collections;

public class ListViewItemComparer : IComparer {
    private int col;
    private bool asc;
    public ListViewItemComparer(int column, bool ascending) { col = column; asc = ascending; }
    public void Set(int column, bool ascending) { col = column; asc = ascending; }
    private int Dir(int result) { return asc ? result : -result; }
    public int Compare(object x, object y) {
        var a = x as ListViewItem;
        var b = y as ListViewItem;
        if (a == null || b == null) return 0;
        string sa = (col == 0) ? a.Text : (col < a.SubItems.Count ? a.SubItems[col].Text : "");
        string sb = (col == 0) ? b.Text : (col < b.SubItems.Count ? b.SubItems[col].Text : "");
            // Status column: show connected first (when ascending)
            if (col == 0) {
                int va = sa != null && sa.Contains("*") ? 1 : 0;
                int vb = sb != null && sb.Contains("*") ? 1 : 0;
                int cr = vb.CompareTo(va);  // Reversed: connected (1) before disconnected (0)
                if (cr != 0) return Dir(cr);
            }
        // Drive column: compare by drive letter
        if (col == 2) {
            if (!string.IsNullOrEmpty(sa) && sa.EndsWith(":")) sa = sa.Substring(0, 1);
            if (!string.IsNullOrEmpty(sb) && sb.EndsWith(":")) sb = sb.Substring(0, 1);
        }
            // Enabled column: Yes before No (when ascending)
            if (col == 4) {
                int va = (sa != null && sa.Equals("Yes", StringComparison.OrdinalIgnoreCase)) ? 1 : 0;
                int vb = (sb != null && sb.Equals("Yes", StringComparison.OrdinalIgnoreCase)) ? 1 : 0;
                int cr = vb.CompareTo(va);  // Reversed: Yes (1) before No (0)
                if (cr != 0) return Dir(cr);
            }
        int res = StringComparer.CurrentCultureIgnoreCase.Compare(sa ?? string.Empty, sb ?? string.Empty);
        return Dir(res);
    }
}
"@
        Add-Type -TypeDefinition $lvComparerCode -ReferencedAssemblies System.Windows.Forms | Out-Null
    }

    Set-GuiVisualStyle -Theme $cfgTheme

    Hide-ConsoleWindow

    # Main Form
    $form = New-Object System.Windows.Forms.Form
    $form.Text            = "Share Manager v$version - by $author"
    $form.Width           = 700
    $form.Height          = 650
    $form.StartPosition   = "CenterScreen"
    $form.FormBorderStyle = "Sizable"
    $form.MinimumSize     = New-Object System.Drawing.Size(700, 650)
    $form.MaximizeBox     = $true
    # Expose main form for cross-function operations (e.g., restart)
    $script:MainForm = $form
    # Classic theme: no styling; Modern theme: keep native defaults (EnableVisualStyles handles it)

    # Top menu bar for professional navigation.
    $mainMenu = New-Object System.Windows.Forms.MenuStrip
    $mainMenu.RenderMode = [System.Windows.Forms.ToolStripRenderMode]::System
    $mainMenu.Dock = [System.Windows.Forms.DockStyle]::Top
    $form.MainMenuStrip = $mainMenu
    $form.Controls.Add($mainMenu)

    # Keep content below the menu strip.
    $headerTop = 35
    $hintTop = 65
    $listTop = 90
    $listHeight = 330

    # Title Label
    $lblTitle = New-Object System.Windows.Forms.Label
    $lblTitle.Text     = "Network Shares"
    # Always ensure the title pops
    $lblTitle.Font     = New-Object System.Drawing.Font("Segoe UI",12,[System.Drawing.FontStyle]::Bold)
    $lblTitle.AutoSize = $true
    $lblTitle.Top      = $headerTop
    $lblTitle.Left     = 15
    $lblTitle.Anchor   = 'Top,Left'
    $form.Controls.Add($lblTitle)
    
    # Search/Filter Box
    $txtSearch = New-Object System.Windows.Forms.TextBox
    $txtSearch.Width = 200
    $txtSearch.Top = $headerTop
    $txtSearch.Left = 370
    $txtSearch.Text = "Search shares..."
    $txtSearch.ForeColor = [System.Drawing.Color]::Gray
    $txtSearch.Anchor = 'Top,Right'
    
    # Category Filter
    $cmbCategory = New-Object System.Windows.Forms.ComboBox
    $cmbCategory.Width = 120
    $cmbCategory.Top = $headerTop
    $cmbCategory.Left = 240
    $cmbCategory.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
    $cmbCategory.Anchor = 'Top,Right'
    [void]$cmbCategory.Items.Add("All Categories")
    
    # Add categories from shares
    $categories = Get-ShareCategories
    foreach ($cat in $categories) {
        [void]$cmbCategory.Items.Add($cat)
    }
    $cmbCategory.SelectedIndex = 0
    $form.Controls.Add($cmbCategory)
    
    # Checkbox for favorites only
    $chkFavoritesOnly = New-Object System.Windows.Forms.CheckBox
    $chkFavoritesOnly.Text = "<> Favorites"
    $chkFavoritesOnly.Width = 110
    $chkFavoritesOnly.Top = $headerTop
    $chkFavoritesOnly.Left = 580
    $chkFavoritesOnly.Anchor = 'Top,Right'
    $form.Controls.Add($chkFavoritesOnly)
    
    $form.Controls.Add($txtSearch)

    # Hint Label
    $lblHint = New-Object System.Windows.Forms.Label
    $lblHint.Text     = "Double-click to connect/disconnect | Right-click for more options"
    $lblHint.Font     = New-Object System.Drawing.Font("Segoe UI",8,[System.Drawing.FontStyle]::Italic)
    $lblHint.ForeColor = [System.Drawing.Color]::Gray
    $lblHint.AutoSize = $true
    $lblHint.AutoEllipsis = $true
    $lblHint.Top      = $hintTop
    $lblHint.Left     = 15
    $lblHint.Anchor   = 'Top,Left,Right'
    $form.Controls.Add($lblHint)

    # ListView for shares
    $listView = New-Object System.Windows.Forms.ListView
    $listView.View = 'Details'
    $listView.FullRowSelect = $true
    $listView.MultiSelect = $true
    # Modern: Explorer list styling (hover, selection, flat header) without grid lines. Classic keeps grid lines.
    $listView.GridLines = ($cfgTheme -ne 'Modern')
    $listView.HeaderStyle = [System.Windows.Forms.ColumnHeaderStyle]::Clickable
    $listView.AllowColumnReorder = ($cfgTheme -eq 'Modern')
    $listView.OwnerDraw = $false
    if ($cfgTheme -eq 'Modern') {
        $listView.Add_HandleCreated({ Set-ExplorerControlTheme -Control $listView })
    }
    $listView.Top = $listTop
    $listView.Left = 15
    $listView.Width = 660
    $listView.Height = $listHeight
    $listView.Anchor = 'Top,Left,Right,Bottom'
    # Define columns with alignment for a more defined, button-like header
    $colStatus = New-Object System.Windows.Forms.ColumnHeader
    $colStatus.Text = "Status"
    $colStatus.Width = 70
    $colStatus.TextAlign = [System.Windows.Forms.HorizontalAlignment]::Center

    $colName = New-Object System.Windows.Forms.ColumnHeader
    $colName.Text = "Name"
    $colName.Width = 140
    $colName.TextAlign = [System.Windows.Forms.HorizontalAlignment]::Left

    $colDrive = New-Object System.Windows.Forms.ColumnHeader
    $colDrive.Text = "Drive"
    $colDrive.Width = 50
    $colDrive.TextAlign = [System.Windows.Forms.HorizontalAlignment]::Center

    $colCategory = New-Object System.Windows.Forms.ColumnHeader
    $colCategory.Text = "Category"
    $colCategory.Width = 80
    $colCategory.TextAlign = [System.Windows.Forms.HorizontalAlignment]::Left

    $colPath = New-Object System.Windows.Forms.ColumnHeader
    $colPath.Text = "Path"
    $colPath.Width = 200
    $colPath.TextAlign = [System.Windows.Forms.HorizontalAlignment]::Left

    $colEnabled = New-Object System.Windows.Forms.ColumnHeader
    $colEnabled.Text = "Enabled"
    $colEnabled.Width = 65
    $colEnabled.TextAlign = [System.Windows.Forms.HorizontalAlignment]::Center

    $listView.Columns.AddRange([System.Windows.Forms.ColumnHeader[]]@($colStatus, $colName, $colDrive, $colCategory, $colPath, $colEnabled))
    $form.Controls.Add($listView)

    # Dynamically fit columns to avoid horizontal scrollbar while using available width
    $padding = 1  # tiny fudge to avoid the horizontal scrollbar while minimizing empty space
    $fixedStatus = 70; $fixedDrive = 60; $fixedCategory = 80; $fixedEnabled = 65
    $ratioName = 140.0; $ratioPath = 200.0
    function Set-ListViewColumns {
        try {
            $clientW = $listView.ClientSize.Width
            if ($clientW -le 0) { return }
            $fixedSum = $fixedStatus + $fixedDrive + $fixedCategory + $fixedEnabled
            $available = $clientW - $fixedSum - $padding
            if ($available -lt 100) { $available = 100 }
            $nameW = [int][Math]::Round($available * ($ratioName / ($ratioName + $ratioPath)))
            # Ensure the last column (Path) takes the exact remainder to eliminate visible gap
            $pathW = [int]($clientW - ($fixedSum + $nameW) - $padding)

            $colStatus.Width = $fixedStatus
            $colDrive.Width = $fixedDrive
            $colCategory.Width = $fixedCategory
            $colEnabled.Width = $fixedEnabled
            $colName.Width = [Math]::Max(100, $nameW)
            # The list keeps a horizontal scrollbar it showed while shrinking (after Restore Down from
            # a maximized window) until a column width changes: set the last one twice so it re-measures.
            $colPath.Width = [Math]::Max(150, $pathW) - 1
            $colPath.Width = [Math]::Max(150, $pathW)
        } catch {
            Write-ActionLog -Message "Set-ListViewColumns failed: $_" -Level 'DEBUG' -Category 'UI' -OncePerSeconds 5
        }
    }

    # Initial sizing and reactive updates on resize
    Set-ListViewColumns
    $listView.Add_SizeChanged({ Set-ListViewColumns })
    $form.Add_Resize({
        Set-ListViewColumns
        Update-MainLayout
    })

    # Sorting state and handler
    $script:SortColumn = -1
    $script:SortAscending = $true
    $script:LvComparer = $null
    $listView.Add_ColumnClick({
        $clickedCol = $args[1].Column
        if ($script:SortColumn -eq $clickedCol) {
            $script:SortAscending = -not $script:SortAscending
        } else {
            $script:SortColumn = $clickedCol
            $script:SortAscending = $true
        }
        if (-not $script:LvComparer) {
            $script:LvComparer = New-Object ListViewItemComparer($script:SortColumn, $script:SortAscending)
        } else {
            $script:LvComparer.Set($script:SortColumn, $script:SortAscending)
        }
        $listView.ListViewItemSorter = $script:LvComparer
        $listView.Sort()
    })

    # Context menu for right-click on shares. Every action works on all selected shares.
    $contextMenu = New-Object System.Windows.Forms.ContextMenuStrip
    $getSelectedIds = { @($listView.SelectedItems | ForEach-Object { [string]$_.Tag }) }
    $getSelectedRows = {
        @(Get-GuiSelectedShares -ShareIds (& $getSelectedIds) | ForEach-Object {
            [PSCustomObject]@{
                Id = [string]$_.Id
                Enabled = if ($_.PSObject.Properties['Enabled']) { [bool]$_.Enabled } else { $true }
                IsConnected = [bool]($script:WinFormsConnectionStates -and $script:WinFormsConnectionStates[[string]$_.DriveLetter])
                IsFavorite = [bool]($_.PSObject.Properties['IsFavorite'] -and $_.IsFavorite)
            }
        })
    }
    
    $menuConnect = New-Object System.Windows.Forms.ToolStripMenuItem
    $menuConnect.Text = "Connect"
    $menuConnect.Add_Click({
        $ids = & $getSelectedIds
        if ($ids.Count -eq 0) { return }
        Invoke-WinFormsCommand { Invoke-GuiConnectSelectedShares -ShareIds $ids -OnStatus $guiStatus -OnBusy $guiBusy; Update-ShareList }
    })
    [void]$contextMenu.Items.Add($menuConnect)
    
    $menuDisconnect = New-Object System.Windows.Forms.ToolStripMenuItem
    $menuDisconnect.Text = "Disconnect"
    $menuDisconnect.Add_Click({
        $ids = & $getSelectedIds
        if ($ids.Count -eq 0) { return }
        Invoke-WinFormsCommand { Invoke-GuiDisconnectSelectedShares -ShareIds $ids -OnStatus $guiStatus -OnBusy $guiBusy; Update-ShareList }
    })
    [void]$contextMenu.Items.Add($menuDisconnect)
    
    [void]$contextMenu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    
    $openSelectedShare = {
        $ids = & $getSelectedIds
        if ($ids.Count -ne 1) { return }
        Invoke-WinFormsCommand { Invoke-GuiOpenShare -ShareId $ids[0] -OnStatus $guiStatus }
    }
    $menuOpen = New-Object System.Windows.Forms.ToolStripMenuItem
    $menuOpen.Text = "Open in Explorer"
    $menuOpen.ShortcutKeyDisplayString = 'Ctrl+O'
    $menuOpen.Add_Click({ & $openSelectedShare })
    [void]$contextMenu.Items.Add($menuOpen)

    $menuCopyPath = New-Object System.Windows.Forms.ToolStripMenuItem
    $menuCopyPath.Text = "Copy Path"
    $menuCopyPath.ShortcutKeyDisplayString = 'Ctrl+C'
    $menuCopyPath.Add_Click({ Copy-GuiSharePath -ShareIds (& $getSelectedIds) -OnStatus $guiStatus })
    [void]$contextMenu.Items.Add($menuCopyPath)

    [void]$contextMenu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))

    $menuEdit = New-Object System.Windows.Forms.ToolStripMenuItem
    $menuEdit.Text = "Edit..."
    $menuEdit.Add_Click({
        if ($listView.SelectedItems.Count -eq 0) { return }
        $shareId = $listView.SelectedItems[0].Tag
        Invoke-WinFormsCommand { Show-ManageShareDialog -ShareId $shareId; Update-ShareList }
    })
    [void]$contextMenu.Items.Add($menuEdit)
    
    $menuToggle = New-Object System.Windows.Forms.ToolStripMenuItem
    $menuToggle.Text = "Disable"
    $menuToggle.Add_Click({
        $ids = & $getSelectedIds
        if ($ids.Count -eq 0) { return }
        $enable = (Get-GuiSelectionActions -Rows (& $getSelectedRows)).Enable
        Invoke-WinFormsCommand {
            $changed = Set-GuiSharesEnabled -ShareIds $ids -Enabled $enable
            if ($ids.Count -gt 1) { Show-GuiStatusMessage -Message "$(if ($enable) { 'Enabled' } else { 'Disabled' }) $changed share(s)" -DurationMs 2500 }
            Update-ShareList -Cached
        }
    })
    [void]$contextMenu.Items.Add($menuToggle)
    
    $menuFavorite = New-Object System.Windows.Forms.ToolStripMenuItem
    $menuFavorite.Text = "* Add to Favorites"
    $menuFavorite.Add_Click({
        $ids = & $getSelectedIds
        if ($ids.Count -eq 0) { return }
        $favorite = (Get-GuiSelectionActions -Rows (& $getSelectedRows)).Favorite
        Invoke-WinFormsCommand { [void](Set-GuiSharesFavorite -ShareIds $ids -IsFavorite $favorite); Update-ShareList -Cached }
    })
    [void]$contextMenu.Items.Add($menuFavorite)
    
    [void]$contextMenu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    
    $menuDelete = New-Object System.Windows.Forms.ToolStripMenuItem
    $menuDelete.Text = "Delete..."
    $menuDelete.ForeColor = [System.Drawing.Color]::Red
    $menuDelete.Add_Click({
        if ($listView.SelectedItems.Count -eq 0) { return }
        Invoke-WinFormsCommand { if (Invoke-GuiRemoveShares -ShareIds @($listView.SelectedItems | ForEach-Object { $_.Tag })) { Update-ShareList -Cached } }
    })
    [void]$contextMenu.Items.Add($menuDelete)
    
    $listView.ContextMenuStrip = $contextMenu
    
    # Double-click to toggle connection
    $listView.Add_DoubleClick({
        $ids = & $getSelectedIds
        if ($ids.Count -eq 0) { return }
        Invoke-WinFormsCommand { Invoke-GuiToggleSelectedConnections -ShareIds $ids -OnStatus $guiStatus -OnBusy $guiBusy; Update-ShareList }
    })

    # Toolbar panel (below ListView)
    # ListView: Top=90, Height=330, so bottom is at 420
    $toolbarY = 430
    
    # Group: Share Actions
    $grpShares = New-Object System.Windows.Forms.GroupBox
    $grpShares.Text = "Share Actions"
    $grpShares.Top = $toolbarY
    $grpShares.Left = 15
    $grpShares.Width = 435
    $grpShares.Height = 75
    $grpShares.Anchor = 'Left,Right,Bottom'
    $form.Controls.Add($grpShares)


    $btnAdd = New-Object System.Windows.Forms.Button
    $btnAdd.Text = "Add New"
    $btnAdd.Width = 100
    $btnAdd.Height = 40
    $btnAdd.Top = 25
    $btnAdd.Left = 10
    $btnAdd.Add_Click({
        Invoke-WinFormsCommand { Show-AddShareDialog; Update-ShareList }
    })
    $grpShares.Controls.Add($btnAdd)

    $btnConnectAll = New-Object System.Windows.Forms.Button
    $btnConnectAll.Text = "Connect All"
    $btnConnectAll.Width = 100
    $btnConnectAll.Height = 40
    $btnConnectAll.Top = 25
    $btnConnectAll.Left = 115
    $btnConnectAll.Add_Click({
        Invoke-WinFormsCommand { Invoke-GuiConnectAllShares -OnStatus $guiStatus -OnBusy $guiBusy; Update-ShareList }
    })
    $grpShares.Controls.Add($btnConnectAll)

    $btnDisconnectAll = New-Object System.Windows.Forms.Button
    $btnDisconnectAll.Text = "Disconnect All"
    $btnDisconnectAll.Width = 100
    $btnDisconnectAll.Height = 40
    $btnDisconnectAll.Top = 25
    $btnDisconnectAll.Left = 220
    $btnDisconnectAll.Add_Click({
        Invoke-WinFormsCommand { Invoke-GuiDisconnectAllShares -OnStatus $guiStatus -OnBusy $guiBusy; Update-ShareList }
    })
    $grpShares.Controls.Add($btnDisconnectAll)

    $btnRefresh = New-Object System.Windows.Forms.Button
    $btnRefresh.Text = "Refresh"
    $btnRefresh.Width = 100
    $btnRefresh.Height = 40
    $btnRefresh.Top = 25
    $btnRefresh.Left = 325
    $btnRefresh.Add_Click({
        Write-ActionLog -Message "Manual refresh requested" -Level DEBUG -Category 'GUI'
        Invoke-WinFormsCommand {
            Clear-ConfigCache
            Show-GuiStatusMessage -Message 'Checking connections...' -DurationMs 0
            Update-ShareList
            Show-GuiStatusMessage -Message "Share list refreshed" -DurationMs 2200
        }
    })
    $grpShares.Controls.Add($btnRefresh)
    
    # Group: System
    $grpSystem = New-Object System.Windows.Forms.GroupBox
    $grpSystem.Text = "System"
    $grpSystem.Top = $toolbarY
    $grpSystem.Left = 460
    $grpSystem.Width = 215
    $grpSystem.Height = 120
    $grpSystem.Anchor = 'Right,Bottom'
    $form.Controls.Add($grpSystem)
    
    $btnCredentials = New-Object System.Windows.Forms.Button
    $btnCredentials.Text = "Credentials..."
    $btnCredentials.Width = 95
    $btnCredentials.Height = 40
    $btnCredentials.Top = 25
    $btnCredentials.Left = 10

    # Primary action opens the full credential center.
    $btnCredentials.Add_Click({
        Show-CredentialsDialog -StartPage Credentials
    })

    # Right-click quick menu for common credential tasks.
    $invokeCredentialImport = {
        param([bool]$MergeMode)
        Invoke-GuiCredentialImport -MergeMode $MergeMode
    }

    $credMenu = New-Object System.Windows.Forms.ContextMenuStrip
    $miOpenCredCenter = New-Object System.Windows.Forms.ToolStripMenuItem
    $miOpenCredCenter.Text = "Open Credential Center"
    $miOpenCredCenter.Add_Click({ Show-CredentialsDialog -StartPage Credentials })
    $credMenu.Items.Add($miOpenCredCenter) | Out-Null

    $credMenu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null

    $miExportCreds = New-Object System.Windows.Forms.ToolStripMenuItem
    $miExportCreds.Text = "Export Credentials Backup..."
    $miExportCreds.Add_Click({ Export-Credentials })
    $credMenu.Items.Add($miExportCreds) | Out-Null

    $miImportMerge = New-Object System.Windows.Forms.ToolStripMenuItem
    $miImportMerge.Text = "Import and Merge..."
    $miImportMerge.Add_Click({ & $invokeCredentialImport $true })
    $credMenu.Items.Add($miImportMerge) | Out-Null

    $miImportReplace = New-Object System.Windows.Forms.ToolStripMenuItem
    $miImportReplace.Text = "Import and Replace..."
    $miImportReplace.Add_Click({ & $invokeCredentialImport $false })
    $credMenu.Items.Add($miImportReplace) | Out-Null

    $btnCredentials.ContextMenuStrip = $credMenu
    $grpSystem.Controls.Add($btnCredentials)
    
    $btnSettings = New-Object System.Windows.Forms.Button
    $btnSettings.Text = "Settings"
    $btnSettings.Width = 95
    $btnSettings.Height = 40
    $btnSettings.Top = 25
    $btnSettings.Left = 110
    $btnSettings.Add_Click({
        $formSettings = New-Object System.Windows.Forms.Form
        $formSettings.Text = "System Tools"
        $formSettings.Width = 380
        $formSettings.Height = 280
        $formSettings.StartPosition = "CenterParent"
        $formSettings.FormBorderStyle = "FixedDialog"
        $formSettings.MaximizeBox = $false
        
        $lblTools = New-Object System.Windows.Forms.Label
        $lblTools.Text = "Open the section you want to manage:"
        $lblTools.Top = 15
        $lblTools.Left = 30
        $lblTools.Width = 310
        $lblTools.Height = 18
        $lblTools.ForeColor = [System.Drawing.Color]::DimGray
        $formSettings.Controls.Add($lblTools)

        $yPos = 40

        $btnCredentialCenter = New-Object System.Windows.Forms.Button
        $btnCredentialCenter.Text = "Credential Center"
        $btnCredentialCenter.Width = 300
        $btnCredentialCenter.Height = 35
        $btnCredentialCenter.Top = $yPos
        $btnCredentialCenter.Left = 30
        $btnCredentialCenter.Add_Click({
            Show-CredentialsDialog -StartPage Credentials
        })
        $formSettings.Controls.Add($btnCredentialCenter)

        $yPos += 45
        
        $btnPref = New-Object System.Windows.Forms.Button
        $btnPref.Text = "Preferences"
        $btnPref.Width = 300
        $btnPref.Height = 35
        $btnPref.Top = $yPos
        $btnPref.Left = 30
        $btnPref.Add_Click({
            Show-PreferencesDialog
        })
        $formSettings.Controls.Add($btnPref)
        
        $yPos += 45
        
        $btnBackup = New-Object System.Windows.Forms.Button
        $btnBackup.Text = "Backup / Restore"
        $btnBackup.Width = 300
        $btnBackup.Height = 35
        $btnBackup.Top = $yPos
        $btnBackup.Left = 30
        $btnBackup.Add_Click({
            Show-BackupDialog
        })
        $formSettings.Controls.Add($btnBackup)
        
        $yPos += 45
        
        $btnLog = New-Object System.Windows.Forms.Button
        $btnLog.Text = "Open Log..."
        $btnLog.Width = 300
        $btnLog.Height = 35
        $btnLog.Top = $yPos
        $btnLog.Left = 30

        # Context menu for log choices
        $logMenu = New-Object System.Windows.Forms.ContextMenuStrip
        $miText   = New-Object System.Windows.Forms.ToolStripMenuItem
        $miText.Text = "Open Text Log (Share_Manager.log)"
        $miText.Add_Click({ Invoke-LogFileOpen -Target text })
        $logMenu.Items.Add($miText) | Out-Null

        $miEvents = New-Object System.Windows.Forms.ToolStripMenuItem
        $miEvents.Text = "Open Structured Log (Share_Manager.events.jsonl)"
        $miEvents.Add_Click({ Invoke-LogFileOpen -Target events })
        $logMenu.Items.Add($miEvents) | Out-Null

        $miFolder = New-Object System.Windows.Forms.ToolStripMenuItem
        $miFolder.Text = "Open Logs Folder"
        $miFolder.Add_Click({ Invoke-LogFileOpen -Target folder })
        $logMenu.Items.Add($miFolder) | Out-Null

        $btnLog.Add_Click({
            $logMenu.Show($btnLog, [System.Drawing.Point]::new(0, $btnLog.Height))
        })
        $formSettings.Controls.Add($btnLog)
        
        Enable-GuiFormScaling -Form $formSettings
        [void]$formSettings.ShowDialog()
    })
    $grpSystem.Controls.Add($btnSettings)

    # About button
    $btnAbout = New-Object System.Windows.Forms.Button
    $btnAbout.Text = "About"
    $btnAbout.Width = 95
    $btnAbout.Height = 35
    $btnAbout.Top = 70
    $btnAbout.Left = 10
    $btnAbout.Add_Click({ Show-GuiAbout })
    $grpSystem.Controls.Add($btnAbout)

    # Documentation button: opens the online docs in the browser.
    $btnDocs = New-Object System.Windows.Forms.Button
    $btnDocs.Text = "Open Docs"
    $btnDocs.Width = 95
    $btnDocs.Height = 35
    $btnDocs.Top = 70
    $btnDocs.Left = 110
    $btnDocs.Add_Click({ Invoke-GuiOpenDocumentation })
    $grpSystem.Controls.Add($btnDocs)
    
    # Bottom buttons (CLI/Exit) - position below the taller of the two groups
    $bottomY = $toolbarY + ([Math]::Max($grpShares.Height, $grpSystem.Height)) + 2
    
    $btnCLI = New-Object System.Windows.Forms.Button
    $btnCLI.Text = "Switch to CLI"
    $btnCLI.Width = 320
    $btnCLI.Height = 35
    $btnCLI.Top = $bottomY
    $btnCLI.Left = 15
    $btnCLI.Anchor = 'Bottom,Left'
    $btnCLI.Add_Click({
        if ($script:ApplicationPath) {
            $form.Close()
            Start-ShareManagerProcess -Mode CLI
        }
    })
    $form.Controls.Add($btnCLI)

    $btnExit = New-Object System.Windows.Forms.Button
    $btnExit.Text = "Exit"
    $btnExit.Width = 330
    $btnExit.Height = 35
    $btnExit.Top = $bottomY
    $btnExit.Left = 345
    $btnExit.Anchor = 'Bottom,Right'
    $btnExit.Add_Click({
        $form.Close()
    })
    $form.Controls.Add($btnExit)

    # Status bar. The standard window runs in Windows PowerShell 5.1; the StatusBar control does not
    # exist in the Windows Forms of PowerShell 7, so there (only when 5.1 is missing) a StatusStrip
    # with one label stands in. Both have the Text and Tag used below.
    if ($PSVersionTable.PSEdition -eq 'Core') {
        $statusStrip = New-Object System.Windows.Forms.StatusStrip
        $statusBar = New-Object System.Windows.Forms.ToolStripStatusLabel
        $statusBar.Spring = $true
        $statusBar.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
        [void]$statusStrip.Items.Add($statusBar)
        $form.Controls.Add($statusStrip)
    } else {
        $statusBar = New-Object System.Windows.Forms.StatusBar
        $form.Controls.Add($statusBar)
    }
    $statusBar.Text = "Ready"
    $statusBar.Tag = $statusBar.Text
    $script:GuiBulkOperationInProgress = $false

    $statusResetTimer = New-Object System.Windows.Forms.Timer
    $statusResetTimer.Interval = 3200
    $statusResetTimer.Add_Tick({
        $statusResetTimer.Stop()
        $lastStatusSummaryText = [string]$statusBar.Tag
        if ([string]::IsNullOrWhiteSpace($lastStatusSummaryText)) {
            $statusBar.Text = "Ready"
        } else {
            $statusBar.Text = $lastStatusSummaryText
        }
    })

    function Show-GuiStatusMessage {
        param(
            [string]$Message,
            [int]$DurationMs = 3200
        )

        if ([string]::IsNullOrWhiteSpace($Message)) { return }

        $statusResetTimer.Stop()
        $statusBar.Text = $Message
        if ($DurationMs -gt 0) {
            if ($DurationMs -lt 500) { $DurationMs = 500 }
            $statusResetTimer.Interval = $DurationMs
            $statusResetTimer.Start()
        }
    }

    function Set-GuiBulkOperationState {
        param(
            [bool]$InProgress,
            [string]$Message
        )

        $script:GuiBulkOperationInProgress = $InProgress
        Update-GuiBusyState
        if ($InProgress -and $Message) { Show-GuiStatusMessage -Message $Message -DurationMs 0 }
    }

    # While network work runs in the background the window stays usable; share commands wait.
    function Update-WinFormsCommandState {
        $busy = Test-GuiBusy
        $can = Get-GuiCommandState -Rows $script:WinFormsShareRows -Busy $busy -HasCredentials (Test-GuiCredentialSaved)
        foreach ($item in @($btnAdd, $btnRefresh, $btnCredentials, $btnSettings, $btnCLI, $miFileSwitchCli, $miShareAdd, $miShareRefresh,
                $miOpenCredCenter, $miImportMerge, $miImportReplace, $miCredCenter, $miCredBackup, $miCredImportMerge, $miCredImportReplace,
                $miToolsPreferences, $miToolsBackup, $miHelpUpdates)) { $item.Enabled = $can.Change }
        foreach ($item in @($btnConnectAll, $miShareConnectAll)) { $item.Enabled = $can.ConnectAll }
        foreach ($item in @($btnDisconnectAll, $miShareDisconnectAll)) { $item.Enabled = $can.DisconnectAll }
        foreach ($item in @($miExportCreds, $miCredExport)) { $item.Enabled = $can.ExportCredentials }
        Update-SelectedShareActions
        $form.Cursor = if ($busy) { [System.Windows.Forms.Cursors]::AppStarting } else { [System.Windows.Forms.Cursors]::Default }
    }
    $script:GuiBusyChanged = { param([bool]$Busy) $null = $Busy; Update-WinFormsCommandState }
    $script:WinFormsCommandRunning = $false
    function Invoke-WinFormsCommand {
        param([Parameter(Mandatory = $true)][scriptblock]$Action)
        if ((Test-GuiBusy) -or $script:WinFormsCommandRunning) {
            Show-GuiStatusMessage -Message 'Please wait until the current operation finishes.' -DurationMs 2500
            return
        }
        $script:WinFormsCommandRunning = $true
        try { & $Action } finally { $script:WinFormsCommandRunning = $false }
    }

    # Callbacks for the shared GUI actions.
    $guiStatus = { param([string]$Message, [int]$DurationMs) Show-GuiStatusMessage -Message $Message -DurationMs $DurationMs }
    $guiBusy = { param([bool]$InProgress, [string]$Message) Set-GuiBulkOperationState -InProgress $InProgress -Message $Message }

    $resetFilters = {
        if ($cmbCategory.Items.Count -gt 0) {
            $cmbCategory.SelectedIndex = 0
        }
        $chkFavoritesOnly.Checked = $false
        $txtSearch.Text = "Search shares..."
        $txtSearch.ForeColor = [System.Drawing.Color]::Gray
        Update-ShareList -Cached
        Show-GuiStatusMessage -Message "Filters reset" -DurationMs 2200
    }

    $requireShareSelection = {
        if ($listView.SelectedItems.Count -gt 0) { return $true }

        (Show-GuiMessage -Message ("Select at least one share first.") -Title ("No Selection") -Buttons 'OK' -Icon 'Information') | Out-Null

        return $false
    }

    function Show-KeyboardShortcutsDialog {
        $shortcutForm = New-Object System.Windows.Forms.Form
        $shortcutForm.Text = "Keyboard Shortcuts"
        $shortcutForm.Width = 640
        $shortcutForm.Height = 470
        $shortcutForm.StartPosition = "CenterParent"
        $shortcutForm.FormBorderStyle = "Sizable"
        $shortcutForm.MinimumSize = New-Object System.Drawing.Size(640, 470)

        $lblIntro = New-Object System.Windows.Forms.Label
        $lblIntro.Text = "Available shortcuts in GUI mode (grouped by workflow)"
        $lblIntro.Left = 12
        $lblIntro.Top = 12
        $lblIntro.Width = 600
        $lblIntro.Height = 18
        $lblIntro.Anchor = 'Top,Left,Right'
        $lblIntro.ForeColor = [System.Drawing.Color]::DimGray
        $shortcutForm.Controls.Add($lblIntro)

        $shortcutList = New-Object System.Windows.Forms.ListView
        $shortcutList.View = 'Details'
        $shortcutList.FullRowSelect = $true
        $shortcutList.GridLines = $true
        $shortcutList.MultiSelect = $false
        $shortcutList.HideSelection = $false
        $shortcutList.Left = 12
        $shortcutList.Top = 36
        $shortcutList.Width = 600
        $shortcutList.Height = 350
        $shortcutList.Anchor = 'Top,Left,Right,Bottom'
        $shortcutList.ShowGroups = $true
        [void]$shortcutList.Columns.Add("Shortcut", 190)
        [void]$shortcutList.Columns.Add("Action", 390)

        $groupNavigation = New-Object System.Windows.Forms.ListViewGroup
        $groupNavigation.Header = "Navigation and Filters"
        $groupNavigation.Name = "navigation"
        [void]$shortcutList.Groups.Add($groupNavigation)

        $groupSelection = New-Object System.Windows.Forms.ListViewGroup
        $groupSelection.Header = "Selection and Share Actions"
        $groupSelection.Name = "selection"
        [void]$shortcutList.Groups.Add($groupSelection)

        $groupCredentials = New-Object System.Windows.Forms.ListViewGroup
        $groupCredentials.Header = "Credentials"
        $groupCredentials.Name = "credentials"
        [void]$shortcutList.Groups.Add($groupCredentials)

        $addShortcutRow = {
            param(
                [string]$Shortcut,
                [string]$Action,
                [System.Windows.Forms.ListViewGroup]$Group
            )

            $item = New-Object System.Windows.Forms.ListViewItem($Shortcut)
            [void]$item.SubItems.Add($Action)
            $item.Group = $Group
            [void]$shortcutList.Items.Add($item)
        }

        & $addShortcutRow 'Ctrl+N' 'Add new share' $groupNavigation
        & $addShortcutRow 'Ctrl+F' 'Focus search box' $groupNavigation
        & $addShortcutRow 'Ctrl+R' 'Refresh list' $groupNavigation
        & $addShortcutRow 'Ctrl+Shift+F' 'Reset all filters' $groupNavigation
        & $addShortcutRow 'F5' 'Refresh list' $groupNavigation

        & $addShortcutRow 'Ctrl+A' 'Select all visible shares or active text' $groupSelection
        & $addShortcutRow 'Ctrl+Shift+A' 'Connect all enabled shares' $groupSelection
        & $addShortcutRow 'Ctrl+D' 'Disconnect all connected shares' $groupSelection
        & $addShortcutRow 'Ctrl+O' 'Open the selected drive in Explorer' $groupSelection
        & $addShortcutRow 'Ctrl+C' 'Copy the path of the selected share(s)' $groupSelection
        & $addShortcutRow 'Delete' 'Delete selected share(s)' $groupSelection

        & $addShortcutRow 'Ctrl+Shift+K' 'Open Credential Center' $groupCredentials

        if ($shortcutList.Items.Count -gt 0) {
            $shortcutList.Items[0].Selected = $true
            $shortcutList.Items[0].Focused = $true
        }
        $shortcutForm.Controls.Add($shortcutList)

        $btnCloseShortcuts = New-Object System.Windows.Forms.Button
        $btnCloseShortcuts.Text = "Close"
        $btnCloseShortcuts.Left = 512
        $btnCloseShortcuts.Top = 394
        $btnCloseShortcuts.Width = 100
        $btnCloseShortcuts.Height = 30
        $btnCloseShortcuts.Anchor = 'Right,Bottom'
        $btnCloseShortcuts.Add_Click({ $shortcutForm.Close() })
        $shortcutForm.Controls.Add($btnCloseShortcuts)

        $shortcutForm.AcceptButton = $btnCloseShortcuts
        $shortcutForm.CancelButton = $btnCloseShortcuts

        Enable-GuiFormScaling -Form $shortcutForm
        [void]$shortcutForm.ShowDialog($form)
    }

    # File menu
    $menuFile = New-Object System.Windows.Forms.ToolStripMenuItem("&File")

    $miFileSwitchCli = New-Object System.Windows.Forms.ToolStripMenuItem("Switch to &CLI")
    $miFileSwitchCli.ShortcutKeys = [System.Windows.Forms.Keys]::Control -bor [System.Windows.Forms.Keys]::L
    $miFileSwitchCli.Add_Click({ $btnCLI.PerformClick() })
    $menuFile.DropDownItems.Add($miFileSwitchCli) | Out-Null

    $menuFile.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null

    $miFileExit = New-Object System.Windows.Forms.ToolStripMenuItem("E&xit")
    $miFileExit.ShortcutKeys = [System.Windows.Forms.Keys]::Alt -bor [System.Windows.Forms.Keys]::F4
    $miFileExit.Add_Click({ $btnExit.PerformClick() })
    $menuFile.DropDownItems.Add($miFileExit) | Out-Null

    # Shares menu
    $menuShares = New-Object System.Windows.Forms.ToolStripMenuItem("&Shares")

    $miShareAdd = New-Object System.Windows.Forms.ToolStripMenuItem("&Add New Share")
    $miShareAdd.ShortcutKeys = [System.Windows.Forms.Keys]::Control -bor [System.Windows.Forms.Keys]::N
    $miShareAdd.Add_Click({ $btnAdd.PerformClick() })
    $menuShares.DropDownItems.Add($miShareAdd) | Out-Null

    $miShareEdit = New-Object System.Windows.Forms.ToolStripMenuItem("&Edit Selected")
    $miShareEdit.Add_Click({
        if (-not (& $requireShareSelection)) { return }
        $menuEdit.PerformClick()
    })
    $menuShares.DropDownItems.Add($miShareEdit) | Out-Null

    $miShareDelete = New-Object System.Windows.Forms.ToolStripMenuItem("&Delete Selected")
    $miShareDelete.Add_Click({
        if (-not (& $requireShareSelection)) { return }
        $menuDelete.PerformClick()
    })
    $menuShares.DropDownItems.Add($miShareDelete) | Out-Null

    $menuShares.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null

    $miShareConnect = New-Object System.Windows.Forms.ToolStripMenuItem("&Connect Selected")
    $miShareConnect.Add_Click({
        if (-not (& $requireShareSelection)) { return }
        $menuConnect.PerformClick()
    })
    $menuShares.DropDownItems.Add($miShareConnect) | Out-Null

    $miShareDisconnect = New-Object System.Windows.Forms.ToolStripMenuItem("D&isconnect Selected")
    $miShareDisconnect.Add_Click({
        if (-not (& $requireShareSelection)) { return }
        $menuDisconnect.PerformClick()
    })
    $menuShares.DropDownItems.Add($miShareDisconnect) | Out-Null

    $menuShares.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null

    $miShareOpen = New-Object System.Windows.Forms.ToolStripMenuItem("&Open in Explorer")
    $miShareOpen.ShortcutKeyDisplayString = 'Ctrl+O'
    $miShareOpen.Add_Click({ & $openSelectedShare })
    $menuShares.DropDownItems.Add($miShareOpen) | Out-Null

    $miShareCopyPath = New-Object System.Windows.Forms.ToolStripMenuItem("Copy &Path")
    $miShareCopyPath.ShortcutKeyDisplayString = 'Ctrl+C'
    $miShareCopyPath.Add_Click({ Copy-GuiSharePath -ShareIds (& $getSelectedIds) -OnStatus $guiStatus })
    $menuShares.DropDownItems.Add($miShareCopyPath) | Out-Null

    $menuShares.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null

    $miShareConnectAll = New-Object System.Windows.Forms.ToolStripMenuItem("Connect &All")
    $miShareConnectAll.ShortcutKeys = [System.Windows.Forms.Keys]::Control -bor [System.Windows.Forms.Keys]::Shift -bor [System.Windows.Forms.Keys]::A
    $miShareConnectAll.Add_Click({ $btnConnectAll.PerformClick() })
    $menuShares.DropDownItems.Add($miShareConnectAll) | Out-Null

    $miShareDisconnectAll = New-Object System.Windows.Forms.ToolStripMenuItem("Disconnect A&ll")
    $miShareDisconnectAll.ShortcutKeys = [System.Windows.Forms.Keys]::Control -bor [System.Windows.Forms.Keys]::D
    $miShareDisconnectAll.Add_Click({ $btnDisconnectAll.PerformClick() })
    $menuShares.DropDownItems.Add($miShareDisconnectAll) | Out-Null

    $menuShares.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null

    $miShareRefresh = New-Object System.Windows.Forms.ToolStripMenuItem("&Refresh")
    $miShareRefresh.ShortcutKeys = [System.Windows.Forms.Keys]::F5
    $miShareRefresh.Add_Click({ $btnRefresh.PerformClick() })
    $menuShares.DropDownItems.Add($miShareRefresh) | Out-Null

    $menuShares.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null

    $miShareResetFilters = New-Object System.Windows.Forms.ToolStripMenuItem("Reset &Filters")
    $miShareResetFilters.ShortcutKeys = [System.Windows.Forms.Keys]::Control -bor [System.Windows.Forms.Keys]::Shift -bor [System.Windows.Forms.Keys]::F
    $miShareResetFilters.Add_Click({ & $resetFilters })
    $menuShares.DropDownItems.Add($miShareResetFilters) | Out-Null

    # Credentials menu
    $menuCreds = New-Object System.Windows.Forms.ToolStripMenuItem("&Credentials")

    $miCredCenter = New-Object System.Windows.Forms.ToolStripMenuItem("Open Credential &Center")
    $miCredCenter.ShortcutKeys = [System.Windows.Forms.Keys]::Control -bor [System.Windows.Forms.Keys]::Shift -bor [System.Windows.Forms.Keys]::K
    $miCredCenter.Add_Click({ Show-CredentialsDialog -StartPage Credentials })
    $menuCreds.DropDownItems.Add($miCredCenter) | Out-Null

    $miCredBackup = New-Object System.Windows.Forms.ToolStripMenuItem("Open Credential &Backups")
    $miCredBackup.Add_Click({ Show-CredentialsDialog -StartPage Backup })
    $menuCreds.DropDownItems.Add($miCredBackup) | Out-Null

    $menuCreds.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null

    $miCredExport = New-Object System.Windows.Forms.ToolStripMenuItem("&Export Credentials Backup...")
    $miCredExport.Add_Click({ Export-Credentials })
    $menuCreds.DropDownItems.Add($miCredExport) | Out-Null

    $miCredImportMerge = New-Object System.Windows.Forms.ToolStripMenuItem("Import and &Merge...")
    $miCredImportMerge.Add_Click({ & $invokeCredentialImport $true })
    $menuCreds.DropDownItems.Add($miCredImportMerge) | Out-Null

    $miCredImportReplace = New-Object System.Windows.Forms.ToolStripMenuItem("Import and &Replace...")
    $miCredImportReplace.Add_Click({ & $invokeCredentialImport $false })
    $menuCreds.DropDownItems.Add($miCredImportReplace) | Out-Null

    # Credentials can be saved or removed without the share list changing.
    $menuCreds.Add_DropDownOpening({ Update-WinFormsCommandState })
    $credMenu.Add_Opening({ Update-WinFormsCommandState })

    # Tools menu
    $menuTools = New-Object System.Windows.Forms.ToolStripMenuItem("&Tools")

    $miToolsPreferences = New-Object System.Windows.Forms.ToolStripMenuItem("&Preferences")
    $miToolsPreferences.Add_Click({ Show-PreferencesDialog })
    $menuTools.DropDownItems.Add($miToolsPreferences) | Out-Null

    $miToolsBackup = New-Object System.Windows.Forms.ToolStripMenuItem("Backup / &Restore")
    $miToolsBackup.Add_Click({ Show-BackupDialog })
    $menuTools.DropDownItems.Add($miToolsBackup) | Out-Null

    $menuToolsLogs = New-Object System.Windows.Forms.ToolStripMenuItem("Open &Logs")
    $miToolsLogText = New-Object System.Windows.Forms.ToolStripMenuItem("Open Text Log")
    $miToolsLogText.Add_Click({ Invoke-LogFileOpen -Target text })
    $menuToolsLogs.DropDownItems.Add($miToolsLogText) | Out-Null

    $miToolsLogEvents = New-Object System.Windows.Forms.ToolStripMenuItem("Open Structured Log")
    $miToolsLogEvents.Add_Click({ Invoke-LogFileOpen -Target events })
    $menuToolsLogs.DropDownItems.Add($miToolsLogEvents) | Out-Null

    $miToolsLogFolder = New-Object System.Windows.Forms.ToolStripMenuItem("Open Logs Folder")
    $miToolsLogFolder.Add_Click({ Invoke-LogFileOpen -Target folder })
    $menuToolsLogs.DropDownItems.Add($miToolsLogFolder) | Out-Null
    $menuTools.DropDownItems.Add($menuToolsLogs) | Out-Null

    # Help menu
    $menuHelp = New-Object System.Windows.Forms.ToolStripMenuItem("&Help")

    $miHelpDocs = New-Object System.Windows.Forms.ToolStripMenuItem("&Documentation")
    $miHelpDocs.Add_Click({ Invoke-GuiOpenDocumentation })
    $menuHelp.DropDownItems.Add($miHelpDocs) | Out-Null

    $miHelpShortcuts = New-Object System.Windows.Forms.ToolStripMenuItem("Keyboard &Shortcuts")
    $miHelpShortcuts.ShortcutKeys = [System.Windows.Forms.Keys]::F1
    $miHelpShortcuts.Add_Click({
        Show-KeyboardShortcutsDialog
    })
    $menuHelp.DropDownItems.Add($miHelpShortcuts) | Out-Null

    $miHelpUpdates = New-Object System.Windows.Forms.ToolStripMenuItem("Check for &Updates")
    $miHelpUpdates.Add_Click({ Update-ShareManager -UseGUI })
    $menuHelp.DropDownItems.Add($miHelpUpdates) | Out-Null

    $miHelpAbout = New-Object System.Windows.Forms.ToolStripMenuItem("&About")
    $miHelpAbout.Add_Click({ $btnAbout.PerformClick() })
    $menuHelp.DropDownItems.Add($miHelpAbout) | Out-Null

    $mainMenu.Items.AddRange([System.Windows.Forms.ToolStripItem[]]@($menuFile, $menuShares, $menuCreds, $menuTools, $menuHelp))

    function Update-SelectedShareActions {
        $actions = Get-GuiSelectionActions -Rows (& $getSelectedRows)
        $hasSelection = $actions.Count -gt 0
        $ready = -not (Test-GuiBusy)
        $suffix = if ($actions.Count -gt 1) { " $($actions.Count) Shares" } else { '' }

        $menuEdit.Enabled = $ready -and $actions.Count -eq 1
        $miShareEdit.Enabled = $ready -and $actions.Count -eq 1
        $menuDelete.Enabled = $ready -and $hasSelection
        $miShareDelete.Enabled = $ready -and $hasSelection
        $menuToggle.Enabled = $ready -and $hasSelection
        $menuFavorite.Enabled = $ready -and $hasSelection
        $menuConnect.Enabled = $ready -and $actions.CanConnect
        $miShareConnect.Enabled = $ready -and $actions.CanConnect
        $menuDisconnect.Enabled = $ready -and $actions.CanDisconnect
        $miShareDisconnect.Enabled = $ready -and $actions.CanDisconnect
        $menuOpen.Enabled = $ready -and $actions.CanOpen
        $miShareOpen.Enabled = $ready -and $actions.CanOpen
        $menuCopyPath.Enabled = $hasSelection
        $miShareCopyPath.Enabled = $hasSelection
        $menuCopyPath.Text = if ($actions.Count -gt 1) { "Copy $($actions.Count) Paths" } else { 'Copy Path' }

        $menuConnect.Text = "Connect$suffix"
        $menuDisconnect.Text = "Disconnect$suffix"
        $menuDelete.Text = "Delete$suffix..."
        $menuToggle.Text = "$(if ($actions.Enable) { 'Enable' } else { 'Disable' })$suffix"
        $menuFavorite.Text = if ($actions.Favorite) { "* Add$suffix to Favorites" } else { "* Remove$suffix from Favorites" }
    }

    # Keep toolbar and top filters readable across different window sizes.
    function Update-MainLayout {
        try {
            $clientWidth = $form.ClientSize.Width
            $rightMargin = 15
            $controlGap = 8

            # Right-align filter controls in the header row.
            $chkFavoritesOnly.Left = [Math]::Max(15, $clientWidth - $rightMargin - $chkFavoritesOnly.Width)
            $txtSearch.Left = [Math]::Max(15, $chkFavoritesOnly.Left - $controlGap - $txtSearch.Width)
            $cmbCategory.Left = [Math]::Max(15, $txtSearch.Left - $controlGap - $cmbCategory.Width)

            # Keep hint label readable when the form width is reduced.
            $hintWidth = [Math]::Max(100, $clientWidth - ($lblHint.Left + $rightMargin))
            $lblHint.MaximumSize = New-Object System.Drawing.Size($hintWidth, 0)

            # Maintain a stable split between share actions and system controls.
            $groupGap = 10
            $grpSystem.Left = [Math]::Max(15, $clientWidth - $rightMargin - $grpSystem.Width)
            $grpShares.Width = [Math]::Max(320, $grpSystem.Left - $groupGap - $grpShares.Left)

            # Layout buttons inside Share Actions group.
            $innerPadding = 10
            $buttonGap = 5
            $buttonCount = 4
            $availableWidth = $grpShares.ClientSize.Width - ($innerPadding * 2) - ($buttonGap * ($buttonCount - 1))
            $buttonWidth = [int][Math]::Floor($availableWidth / $buttonCount)
            if ($buttonWidth -lt 80) { $buttonWidth = 80 }

            $x = $innerPadding
            foreach ($btn in @($btnAdd, $btnConnectAll, $btnDisconnectAll, $btnRefresh)) {
                $btn.Left = $x
                $btn.Width = $buttonWidth
                $x += ($buttonWidth + $buttonGap)
            }

            # Let the final button absorb any remainder to avoid visual gaps.
            $remaining = $grpShares.ClientSize.Width - $innerPadding - ($btnRefresh.Left + $btnRefresh.Width)
            if ($remaining -gt 0) {
                $btnRefresh.Width += $remaining
            }

            # Layout buttons inside System group.
            $sysPad = 10
            $sysGap = 5
            $topButtonWidth = [int][Math]::Floor(($grpSystem.ClientSize.Width - ($sysPad * 2) - $sysGap) / 2)
            if ($topButtonWidth -lt 80) { $topButtonWidth = 80 }

            $btnCredentials.Left = $sysPad
            $btnCredentials.Width = $topButtonWidth
            $btnSettings.Left = $btnCredentials.Left + $btnCredentials.Width + $sysGap
            $btnSettings.Width = [Math]::Max(80, $grpSystem.ClientSize.Width - $sysPad - $btnSettings.Left)
            $btnAbout.Left = $sysPad
            $btnAbout.Width = $topButtonWidth
            $btnDocs.Left = $btnAbout.Left + $btnAbout.Width + $sysGap
            $btnDocs.Width = [Math]::Max(80, $grpSystem.ClientSize.Width - $sysPad - $btnDocs.Left)

            # Keep bottom action buttons balanced.
            $bottomGap = 10
            $halfWidth = [int][Math]::Floor(($clientWidth - 30 - $bottomGap) / 2)
            if ($halfWidth -lt 150) { $halfWidth = 150 }

            $btnCLI.Left = 15
            $btnCLI.Width = $halfWidth
            $btnExit.Left = $btnCLI.Right + $bottomGap
            $btnExit.Width = [Math]::Max(150, $clientWidth - 15 - $btnExit.Left)
        }
        catch {
            Write-ActionLog -Message "Update-MainLayout failed: $_" -Level DEBUG -Category 'GUI' -OncePerSeconds 5
        }
    }

    Update-MainLayout

    # Helper function to update the ListView
    function Update-ShareList {
        <# Reloads shares and checks connections in the background. -Cached only reapplies filters. #>
        param([switch]$Cached)
        if (-not $Cached -or $null -eq $script:WinFormsConnectionStates) {
            $script:WinFormsConnectionStates = Get-GuiConnectionStates -DriveLetters @(Get-ShareConfiguration | ForEach-Object { [string]$_.DriveLetter })
        }
        # Redraw once at the end and return to the same rows, instead of flashing an empty list.
        $keepSelected = @($listView.SelectedItems | ForEach-Object { [string]$_.Tag })
        $keepFocused = if ($listView.FocusedItem) { [string]$listView.FocusedItem.Tag } else { $null }
        $keepTop = if ($listView.Items.Count -gt 0 -and $listView.TopItem) { $listView.TopItem.Index } else { 0 }
        $listView.BeginUpdate()
        $listView.Items.Clear()
        # Force cache refresh to ensure we see latest config state
        $allShares = @(Get-ShareConfiguration)
        
        # Temporarily remove event handler to prevent cascading updates
        $cmbCategory.remove_SelectedIndexChanged($script:categoryChangedHandler)
        
        # Refresh category dropdown with latest categories
        $currentSelection = $cmbCategory.SelectedItem
        $cmbCategory.Items.Clear()
        [void]$cmbCategory.Items.Add("All Categories")
        $categories = Get-ShareCategories
        foreach ($cat in $categories) {
            [void]$cmbCategory.Items.Add($cat)
        }
        # Restore selection or default to "All Categories"
        if ($currentSelection -and $cmbCategory.Items.Contains($currentSelection)) {
            $cmbCategory.SelectedItem = $currentSelection
        } else {
            $cmbCategory.SelectedIndex = 0
        }
        
        # Re-attach event handler
        $cmbCategory.Add_SelectedIndexChanged($script:categoryChangedHandler)
        
        # Apply filters
        $shares = $allShares
        
        # Category filter
        if ($cmbCategory.SelectedItem -and $cmbCategory.SelectedItem -ne "All Categories") {
            $selectedCat = $cmbCategory.SelectedItem
            $shares = @($shares | Where-Object { 
                $cat = if ($_.PSObject.Properties['Category']) { $_.Category } else { 'General' }
                $cat -eq $selectedCat
            })
        }
        
        # Favorites filter
        if ($chkFavoritesOnly.Checked) {
            $shares = @($shares | Where-Object { 
                $isFav = if ($_.PSObject.Properties['IsFavorite']) { $_.IsFavorite } else { $false }
                $isFav -eq $true
            })
        }
        
        # Search filter
        $searchText = $txtSearch.Text
        if ($searchText -and $searchText -ne "Search shares..." -and $searchText.Trim().Length -gt 0) {
            $shares = @($shares | Where-Object {
                $_.Name -like "*$searchText*" -or
                $_.SharePath -like "*$searchText*" -or
                $_.DriveLetter -like "*$searchText*" -or
                $_.Description -like "*$searchText*"
            })
        }
        
        $shareCount = if ($shares) { $shares.Count } else { 0 }
        Write-ActionLog -Message "Update-ShareList: Refreshing list with $shareCount shares" -Level DEBUG -Category 'GUI'
        
        $connectedCount = 0
        foreach ($share in $shares) {
            $item = New-Object System.Windows.Forms.ListViewItem
            # Modern colors only the status column; Classic colors the whole row.
            $item.UseItemStyleForSubItems = ($cfgTheme -ne 'Modern')

            # Status column with favorite indicator
            $isConnected = [bool]$script:WinFormsConnectionStates[[string]$share.DriveLetter]
            if ($isConnected) { $connectedCount++ }
            $isFavorite = if ($share.PSObject.Properties['IsFavorite']) { $share.IsFavorite } else { $false }
            # Use angle brackets for favorites, square brackets for regular
            if ($isFavorite) {
                $statusText = if ($isConnected) { "<*>" } else { "< >" }
            } else {
                $statusText = if ($isConnected) { "[*]" } else { "[ ]" }
            }
            $item.Text = $statusText
            $item.ForeColor = if ($isConnected) { [System.Drawing.Color]::Green } else { [System.Drawing.Color]::Red }
            
            # Add tooltip with connection info
            $lastConnected = if ($share.LastConnected) { $share.LastConnected } else { "Never" }
            $connCount = if ($share.PSObject.Properties['ConnectionCount']) { $share.ConnectionCount } else { 0 }
            $item.ToolTipText = "Last Connected: $lastConnected`nConnection Count: $connCount"
            
            # Name column
            [void]$item.SubItems.Add($share.Name)
            
            # Drive column
            [void]$item.SubItems.Add("$($share.DriveLetter):")
            
            # Category column
            $category = if ($share.PSObject.Properties['Category'] -and -not [string]::IsNullOrWhiteSpace($share.Category)) { $share.Category } else { 'General' }
            [void]$item.SubItems.Add($category)
            
            # Path column
            [void]$item.SubItems.Add($share.SharePath)
            
            # Enabled column
            [void]$item.SubItems.Add($(if ($share.Enabled) { "Yes" } else { "No" }))
            
            # Store ShareId in Tag for later reference
            $item.Tag = $share.Id
            
            [void]$listView.Items.Add($item)
        }
        
        # Re-apply sorting if a sorter is set
        if ($listView.ListViewItemSorter) { $listView.Sort() }
        foreach ($listItem in $listView.Items) {
            if ($keepSelected -contains [string]$listItem.Tag) { $listItem.Selected = $true }
            if ($keepFocused -and [string]$listItem.Tag -eq $keepFocused) { $listItem.Focused = $true }
        }
        $listView.EndUpdate()
        if ($keepTop -gt 0 -and $listView.Items.Count -gt 0) {
            try { $listView.TopItem = $listView.Items[[Math]::Min($keepTop, $listView.Items.Count - 1)] } catch { $null = $_ }
        }
        
        # Update status bar
        $visible = $shares.Count
        $totalAvailable = if ($allShares) { $allShares.Count } else { 0 }
        $total = $shares.Count

        $activeFilters = @()
        if ($cmbCategory.SelectedItem -and $cmbCategory.SelectedItem -ne "All Categories") {
            $activeFilters += "Category"
        }
        if ($chkFavoritesOnly.Checked) {
            $activeFilters += "Favorites"
        }
        if ($searchText -and $searchText -ne "Search shares..." -and $searchText.Trim().Length -gt 0) {
            $activeFilters += "Search"
        }

        $statusBar.Text = "Visible: $visible | Total: $totalAvailable | Connected: $connectedCount | Disconnected: $($total - $connectedCount)"
        if ($activeFilters.Count -gt 0) {
            $statusBar.Text += " | Filters: " + ($activeFilters -join ', ')
        }
        $statusBar.Tag = $statusBar.Text
        
        # Connect All and Disconnect All work on every share, also the ones the filters hide.
        # Until the first check, right after the window opens, no state is known.
        $state = if ($script:WinFormsConnectionStates.Count -eq 0) { 'Checking' } else { 'Known' }
        $script:WinFormsShareRows = @($allShares | ForEach-Object {
            [PSCustomObject]@{ Enabled = [bool]$_.Enabled; IsConnected = [bool]$script:WinFormsConnectionStates[[string]$_.DriveLetter]; State = $state }
        })
        $miShareResetFilters.Enabled = $activeFilters.Count -gt 0
        Update-WinFormsCommandState
    }
    
    # Selection changed event to update context menu
    $listView.Add_SelectedIndexChanged({
        Update-SelectedShareActions
    })

    # Search box events
    $txtSearch.Add_Enter({
        if ($txtSearch.Text -eq "Search shares...") {
            $txtSearch.Text = ""
            $txtSearch.ForeColor = [System.Drawing.Color]::Black
        }
    })
    $txtSearch.Add_Leave({
        if ([string]::IsNullOrWhiteSpace($txtSearch.Text)) {
            $txtSearch.Text = "Search shares..."
            $txtSearch.ForeColor = [System.Drawing.Color]::Gray
        }
    })
    $txtSearch.Add_TextChanged({ Update-ShareList -Cached })
    
    # Category filter event
    # Event handlers
    $script:categoryChangedHandler = { Update-ShareList -Cached }
    $cmbCategory.Add_SelectedIndexChanged($script:categoryChangedHandler)
    
    # Favorites checkbox event
    $chkFavoritesOnly.Add_CheckedChanged({ Update-ShareList -Cached })
    
    # Keyboard shortcuts
    $form.KeyPreview = $true
    $form.Add_KeyDown({
        param($eventSender, $e)
        $null = $eventSender
        
        # Ctrl+N: Add New Share
        if ($e.Control -and $e.KeyCode -eq 'N') {
            $btnAdd.PerformClick()
            $e.Handled = $true
        }
        # Ctrl+F: Focus search
        elseif ($e.Control -and $e.KeyCode -eq 'F') {
            $txtSearch.Focus()
            $e.Handled = $true
        }
        # Ctrl+R: Refresh
        elseif ($e.Control -and $e.KeyCode -eq 'R') {
            $btnRefresh.PerformClick()
            $e.Handled = $true
        }
        # Ctrl+Shift+F: Reset all filters
        elseif ($e.Control -and $e.Shift -and $e.KeyCode -eq 'F') {
            & $resetFilters
            $e.Handled = $true
        }
        # F5: Refresh (alternative)
        elseif ($e.KeyCode -eq 'F5') {
            $btnRefresh.PerformClick()
            $e.Handled = $true
        }
        # Ctrl+Shift+A: Connect All
        elseif ($e.Control -and $e.Shift -and $e.KeyCode -eq 'A') {
            $btnConnectAll.PerformClick()
            $e.Handled = $true
        }
        # Ctrl+A: Select all (text or visible shares)
        elseif ($e.Control -and $e.KeyCode -eq 'A') {
            if ($form.ActiveControl -is [System.Windows.Forms.TextBoxBase]) {
                $form.ActiveControl.SelectAll()
            }
            elseif ($listView.Items.Count -gt 0) {
                $listView.Focus()
                $listView.BeginUpdate()
                try {
                    foreach ($item in $listView.Items) {
                        $item.Selected = $true
                    }
                    $listView.Items[0].Focused = $true
                    $listView.EnsureVisible(0)
                }
                finally {
                    $listView.EndUpdate()
                }
                Show-GuiStatusMessage -Message "Selected all visible shares" -DurationMs 2000
            }
            $e.SuppressKeyPress = $true
            $e.Handled = $true
        }
        # Ctrl+O: Open the selected drive in Explorer
        elseif ($e.Control -and -not $e.Shift -and $e.KeyCode -eq 'O') {
            & $openSelectedShare
            $e.SuppressKeyPress = $true
            $e.Handled = $true
        }
        # Ctrl+C in the list: Copy the path of the selected share(s)
        elseif ($e.Control -and -not $e.Shift -and $e.KeyCode -eq 'C' -and $form.ActiveControl -eq $listView -and $listView.SelectedItems.Count -gt 0) {
            Copy-GuiSharePath -ShareIds (& $getSelectedIds) -OnStatus $guiStatus
            $e.SuppressKeyPress = $true
            $e.Handled = $true
        }
        # Ctrl+D: Disconnect All
        elseif ($e.Control -and $e.KeyCode -eq 'D') {
            $btnDisconnectAll.PerformClick()
            $e.Handled = $true
        }
        # Enter in the list: connect or disconnect the selected share(s), like double-click.
        elseif ($e.KeyCode -eq 'Enter' -and $form.ActiveControl -eq $listView -and $listView.SelectedItems.Count -gt 0) {
            $ids = & $getSelectedIds
            Invoke-WinFormsCommand { Invoke-GuiToggleSelectedConnections -ShareIds $ids -OnStatus $guiStatus -OnBusy $guiBusy; Update-ShareList }
            $e.SuppressKeyPress = $true
            $e.Handled = $true
        }
        # Delete: Remove selected share(s)
        elseif ($e.KeyCode -eq 'Delete' -and $listView.SelectedItems.Count -gt 0 -and -not ($form.ActiveControl -is [System.Windows.Forms.TextBoxBase])) {
            Invoke-WinFormsCommand { if (Invoke-GuiRemoveShares -ShareIds @($listView.SelectedItems | ForEach-Object { $_.Tag })) { Update-ShareList -Cached } }
            $e.Handled = $true
        }
    })
    
    # Initial population; connection states are checked once the window is shown.
    Write-StartupStep -Text 'Loading your shares'
    $script:WinFormsConnectionStates = @{}
    Update-ShareList -Cached

    # Reconnect dropped drives (opt-in): re-check now and then, quietly, while nothing else runs.
    $script:GuiKeepConnectedPending = @()
    $keepConnectedTimer = New-Object System.Windows.Forms.Timer
    $keepConnectedTimer.Interval = $script:KEEP_CONNECTED_INTERVAL_SECONDS * 1000
    $keepConnectedTimer.Add_Tick({
        if ((Test-GuiBusy) -or $script:WinFormsCommandRunning) { return }
        if (-not (Get-PreferenceValue -Name 'KeepConnected' -Default $false -AsBoolean)) { return }
        Invoke-WinFormsCommand {
            $check = Invoke-GuiKeepConnectedCheck -Previous $script:WinFormsConnectionStates -OnStatus $guiStatus `
                -Refresh { $null = Update-ShareList; $script:WinFormsConnectionStates }
            if ($check.Reconnected -gt 0) { Update-ShareList -Cached }
        }
    })
    $keepConnectedTimer.Start()

    # Add form disposal handler for proper resource cleanup
    $form.Add_FormClosing({
        param($eventSender, $e)
        $null = $eventSender
        if ((Test-GuiBusy) -or $script:WinFormsCommandRunning) {
            $e.Cancel = $true
            Show-GuiStatusMessage -Message 'Wait for the current operation to finish, then close Share Manager.' -DurationMs 3500
            return
        }
        $script:GuiBusyChanged = $null
        Write-ActionLog -Message "User closed GUI" -Level INFO -Category 'Startup'
        try {
            # Dispose of context menu and its items
            if ($contextMenu) { $contextMenu.Dispose() }
            if ($statusResetTimer) {
                $statusResetTimer.Stop()
                $statusResetTimer.Dispose()
            }
            if ($keepConnectedTimer) {
                $keepConnectedTimer.Stop()
                $keepConnectedTimer.Dispose()
            }
            # ListView will be disposed automatically by form
        }
        catch {
            Write-ActionLog -Message "Error during form cleanup: $_" -Level DEBUG -Category 'GUI'
        }
    })

    # Bring window to front on launch
    $form.Add_Shown({
        # Take the front before the startup window closes, while Windows still allows it.
        $form.TopMost = $true
        $form.Activate()
        $form.BringToFront()
        [void](Set-GuiForeground -Handle $form.Handle)
        $form.TopMost = $false
        Complete-StartupSplash
        if ($listView.Items.Count -gt 0) {
            Show-GuiStatusMessage -Message 'Checking connections...' -DurationMs 0
            Update-ShareList
        }
        $hint = Get-DesktopShortcutHint
        if ($hint) { Show-GuiStatusMessage -Message $hint -DurationMs 8000 }
    })

    Start-GuiRunner
    Write-StartupStep -Text 'Drawing the window'
    try {
        Enable-GuiFormScaling -Form $form
        [void]$form.ShowDialog()
    } finally {
        $script:GuiBusyChanged = $null
        Stop-GuiRunner
    }
}

#endregion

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
