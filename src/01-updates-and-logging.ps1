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
