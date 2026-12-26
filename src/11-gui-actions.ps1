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
