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
