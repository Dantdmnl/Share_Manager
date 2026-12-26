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
