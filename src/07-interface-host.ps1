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

function Get-PowerShell7Installation {
    <# .SYNOPSIS
        Finds the newest stable PowerShell 7 without starting it. Returns Path and Version, or $null.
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
        PowerShell 7.5+ for the Modern theme when available; otherwise the running edition.
    #>
    $theme = Get-PreferenceValue -Name 'Theme' -Default 'Classic'
    $fluentStyle = Get-PreferenceValue -Name 'FluentStyle' -Default $true -AsBoolean
    if ($theme -eq 'Modern' -and $fluentStyle -and (Get-WindowsBuildNumber) -ge (Get-FluentRequirement).WindowsBuild) {
        $pwsh = Get-PowerShell7Installation
        if ($pwsh -and $pwsh.Version -ge (Get-FluentRequirement).PowerShell) { return $pwsh.Path }
    }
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
    Write-ActionLog -Message "Starting Share Manager ($Mode) with $HostPath" -Level INFO -Category 'Startup'
    if ($Mode -eq 'CLI') {
        Start-Process -FilePath 'cmd.exe' -ArgumentList ("/c start `"Share Manager CLI`" `"$HostPath`" $argumentLine") -WindowStyle Hidden
    } else {
        Start-Process -FilePath $HostPath -ArgumentList $argumentLine -WindowStyle Hidden
    }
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
        $dialog.Controls.AddRange(@($label, $progress))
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
    $form.Controls.AddRange(@($heading, $body, $note, $install, $later))
    $form.AcceptButton = $install
    $form.CancelButton = $later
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
            Start-ShareManagerProcess -Mode GUI -HostPath $pwsh.Path -NoHostSwitch
            return 'Relaunched'
        }
        { $_ -in @('OfferInstall', 'OfferUpgrade') } {
            if (-not $AllowOffer) { return 'Standard' }
            Set-GuiVisualStyle -Theme 'Modern'
            $kind = if ($plan -eq 'OfferUpgrade') { 'Upgrade' } else { 'Install' }
            if ((Show-PowerShell7Offer -Kind $kind -InstalledVersion $(if ($pwsh) { $pwsh.Version })) -ne 'Install') {
                [void](Set-PreferenceValue -Name 'PowerShell7Prompt' -Value 'Declined')
                Write-ActionLog -Message 'PowerShell 7 offer declined' -Category 'Host'
                return 'Standard'
            }
            if (-not (Invoke-PowerShell7Setup -Upgrade:($kind -eq 'Upgrade'))) { return 'Standard' }
            $ready = Get-PowerShell7Installation
            [void](Show-GuiMessage -Message 'PowerShell 7 is ready. Share Manager will reopen with the modern interface.' -Title 'Share Manager')
            Start-ShareManagerProcess -Mode GUI -HostPath $ready.Path -NoHostSwitch
            return 'Relaunched'
        }
        default { return 'Standard' }
    }
}

function Start-GuiMode {
    <# .SYNOPSIS
        Runs setup if needed, then the Fluent interface (PowerShell 7.5+, Modern theme) or the WinForms interface.
    #>
    param([bool]$NeedsSetup, [switch]$NoHostSwitch)
    $script:UseGUI = $true
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing

    # Move to PowerShell 7 before setup when it is installed. GUI setup defaults to Modern.
    $planTheme = if ($NeedsSetup) { 'Modern' } else { $null }
    $hostChoice = Resolve-GuiHost -NoHostSwitch:$NoHostSwitch -Theme $planTheme
    if ($hostChoice -eq 'Relaunched') { return }
    if ($hostChoice -eq 'Fluent') { Initialize-FluentGuiRuntime }
    # Load the background runner while setup or the main window is prepared.
    Start-GuiRunner

    if ($NeedsSetup) {
        if (-not (Initialize-Config-GUI)) {
            Write-Host "Setup cancelled. Exiting..." -ForegroundColor Yellow
            return
        }
    }
    if ($hostChoice -ne 'Fluent') {
        $hostChoice = Resolve-GuiHost -NoHostSwitch:$NoHostSwitch -AllowOffer
        if ($hostChoice -eq 'Relaunched') { return }
        if ($hostChoice -eq 'Fluent') { Initialize-FluentGuiRuntime }
    }

    # Ensure automap scripts exist and match this version when persistent mapping is enabled.
    if (Get-PreferenceValue -Name "PersistentMapping" -Default $false -AsBoolean) {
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
}

#endregion
