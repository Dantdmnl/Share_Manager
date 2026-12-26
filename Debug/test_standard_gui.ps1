#Requires -Version 5.1
<#
.SYNOPSIS
    Offline smoke test for the standard (Windows Forms) main window.
.DESCRIPTION
    Run with -STA in Windows PowerShell 5.1 and in PowerShell 7; scripts\check.ps1 runs both.
    Uses a temporary APPDATA and sample shares, opens the main window with the Classic and the
    Modern theme, after the startup window, checks its list, menu, status bar and smooth text, then closes it. Without -Theme it runs itself once per theme. The window runs in 5.1; PowerShell 7 (used only when 5.1 is missing) ships a newer
    Windows Forms without some older controls, so the window must be checked there too.
#>
param([ValidateSet('Classic', 'Modern')][string]$Theme)
$ErrorActionPreference = 'Stop'

# One process per theme, as in real use.
if (-not $Theme) {
    $hostPath = (Get-Process -Id $PID).Path
    $failed = 0
    foreach ($each in @('Classic', 'Modern')) {
        & $hostPath -NoProfile -ExecutionPolicy Bypass -STA -File $PSCommandPath -Theme $each
        if ($LASTEXITCODE -ne 0) { $failed++ }
    }
    exit $failed
}

$scriptPath = Join-Path $PSScriptRoot '..\Share_Manager.ps1'
$originalAppData = $env:APPDATA
$originalSkip = $env:SM_SKIP_ENTRYPOINT
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('ShareManagerStandard_' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
$script:Failures = New-Object System.Collections.Generic.List[string]
$edition = "PowerShell $($PSVersionTable.PSVersion.Major).$($PSVersionTable.PSVersion.Minor)"

try {
    $env:APPDATA = $testRoot
    $env:SM_SKIP_ENTRYPOINT = '1'
    . $scriptPath

    # Offline stand-ins: no drive mapping, console, focus changes or modal prompts.
    $script:GuiRunnerMode = 'Inline'
    function Test-ShareConnection { param([string]$DriveLetter) return ($DriveLetter -eq 'G') }
    function Hide-ConsoleWindow { }
    function Show-GuiMessage { return 'OK' }
    function Set-GuiForeground { return $true }

    function Assert-That([bool]$Condition, [string]$Message) {
        if ($Condition) { Write-Host "[OK] $Message" } else { $script:Failures.Add($Message); Write-Host "[X] $Message" -ForegroundColor Red }
    }

    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    Add-Type @'
using System; using System.Runtime.InteropServices;
public static class StandardGuiTest {
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint flags);
    [DllImport("user32.dll")] public static extern bool SystemParametersInfo(uint action, uint param, ref uint value, uint winIni);
    [DllImport("user32.dll")] public static extern int GetWindowLong(IntPtr h, int index);
}
'@
    # Text is smoothed only where Windows smooths text (ClearType); some build servers turn it off.
    $smoothing = [uint32]0; [void][StandardGuiTest]::SystemParametersInfo(0x004A, 0, [ref]$smoothing, 0)

    # The startup window runs no PowerShell code on its own thread: after the runspace that started it
    # is gone, it still animates and closes on request, without an "unhandled exception" dialog.
    Start-StartupSplash
    $stoppedSplash = $script:StartupSplash
    $script:StartupSplash = $null
    # The first start compiles the window; on a cold build server that can take several seconds.
    $deadline = (Get-Date).AddSeconds(15)
    while (-not $stoppedSplash.Sync.Window -and -not $stoppedSplash.Async.IsCompleted -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 100 }
    Start-Sleep -Milliseconds 300
    Assert-That ([bool]$stoppedSplash.Sync.Window) 'The startup window opens'
    [void]$stoppedSplash.Shell.Stop()
    $stoppedSplash.Shell.Dispose()
    if ($stoppedSplash.Sync.Window) {
        Start-Sleep -Milliseconds 300
        Assert-That (-not $stoppedSplash.Sync.Window.WaitClosed(0)) 'The startup window outlives the runspace that started it'
        $stoppedSplash.Sync.Close = $true
        Assert-That ($stoppedSplash.Sync.Window.WaitClosed(3000)) 'The startup window closes on request'
    }
    Assert-That (-not $stoppedSplash.Sync.Error) 'The startup window ends without an error'

    # A request made while another one runs (a click during a refresh) gets its own runner. With one
    # runner both would wait for each other and the window would never answer again.
    $script:Inner = $null
    $script:GuiRunnerMode = 'Background'
    Start-GuiRunner
    $click = New-Object System.Windows.Forms.Timer
    $click.Interval = 100
    $click.Add_Tick({ $click.Stop(); $script:Inner = Invoke-GuiRunner -ScriptBlock { 'inner' } })
    [void](Invoke-GuiRunner -ScriptBlock { 'load' })
    $click.Start()
    $outer = Invoke-GuiRunner -ScriptBlock { Start-Sleep -Milliseconds 800; 'outer' }
    $click.Dispose()
    Assert-That ($outer -eq 'outer' -and $script:Inner -eq 'inner') 'A request during another one finishes, and so does the first'
    Stop-GuiRunner
    $script:GuiRunnerMode = 'Inline'

    foreach ($theme in @($Theme)) {
        $config = New-DefaultSharesConfig
        $config.SetupCompleted = $true
        $config.Preferences.Theme = $theme
        $config.Shares = @(
            (New-ShareEntry -Name 'NAS backup' -SharePath '\\nas\backup' -DriveLetter 'G' -Username 'user'),
            (New-ShareEntry -Name 'Media' -SharePath '\\nas\media' -DriveLetter 'N' -Username 'user' -Enabled $false)
        )
        if (-not (Save-AllShares -Config $config)) { throw 'Could not save sample shares.' }
        Clear-ConfigCache

        $script:Seen = $null
        $timer = New-Object System.Windows.Forms.Timer
        $timer.Interval = 400
        $timer.Add_Tick({
            $main = @([System.Windows.Forms.Application]::OpenForms | Where-Object { $_.Text -like 'Share Manager v*' })[0]
            # Wait for the first connection check too.
            if (-not $main -or -not $script:WinFormsConnectionStates -or $script:WinFormsConnectionStates.Count -eq 0) { return }
            $timer.Stop()
            $main.Left = -4000
            $listView = @($main.Controls | Where-Object { $_ -is [System.Windows.Forms.ListView] })[0]
            $strip = @($main.Controls | Where-Object { $_ -is [System.Windows.Forms.StatusStrip] -or $_.GetType().Name -eq 'StatusBar' })[0]
            $script:Seen = [PSCustomObject]@{
                Columns = if ($listView) { $listView.Columns.Count } else { 0 }
                Rows = if ($listView) { $listView.Items.Count } else { 0 }
                Status = if (-not $strip) { '' } elseif ($strip -is [System.Windows.Forms.StatusStrip]) { [string]$strip.Items[0].Text } else { [string]$strip.Text }
                TitleShades = 0
                Menu = @($main.Controls | Where-Object { $_ -is [System.Windows.Forms.MenuStrip] }).Count
                ScrollAfterRestore = $null
                Idle = ''; Selected = ''; Working = ''; After = ''
            }
            # The texts of the available menu items and toolbar buttons, to compare below.
            $available = {
                $found = New-Object System.Collections.Generic.List[string]
                $pending = New-Object System.Collections.Queue
                $menuStrip = @($main.Controls | Where-Object { $_ -is [System.Windows.Forms.MenuStrip] })[0]
                foreach ($item in $menuStrip.Items) { $pending.Enqueue($item) }
                while ($pending.Count -gt 0) {
                    $item = $pending.Dequeue()
                    if ($item -isnot [System.Windows.Forms.ToolStripMenuItem]) { continue }
                    if ($item.DropDownItems.Count -gt 0) { foreach ($child in $item.DropDownItems) { $pending.Enqueue($child) } }
                    elseif ($item.Enabled) { $found.Add($item.Text.Replace('&', '')) }
                }
                foreach ($button in @($main.Controls | ForEach-Object { $_; $_.Controls } | Where-Object { $_ -is [System.Windows.Forms.Button] -and $_.Enabled })) { $found.Add("[$($button.Text)]") }
                "|$($found -join '|')|"
            }
            Clear-ConfigCache
            $script:Seen.Idle = & $available
            $listView.Items | Where-Object { $_.Tag -eq $config.Shares[0].Id } | ForEach-Object { $_.Selected = $true }
            [System.Windows.Forms.Application]::DoEvents()
            $script:Seen.Selected = & $available
            $script:GuiBulkOperationInProgress = $true; Update-GuiBusyState
            $script:Seen.Working = & $available
            $script:GuiBulkOperationInProgress = $false; Update-GuiBusyState
            $script:Seen.After = & $available
            # Count the shades in the title: text without smoothing has only two.
            $title = @($main.Controls | Where-Object { $_ -is [System.Windows.Forms.Label] -and $_.Text -eq 'Network Shares' })[0]
            if ($title) {
                $bitmap = New-Object System.Drawing.Bitmap $main.Width, $main.Height
                $graphics = [System.Drawing.Graphics]::FromImage($bitmap); $dc = $graphics.GetHdc()
                [void][StandardGuiTest]::PrintWindow($main.Handle, $dc, 1); $graphics.ReleaseHdc($dc); $graphics.Dispose()
                $shades = @{}
                for ($x = $title.Left; $x -lt $title.Right; $x++) { for ($y = $title.Top; $y -lt $title.Bottom; $y++) { $shades[$bitmap.GetPixel($x, $y).ToArgb()] = 1 } }
                $bitmap.Dispose()
                $script:Seen.TitleShades = $shades.Count
            }
            # Maximize, then Restore Down: the list fits its columns again, without a leftover scrollbar.
            if ($listView) {
                $main.WindowState = 'Maximized'; [System.Windows.Forms.Application]::DoEvents()
                $main.WindowState = 'Normal'; [System.Windows.Forms.Application]::DoEvents()
                $script:Seen.ScrollAfterRestore = [bool]([StandardGuiTest]::GetWindowLong($listView.Handle, -16) -band 0x100000)
            }
            $main.Close()
        })
        $timer.Start()
        $openError = $null
        # The startup window runs first, as in real use: it must not change how the main window draws text.
        Start-StartupSplash
        Start-Sleep -Milliseconds 800
        try { Show-GUI } catch { $openError = $_.Exception.Message }
        $timer.Stop(); $timer.Dispose()

        Assert-That (-not $openError) "$theme window opens in $edition$(if ($openError) { ": $openError" })"
        if ($script:Seen) {
            Assert-That ($script:Seen.Columns -eq 6 -and $script:Seen.Rows -eq 2) "$theme window lists both shares in six columns"
            Assert-That ($script:Seen.Menu -eq 1) "$theme window has its menu"
            Assert-That ($script:Seen.Status -ne '') "$theme window shows a status line"
            $has = { param($State, $Text) $script:Seen.$State.Contains("|$Text|") }
            Assert-That (-not (& $has Idle 'Connect All') -and -not (& $has Idle '[Connect All]') -and (& $has Idle 'Disconnect All') -and (& $has Idle '[Disconnect All]')) "$theme window: Connect All is unavailable when only disabled shares are not connected, in the menu too"
            Assert-That (-not (& $has Idle 'Export Credentials Backup...') -and -not (& $has Idle 'Reset Filters') -and -not (& $has Idle 'Edit Selected')) "$theme window: nothing to export, reset or edit, so those are unavailable"
            Assert-That ((& $has Selected 'Edit Selected') -and (& $has Selected 'Disconnect Selected') -and -not (& $has Selected 'Connect Selected')) "$theme window: the Shares menu follows the selection"
            Assert-That ($script:Seen.Working -eq '|Exit|Copy Path|Documentation|Keyboard Shortcuts|About|Open Text Log|Open Structured Log|Open Logs Folder|[About]|[Open Docs]|[Exit]|') "$theme window: while work runs, only what does not have to wait is available"
            Assert-That ($script:Seen.After -eq $script:Seen.Selected) "$theme window: afterwards the same commands are available again"
            Assert-That ($script:Seen.ScrollAfterRestore -eq $false) "$theme window list has no horizontal scrollbar after Maximize and Restore Down"
            if ($smoothing -ne 0) {
                Assert-That ($script:Seen.TitleShades -gt 2) "$theme window draws smooth text after the startup window ($($script:Seen.TitleShades) shades in the title)"
            } else {
                Write-Host "[SKIP] Windows does not smooth text here, so text smoothing is not checked."
            }
        } else {
            Assert-That $false "$theme window was shown"
        }
    }
}
finally {
    $env:APPDATA = $originalAppData
    $env:SM_SKIP_ENTRYPOINT = $originalSkip
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}

if ($script:Failures.Count -gt 0) {
    Write-Host "[X] Standard GUI smoke test failed in ${edition}: $($script:Failures.Count) check(s)" -ForegroundColor Red
    exit 1
}
Write-Host "[OK] Standard GUI smoke test passed in $edition"
