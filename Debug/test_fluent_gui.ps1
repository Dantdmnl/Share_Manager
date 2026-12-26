#Requires -Version 5.1
<#
.SYNOPSIS
    Offline smoke test for the Fluent (WPF) interface.
.DESCRIPTION
    Run with pwsh -NoProfile -STA -File .\Debug\test_fluent_gui.ps1 (PowerShell 7.5 or later).
    Uses a temporary APPDATA and sample shares, opens the main window off-screen, drives sorting,
    search, filters, the share context menu and the Delete key, then closes it. Exits 0 without
    testing when this host cannot run the Fluent interface.
#>
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Core' -or $PSVersionTable.PSVersion -lt [version]'7.5.0') {
    Write-Host "[SKIP] The Fluent interface needs PowerShell 7.5 or later (this is $($PSVersionTable.PSVersion))."
    exit 0
}

$scriptPath = Join-Path $PSScriptRoot '..\Share_Manager.ps1'
$originalAppData = $env:APPDATA
$originalSkip = $env:SM_SKIP_ENTRYPOINT
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('ShareManagerFluent_' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $testRoot -Force | Out-Null
$script:Failures = New-Object System.Collections.Generic.List[string]

try {
    $env:APPDATA = $testRoot
    $env:SM_SKIP_ENTRYPOINT = '1'
    . $scriptPath

    if (-not (Test-FluentGuiRuntime)) {
        Write-Host '[SKIP] WPF ThemeMode is not available in this host.'
        exit 0
    }

    $config = New-DefaultSharesConfig
    $config.SetupCompleted = $true
    $config.Preferences.Theme = 'Modern'
    $nas = New-ShareEntry -Name 'NAS backup' -SharePath '\\nas\backup' -DriveLetter 'G' -Username 'user' -Description 'Nightly backups'
    $nas.IsFavorite = $true; $nas.Category = 'Backups'
    $media = New-ShareEntry -Name 'Media' -SharePath '\\nas\media' -DriveLetter 'N' -Username 'user'
    $media.Category = 'Media'
    $projects = New-ShareEntry -Name 'Projects' -SharePath '\\server\projects' -DriveLetter 'P' -Username 'user'
    $archive = New-ShareEntry -Name 'Old archive' -SharePath '\\old\archive' -DriveLetter 'Z' -Username 'user' -Enabled $false
    $config.Shares = @($nas, $media, $projects, $archive)
    if (-not (Save-AllShares -Config $config)) { throw 'Could not save sample shares.' }
    Clear-ConfigCache

    # Offline stand-ins: no drive mapping, console or modal prompts. The stand-ins live in this
    # runspace, so the window steps run network work inline; the runner is tested separately below.
    $script:GuiRunnerMode = 'Inline'
    function Test-ShareConnection { param([string]$DriveLetter) return ($DriveLetter -in @('G', 'N')) }
    function Hide-ConsoleWindow { }
    function Show-GuiMessage { return 'Yes' }
    function Set-GuiClipboardText { param([string]$Text) $script:Copied = $Text; return $true }
    function Start-Process { param($FilePath, $ArgumentList) $null = $FilePath; $script:Opened = "$ArgumentList" }

    function Assert-That([bool]$Condition, [string]$Message) {
        if ($Condition) { Write-Host "[OK] $Message" } else { $script:Failures.Add($Message); Write-Host "[X] $Message" -ForegroundColor Red }
    }
    function Get-RowNames($Window) { return @($Window.FindName('ShareList').Items | ForEach-Object { $_.Name }) }
    function Send-Key($Window, [System.Windows.Input.Key]$Key, [System.Windows.IInputElement]$Target) {
        $source = [System.Windows.PresentationSource]::FromVisual($Window)
        $keyArgs = New-Object System.Windows.Input.KeyEventArgs([System.Windows.Input.Keyboard]::PrimaryDevice, $source, 0, $Key)
        $keyArgs.RoutedEvent = [System.Windows.Input.Keyboard]::PreviewKeyDownEvent
        $Target.RaiseEvent($keyArgs)
    }

    Initialize-FluentGuiRuntime

    # Each step runs after the previous one, so the debounced search has time to apply.
    $script:Steps = New-Object System.Collections.Generic.Queue[scriptblock]
    $script:Steps.Enqueue({
        param($w)
        $list = $w.FindName('ShareList')
        Assert-That ($list.Items.Count -eq 4) 'All four shares are listed'
        Assert-That ($w.FindName('SummaryText').Text -eq '2 of 4 connected') 'Summary counts connected shares'
        Assert-That ((Get-RowNames $w)[0] -eq 'Media') 'Rows start sorted by name'
        $statusHeader = $list.View.Columns[0].Header
        $statusHeader.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
        Assert-That (((Get-RowNames $w) -join ',') -eq 'Media,NAS backup,Projects,Old archive') 'Status sort lists connected, not connected, then disabled'
        $w.FindName('SearchBox').Text = 'backup'
    })
    $script:Steps.Enqueue({
        param($w)
        Assert-That (((Get-RowNames $w) -join ',') -eq 'NAS backup') 'Search filters by name and description'
        $w.FindName('SearchBox').Text = ''
    })
    $script:Steps.Enqueue({
        param($w)
        Assert-That ($w.FindName('ShareList').Items.Count -eq 4) 'Clearing search restores all shares'
        $toggle = $w.FindName('FavoritesToggle')
        $toggle.IsChecked = $true
        $toggle.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
        Assert-That (((Get-RowNames $w) -join ',') -eq 'NAS backup') 'Favorites filter shows favorites only'
        $toggle.IsChecked = $false
        $toggle.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent)))

        $list = $w.FindName('ShareList')
        $list.SelectedItem = @($list.Items | Where-Object { $_.Name -eq 'Projects' })[0]
        $menu = $w.FindName('ShareMenu')
        $menu.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.ContextMenu]::OpenedEvent)))
        Assert-That ($w.FindName('CtxConnect').IsEnabled -and -not $w.FindName('CtxDisconnect').IsEnabled) 'Context menu offers Connect for a disconnected share'
        Assert-That (-not $w.FindName('CtxOpen').IsEnabled -and $w.FindName('CtxCopyPath').IsEnabled) 'A disconnected share can be copied but not opened'
        Assert-That ($w.FindName('CtxFavorite').Header -eq 'Add to favorites') 'Context menu offers Add to favorites'
        $w.FindName('CtxFavorite').RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.MenuItem]::ClickEvent)))
        $row = @($list.Items | Where-Object { $_.Name -eq 'Projects' })[0]
        Assert-That ($row.IsFavorite) 'Add to favorites saves and refreshes the row'

        # Several shares: every action applies to all of them, and the menu says so.
        $list.SelectedItems.Clear()
        foreach ($name in 'Media', 'Projects') { [void]$list.SelectedItems.Add(@($list.Items | Where-Object { $_.Name -eq $name })[0]) }
        $menu.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.ContextMenu]::OpenedEvent)))
        Assert-That ($w.FindName('CtxConnect').IsEnabled -and $w.FindName('CtxDisconnect').IsEnabled -and $w.FindName('CtxConnect').Header -eq 'Connect 2 shares') 'Context menu offers Connect and Disconnect for a mixed selection'
        Assert-That ($w.FindName('CtxToggleEnabled').IsEnabled -and $w.FindName('CtxFavorite').IsEnabled -and -not $w.FindName('CtxEdit').IsEnabled) 'Enable and favorites work on several shares; Edit needs one'

        Assert-That (-not $w.FindName('CtxOpen').IsEnabled -and $w.FindName('CtxCopyPath').Header -eq 'Copy 2 paths') 'Several shares: copy all paths, open none'
        $w.FindName('CtxCopyPath').RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.MenuItem]::ClickEvent)))
        Assert-That ($script:Copied -match 'nas.media' -and $script:Copied -match 'server.projects') 'Copy path copies every selected path'
        $list.SelectedItems.Clear()
        $list.SelectedItem = @($list.Items | Where-Object { $_.Name -eq 'Media' })[0]
        $menu.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.ContextMenu]::OpenedEvent)))
        Assert-That ($w.FindName('CtxOpen').IsEnabled) 'Context menu offers Open in Explorer for a connected share'
        $w.FindName('CtxOpen').RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.MenuItem]::ClickEvent)))
        Assert-That ($script:Opened -eq 'N:\') 'Open in Explorer opens the drive'

        # What cannot be used is unavailable and looks it: buttons, menu items and their icons.
        $more = $w.FindName('MoreButton').ContextMenu
        $opened = { param($target) $target.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.ContextMenu]::OpenedEvent))) }
        & $opened $more
        Assert-That (-not $w.FindName('MoreExportCredentials').IsEnabled -and $w.FindName('MoreImportMerge').IsEnabled) 'Export credentials is unavailable while none are saved'
        $script:GuiBulkOperationInProgress = $true; Update-GuiBusyState; & $opened $menu
        $waiting = 'AddButton', 'RefreshButton', 'ConnectAllButton', 'DisconnectAllButton', 'CredentialsButton', 'MoreCredentialCenter', 'MorePreferences',
            'MoreBackup', 'MoreUpdates', 'MoreSwitchCli', 'CtxConnect', 'CtxOpen', 'CtxEdit', 'CtxDelete'
        $wrong = @($waiting | Where-Object {
            $e = $w.FindName($_); $shown = if ($e -is [System.Windows.Controls.MenuItem]) { $e.Icon } else { $e }
            $e.IsEnabled -or $shown.Opacity -ge 1
        })
        Assert-That ($wrong.Count -eq 0) "While work runs, commands that wait are unavailable and faded$(if ($wrong) { ": not $($wrong -join ', ')" })"
        Assert-That ($w.FindName('CtxCopyPath').IsEnabled -and $w.FindName('MoreLogText').IsEnabled -and $w.FindName('MoreAbout').Icon.Opacity -eq 1) 'While work runs, copy path, logs and about stay available'
        Assert-That ([string]$w.FindName('AddLabel').Foreground -eq [string]$w.FindName('ConnectAllLabel').Foreground) 'The unavailable accent button is as readable as the others'
        $script:GuiBulkOperationInProgress = $false; Update-GuiBusyState; & $opened $menu
        $wrong = @($waiting | Where-Object {
            $e = $w.FindName($_); $shown = if ($e -is [System.Windows.Controls.MenuItem]) { $e.Icon } else { $e }
            $e.IsEnabled -ne ($shown.Opacity -eq 1) -or ($_ -ne 'CtxConnect' -and -not $e.IsEnabled)
        })
        Assert-That ($wrong.Count -eq 0) "Afterwards they are available again$(if ($wrong) { ": not $($wrong -join ', ')" })"

        $search = $w.FindName('SearchBox')
        $list.SelectedItem = @($list.Items | Where-Object { $_.Name -eq 'Old archive' })[0]
        [void]$search.Focus()
        Send-Key $w ([System.Windows.Input.Key]::Delete) $search
        Assert-That ($list.Items.Count -eq 4) 'Delete in the search box does not delete shares'
        [void]$list.Focus()
        Send-Key $w ([System.Windows.Input.Key]::Delete) $list
        Assert-That (((Get-RowNames $w) -join ',') -notmatch 'Old archive' -and $list.Items.Count -eq 3) 'Delete key removes the selected share after confirmation'
        Assert-That (@(Get-ShareConfiguration).Count -eq 3) 'Deletion is saved to the configuration'
        # A portrait screen: the narrowest window.
        $w.Width = 480
    })
    $script:Steps.Enqueue({
        param($w)
        $box = { param($name) $e = $w.FindName($name); $e.TransformToAncestor($w).TransformBounds((New-Object System.Windows.Rect(0, 0, $e.ActualWidth, $e.ActualHeight))) }
        $inside = { param($rect) $rect.Right -le ($w.FindName('HeaderGrid').TransformToAncestor($w).TransformBounds((New-Object System.Windows.Rect(0, 0, $w.FindName('HeaderGrid').ActualWidth, 1))).Right + 1) }
        Assert-That (-not (& $box 'TitlePanel').IntersectsWith((& $box 'FilterPanel')) -and (& $inside (& $box 'FilterPanel'))) 'Narrow window: filters move below the title, without overlap'
        $left = & $box 'CommandPanel'; $right = & $box 'CommandRightPanel'
        Assert-That ($left.Right -le $right.Left -and (& $inside $right)) 'Narrow window: command buttons fit without overlap'
        Assert-That ($w.FindName('ConnectAllLabel').Visibility -ne 'Visible') 'Narrow window: command buttons show icons only'
        $w.Width = 980
    })
    $script:Steps.Enqueue({
        param($w)
        Assert-That ([System.Windows.Controls.Grid]::GetRow($w.FindName('FilterPanel')) -eq 0 -and $w.FindName('ConnectAllLabel').Visibility -eq 'Visible') 'Wide window: filters beside the title and labelled buttons again'
    })

    [System.Windows.EventManager]::RegisterClassHandler([System.Windows.Window], [System.Windows.FrameworkElement]::LoadedEvent, [System.Windows.RoutedEventHandler]{
        param($w)
        $w.WindowStartupLocation = 'Manual'; $w.Left = -4000; $w.Top = 100; $w.ShowActivated = $false
        $timer = New-Object System.Windows.Threading.DispatcherTimer
        $timer.Interval = [TimeSpan]::FromMilliseconds(600)
        $timer.Tag = $w
        $timer.Add_Tick({
            param($t)
            $win = $t.Tag
            try {
                if ($script:Steps.Count -gt 0) { & ($script:Steps.Dequeue()) $win; return }
            } catch {
                $script:Failures.Add("Step error: $_")
                Write-Host "[X] Step error: $_" -ForegroundColor Red
            }
            $t.Stop()
            $win.Close()
        })
        $timer.Start()
    })

    $shown = Show-FluentGUI
    Assert-That ($shown -eq $true) 'Fluent window opened and closed'
    Assert-That ($script:Steps.Count -eq 0) 'All interaction steps ran'

    # Background runner: work runs on another thread while the dispatcher keeps processing.
    $script:GuiRunnerMode = 'Background'
    Start-GuiRunner
    Assert-That ($null -ne $script:GuiRunner) 'Background runner starts'
    $uiThread = [Threading.Thread]::CurrentThread.ManagedThreadId
    $workerThread = Invoke-GuiRunner -ScriptBlock { [Threading.Thread]::CurrentThread.ManagedThreadId }
    Assert-That ($workerThread -and $workerThread -ne $uiThread) 'Runner work runs off the UI thread'
    $script:Ticks = 0
    $ticker = New-Object System.Windows.Threading.DispatcherTimer
    $ticker.Interval = [TimeSpan]::FromMilliseconds(50)
    $ticker.Add_Tick({ $script:Ticks++ })
    $ticker.Start()
    $product = Invoke-GuiRunner -ArgumentList @(6, 7) -ScriptBlock { param($a, $b) Start-Sleep -Milliseconds 600; $a * $b }
    $ticker.Stop()
    Assert-That ($product -eq 42) 'Runner passes arguments and returns output'
    Assert-That ($script:Ticks -ge 5) "UI stays responsive while the runner works ($($script:Ticks) timer ticks)"
    $caught = $null
    try { Invoke-GuiRunner -ScriptBlock { throw 'synthetic runner failure' } } catch { $caught = $_.Exception.Message }
    Assert-That ($caught -like '*synthetic runner failure*') 'Runner errors reach the caller'
    # A request made while another one runs (a click during a refresh) gets its own runner. With one
    # runner both would wait for each other and the window would never answer again.
    $script:Inner = $null
    $click = New-Object System.Windows.Threading.DispatcherTimer
    $click.Interval = [TimeSpan]::FromMilliseconds(100)
    $click.Add_Tick({ $click.Stop(); $script:Inner = Invoke-GuiRunner -ScriptBlock { 'inner' } })
    $click.Start()
    $outer = Invoke-GuiRunner -ScriptBlock { Start-Sleep -Milliseconds 800; 'outer' }
    Assert-That ($outer -eq 'outer' -and $script:Inner -eq 'inner') 'A request during another one finishes, and so does the first'
    $states = Get-GuiConnectionStates -DriveLetters @('G')
    Assert-That ($states -is [hashtable] -and $states.ContainsKey('G')) 'Connection states come back from the runner'
    Assert-That ([int]$script:GuiRunnerDepth -eq 0 -and -not (Test-GuiBusy)) 'Busy state clears after runner work'
    Stop-GuiRunner
}
finally {
    $env:APPDATA = $originalAppData
    $env:SM_SKIP_ENTRYPOINT = $originalSkip
    Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
}

if ($script:Failures.Count -gt 0) {
    Write-Host "[X] Fluent GUI smoke test failed: $($script:Failures.Count) check(s)" -ForegroundColor Red
    exit 1
}
Write-Host '[OK] Fluent GUI smoke test passed'
