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
