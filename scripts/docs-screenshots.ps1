#Requires -Version 5.1
<#
.SYNOPSIS
    Makes the screenshots in docs/assets from example data, without showing windows on screen.

.DESCRIPTION
    Each screenshot runs in its own process with a temporary %APPDATA%, so your own shares,
    passwords and settings are never read or changed. The example shares are fictional and no
    network is used: connection states are fixed.

    Windows open beside all monitors and are never activated. Windows draws the frame; the
    Windows 11 style content is drawn by WPF itself, because Windows does not render it off
    screen. Messages are written to the console instead of shown.

    Makes gui.png and gui-dark.png (Windows 11 style, needs PowerShell 7.5+), gui-standard.png
    (Windows PowerShell 5.1) and cli.png. Run it after set-version.ps1, so the window shows the
    new version.

.PARAMETER Only
    Makes only the named screenshots: gui, gui-dark, gui-standard, cli.

.PARAMETER OutputFolder
    Where to save the screenshots. Default: docs/assets.

.EXAMPLE
    .\scripts\docs-screenshots.ps1
.EXAMPLE
    .\scripts\docs-screenshots.ps1 -Only cli
#>
param(
    [string[]]$Only,
    [string]$OutputFolder,
    # Internal: the screenshot a child process makes.
    [ValidateSet('', 'fluent', 'winforms', 'cli')][string]$Mode = '',
    [string]$OutFile,
    [switch]$Dark
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

if (-not $Mode) {
    if (-not $OutputFolder) { $OutputFolder = Join-Path $root 'docs\assets' }
    if (-not (Test-Path -LiteralPath $OutputFolder)) { New-Item -ItemType Directory -Path $OutputFolder -Force | Out-Null }
    $OutputFolder = (Resolve-Path -LiteralPath $OutputFolder).Path
    $windowsPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $pwsh = Get-Command pwsh.exe -ErrorAction SilentlyContinue
    $shots = @(
        @{ Name = 'gui'; Mode = 'fluent'; Host = 'pwsh'; Extra = @() }
        @{ Name = 'gui-dark'; Mode = 'fluent'; Host = 'pwsh'; Extra = @('-Dark') }
        @{ Name = 'gui-standard'; Mode = 'winforms'; Host = 'windows'; Extra = @() }
        @{ Name = 'cli'; Mode = 'cli'; Host = 'windows'; Extra = @() }
    )
    $names = @($Only | ForEach-Object { $_ -split '[,\s]+' } | Where-Object { $_ })
    foreach ($name in $names) { if (@($shots.Name) -notcontains $name) { throw "Unknown screenshot '$name'. Use: $(@($shots.Name) -join ', ')" } }
    $failed = 0
    foreach ($shot in $shots) {
        if ($names.Count -and $names -notcontains $shot.Name) { continue }
        $exe = $windowsPowerShell
        if ($shot.Host -eq 'pwsh') {
            if (-not $pwsh) { Write-Host "$($shot.Name): skipped, needs PowerShell 7.5+." -ForegroundColor Yellow; continue }
            $exe = $pwsh.Source
        }
        $target = Join-Path $OutputFolder "$($shot.Name).png"
        $log = [IO.Path]::GetTempFileName()
        $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-File', ('"{0}"' -f $PSCommandPath), '-Mode', $shot.Mode, '-OutFile', ('"{0}"' -f $target)) + $shot.Extra
        $process = Start-Process -FilePath $exe -ArgumentList $arguments -PassThru -WindowStyle Hidden -RedirectStandardOutput $log -RedirectStandardError "$log.err"
        $null = $process.Handle  # keeps ExitCode available after the process ends
        if (-not $process.WaitForExit(120000)) { $process.Kill(); Write-Host "$($shot.Name): timed out." -ForegroundColor Red; $failed++; continue }
        $output = @(Get-Content -LiteralPath $log, "$log.err" -ErrorAction SilentlyContinue)
        Remove-Item -LiteralPath $log, "$log.err" -Force -ErrorAction SilentlyContinue
        $saved = $output | Where-Object { $_ -like 'SAVED*' } | Select-Object -First 1
        if ($process.ExitCode -eq 0 -and $saved) { Write-Host "$($shot.Name): $($saved.Substring(6))" -ForegroundColor Green }
        else { Write-Host "$($shot.Name): failed" -ForegroundColor Red; $output | ForEach-Object { Write-Host "  $_" }; $failed++ }
    }
    if ($failed) { exit 1 }
    exit 0
}

# --- Child process: one screenshot -------------------------------------------------------------

$dataFolder = Join-Path ([IO.Path]::GetTempPath()) ('sm_screenshots_' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dataFolder | Out-Null
$env:APPDATA = $dataFolder
$env:SM_SKIP_ENTRYPOINT = '1'
. (Join-Path $root 'Share_Manager.ps1')
$env:SM_SKIP_ENTRYPOINT = $null
$script:GuiRunnerMode = 'Inline'
Add-Type -AssemblyName System.Drawing, System.Windows.Forms

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
public static class DocsScreenshot {
    [DllImport("user32.dll")] static extern bool PrintWindow(IntPtr window, IntPtr dc, uint flags);
    [DllImport("user32.dll")] static extern IntPtr GetDC(IntPtr window);
    [DllImport("user32.dll")] static extern int ReleaseDC(IntPtr window, IntPtr dc);
    [DllImport("gdi32.dll")] static extern IntPtr CreateCompatibleDC(IntPtr dc);
    [DllImport("gdi32.dll")] static extern IntPtr CreateCompatibleBitmap(IntPtr dc, int width, int height);
    [DllImport("gdi32.dll")] static extern IntPtr SelectObject(IntPtr dc, IntPtr item);
    [DllImport("gdi32.dll")] static extern bool DeleteDC(IntPtr dc);
    [DllImport("gdi32.dll")] public static extern bool DeleteObject(IntPtr item);
    [StructLayout(LayoutKind.Sequential)] public struct Rect { public int Left, Top, Right, Bottom; }
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr window, out Rect rect);
    [DllImport("dwmapi.dll")] static extern int DwmGetWindowAttribute(IntPtr window, int attribute, out Rect rect, int size);
    [DllImport("user32.dll")] static extern IntPtr SendMessage(IntPtr window, int message, IntPtr wParam, IntPtr lParam);
    // Draws the title bar as active, as it looks in use, without taking the focus (WM_NCACTIVATE).
    public static void DrawActive(IntPtr window) { SendMessage(window, 0x86, (IntPtr)1, IntPtr.Zero); }
    // The visible window inside the captured bitmap: without the invisible resize border around it.
    public static Rect VisibleBounds(IntPtr window) {
        Rect outer, visible;
        GetWindowRect(window, out outer);
        if (DwmGetWindowAttribute(window, 9, out visible, Marshal.SizeOf(typeof(Rect))) != 0) { visible = outer; }
        Rect result;
        result.Left = visible.Left - outer.Left; result.Top = visible.Top - outer.Top;
        result.Right = visible.Right - outer.Left; result.Bottom = visible.Bottom - outer.Top;
        return result;
    }
    // Returns an HBITMAP of the whole window, frame included (PW_RENDERFULLCONTENT).
    public static IntPtr Capture(IntPtr window, int width, int height) {
        IntPtr screen = GetDC(IntPtr.Zero);
        IntPtr memory = CreateCompatibleDC(screen);
        IntPtr bitmap = CreateCompatibleBitmap(screen, width, height);
        IntPtr previous = SelectObject(memory, bitmap);
        PrintWindow(window, memory, 2);
        SelectObject(memory, previous);
        DeleteDC(memory);
        ReleaseDC(IntPtr.Zero, screen);
        return bitmap;
    }
    // WPF windows: capture off the UI thread, so WPF keeps rendering while Windows waits for it.
    public static Task<IntPtr> CaptureAsync(IntPtr window, int width, int height) {
        return Task.Run(() => Capture(window, width, height));
    }
}
'@

function ConvertFrom-HBitmap([IntPtr]$Handle) {
    $image = [System.Drawing.Image]::FromHbitmap($Handle)
    [void][DocsScreenshot]::DeleteObject($Handle)
    return $image
}

function Save-Screenshot($Image) {
    $Image.Save($OutFile, [System.Drawing.Imaging.ImageFormat]::Png)
    [Console]::WriteLine("SAVED $($Image.Width)x$($Image.Height) $OutFile")
}

# Example data only.
$config = New-DefaultSharesConfig
$config.SetupCompleted = $true
$config.Preferences.Theme = 'Modern'
$config.Preferences.PreferredMode = 'GUI'
$newShare = {
    param($Name, $Path, $Letter, $User, $Category, $Favorite, $Enabled, $Count, $Description)
    $share = New-ShareEntry -Name $Name -SharePath $Path -DriveLetter $Letter -Username $User -Description $Description -Enabled $Enabled
    $share.Category = $Category; $share.IsFavorite = $Favorite; $share.ConnectionCount = $Count
    if ($Count) { $share.LastConnected = (Get-Date).AddHours(-$Count).ToString('yyyy-MM-dd HH:mm:ss') }
    $share
}
$config.Shares = @(
    (& $newShare 'Photos' '\\nas\photos' 'P' 'nas\anna' 'Home' $true $true 42 'Family photos')
    (& $newShare 'Backups' '\\nas\backup' 'B' 'nas\anna' 'Backups' $false $true 18 'Nightly backups')
    (& $newShare 'Media' '\\nas\media' 'M' 'nas\anna' 'Media' $false $true 7 'Music and video')
    (& $newShare 'Projects' '\\fileserver\projects' 'W' 'CORP\anna' 'Work' $true $true 25 'Team projects')
    (& $newShare 'Archive' '\\fileserver\archive' 'X' 'CORP\anna' 'Work' $false $false 0 'Old projects')
)
Save-AllShares -Config $config | Out-Null
Clear-ConfigCache

# Fixed states instead of network checks, and no dialogs on screen.
$script:ExampleConnected = @('P', 'B', 'W')
function Test-ShareConnection { param([string]$DriveLetter) return ($script:ExampleConnected -contains $DriveLetter) }
function Hide-ConsoleWindow { }
function Get-DesktopShortcutStatus { [PSCustomObject]@{ State = 'Current' } }
function Show-GuiMessage { param($Message) [Console]::WriteLine("MESSAGE: $Message"); return 'OK' }
function Show-FluentMessage { param($Message) [Console]::WriteLine("MESSAGE: $Message"); return 'OK' }

# Beside every monitor, so nothing appears on screen.
$offScreenLeft = [System.Windows.Forms.SystemInformation]::VirtualScreen.Right + 400

function Set-PatchedFunction([string]$Name, [hashtable]$Replacements) {
    $body = (Get-Command $Name).Definition
    foreach ($key in $Replacements.Keys) {
        if (-not $body.Contains($key)) { throw "Cannot place $Name off screen: '$key' not found." }
        $body = $body.Replace($key, $Replacements[$key])
    }
    Set-Item -Path "Function:\script:$Name" -Value ([scriptblock]::Create($body))
}

try {
    switch ($Mode) {
        'fluent' {
            Initialize-FluentGuiRuntime
            $theme = if ($Dark) { 'Dark' } else { 'Light' }
            [System.Windows.Application]::Current.ThemeMode = [System.Windows.ThemeMode]::$theme
            Set-PatchedFunction 'Show-FluentGUI' @{
                'WindowStartupLocation="CenterScreen" ThemeMode="System"' = "WindowStartupLocation=`"Manual`" Left=`"$offScreenLeft`" Top=`"40`" ShowActivated=`"False`" ShowInTaskbar=`"False`" ThemeMode=`"$theme`""
                '$window.Activate() | Out-Null' = ''
            }
            $script:Capture = $null
            $script:Ticks = 0
            $timer = New-Object System.Windows.Threading.DispatcherTimer
            $timer.Interval = [TimeSpan]::FromMilliseconds(500)
            $timer.Add_Tick({
                try {
                    $script:Ticks++
                    $window = @([System.Windows.Application]::Current.Windows | Where-Object { $_.Title -eq 'Share Manager' -and $_.IsLoaded })[0]
                    if ($script:Ticks -gt 60) { throw 'The window did not open.' }
                    # Give the list time to fill before capturing.
                    if (-not $window -or $script:Ticks -lt 5) { return }
                    # No keyboard focus rectangle on the first row: it would show in some captures only.
                    if ($script:Ticks -eq 5) { [System.Windows.Input.Keyboard]::ClearFocus(); return }
                    $scale = [System.Windows.PresentationSource]::FromVisual($window).CompositionTarget.TransformToDevice.M11
                    if (-not $script:Capture) {
                        $handle = (New-Object System.Windows.Interop.WindowInteropHelper($window)).Handle
                        $script:Capture = [DocsScreenshot]::CaptureAsync($handle, [int]($window.ActualWidth * $scale), [int]($window.ActualHeight * $scale))
                        return
                    }
                    if (-not $script:Capture.IsCompleted) { return }
                    $timer.Stop()
                    $frame = ConvertFrom-HBitmap $script:Capture.Result
                    # Windows draws only the frame off screen; draw the content with WPF.
                    $content = [System.Windows.Media.VisualTreeHelper]::GetChild($window, 0)
                    $width = $content.ActualWidth; $height = $content.ActualHeight
                    $area = New-Object System.Windows.Rect(0, 0, $width, $height)
                    $visual = New-Object System.Windows.Media.DrawingVisual
                    $drawing = $visual.RenderOpen()
                    $background = $window.TryFindResource('SolidBackgroundFillColorBaseBrush')
                    if (-not $background) { $background = [System.Windows.Media.Brushes]::White }
                    $drawing.DrawRectangle($background, $null, $area)
                    $drawing.DrawRectangle((New-Object System.Windows.Media.VisualBrush($content)), $null, $area)
                    $drawing.Close()
                    $bitmap = [System.Windows.Media.Imaging.RenderTargetBitmap]::new([int]($width * $scale), [int]($height * $scale), [double](96 * $scale), [double](96 * $scale), [System.Windows.Media.PixelFormats]::Pbgra32)
                    $bitmap.Render($visual)
                    $stream = New-Object System.IO.MemoryStream
                    $encoder = New-Object System.Windows.Media.Imaging.PngBitmapEncoder
                    $encoder.Frames.Add([System.Windows.Media.Imaging.BitmapFrame]::Create($bitmap))
                    $encoder.Save($stream)
                    $client = [System.Drawing.Image]::FromStream($stream)
                    $origin = $content.PointToScreen((New-Object System.Windows.Point(0, 0)))
                    $graphics = [System.Drawing.Graphics]::FromImage($frame)
                    $graphics.DrawImage($client, [int]($origin.X - $window.Left * $scale), [int]($origin.Y - $window.Top * $scale), $client.Width, $client.Height)
                    $graphics.Dispose(); $client.Dispose()
                    Save-Screenshot $frame
                    $frame.Dispose()
                } catch {
                    [Console]::WriteLine("ERROR: $_ $($_.InvocationInfo.PositionMessage)")
                    $timer.Stop()
                    $script:ScreenshotFailed = $true
                }
                foreach ($open in @([System.Windows.Application]::Current.Windows)) { $open.Close() }
            })
            $timer.Start()
            [void](Show-FluentGUI)
        }
        'winforms' {
            [System.Windows.Forms.Application]::EnableVisualStyles()
            $script:GuiFlavor = 'WinForms'
            Set-PatchedFunction 'Show-GUI' @{
                '$form.StartPosition   = "CenterScreen"' = "`$form.StartPosition = 'Manual'; `$form.Location = New-Object System.Drawing.Point($offScreenLeft, 40); `$form.ShowInTaskbar = `$false"
                '$form.Activate()' = ''
            }
            $timer = New-Object System.Windows.Forms.Timer
            $timer.Interval = 1500
            $timer.Add_Tick({
                $form = @([System.Windows.Forms.Application]::OpenForms | Where-Object { $_.Text -like 'Share Manager v*' })[0]
                if (-not $form) { return }
                $timer.Stop()
                try {
                    # Off screen, Windows shows a control only after it has been painted and composed:
                    # capture until two captures in a row are the same, so none is still blank.
                    $image = $null; $previous = $null
                    for ($attempt = 0; $attempt -lt 10; $attempt++) {
                        [DocsScreenshot]::DrawActive($form.Handle); $form.Refresh(); [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 300
                        $image = ConvertFrom-HBitmap ([DocsScreenshot]::Capture($form.Handle, $form.Width, $form.Height))
                        $stream = New-Object System.IO.MemoryStream; $image.Save($stream, [System.Drawing.Imaging.ImageFormat]::Bmp)
                        $current = [Convert]::ToBase64String([System.Security.Cryptography.SHA256]::Create().ComputeHash($stream.ToArray())); $stream.Dispose()
                        if ($current -eq $previous) { break }
                        $previous = $current
                        if ($attempt -lt 9) { $image.Dispose() }
                    }
                    # Leave out the invisible resize border that Windows keeps around the window.
                    $bounds = [DocsScreenshot]::VisibleBounds($form.Handle)
                    $area = New-Object System.Drawing.Rectangle($bounds.Left, $bounds.Top, ($bounds.Right - $bounds.Left), ($bounds.Bottom - $bounds.Top))
                    $visible = $image.Clone($area, $image.PixelFormat); $image.Dispose()
                    Save-Screenshot $visible
                    $visible.Dispose()
                } catch {
                    [Console]::WriteLine("ERROR: $_")
                    $script:ScreenshotFailed = $true
                }
                $form.Close()
            })
            $timer.Start()
            Show-GUI
        }
        'cli' {
            # Record the main menu's Write-Host output with its colors, then draw it like a console.
            $script:Segments = New-Object System.Collections.Generic.List[object]
            function Write-Host {
                param([Parameter(Position = 0)]$Object = '', [switch]$NoNewline, $ForegroundColor = 'Gray', $BackgroundColor)
                $script:Segments.Add([PSCustomObject]@{ Text = [string]$Object; Color = [string]$ForegroundColor; NewLine = -not $NoNewline })
            }
            function Clear-Host { }
            Show-CLI-Menu
            Write-Host ''
            Write-Host '  Choice (Esc quits): ' -NoNewline -ForegroundColor Cyan
            Write-Host '_' -ForegroundColor Gray

            # Windows Terminal "Campbell" colors.
            $palette = @{ Black = '#0C0C0C'; Gray = '#CCCCCC'; DarkGray = '#767676'; White = '#F2F2F2'; Cyan = '#61D6D6'; Yellow = '#F9F1A5'; Green = '#16C60C'; Red = '#E74856'; DarkCyan = '#3A96DD'; DarkYellow = '#C19C00'; Magenta = '#B4009E' }
            $lines = New-Object System.Collections.Generic.List[object]
            $current = New-Object System.Collections.Generic.List[object]
            foreach ($segment in $script:Segments) {
                $current.Add($segment)
                if ($segment.NewLine) { $lines.Add($current); $current = New-Object System.Collections.Generic.List[object] }
            }
            if ($current.Count) { $lines.Add($current) }
            $font = New-Object System.Drawing.Font('Cascadia Mono', 13, [System.Drawing.GraphicsUnit]::Pixel)
            if ($font.Name -ne 'Cascadia Mono') { $font = New-Object System.Drawing.Font('Consolas', 13, [System.Drawing.GraphicsUnit]::Pixel) }
            $format = [System.Drawing.StringFormat]::GenericTypographic
            $probe = New-Object System.Drawing.Bitmap(10, 10)
            $probeGraphics = [System.Drawing.Graphics]::FromImage($probe)
            $charWidth = $probeGraphics.MeasureString(('M' * 40), $font, 10000, $format).Width / 40
            $probeGraphics.Dispose(); $probe.Dispose()
            $lineHeight = 19; $columns = 78; $padding = 16
            $image = New-Object System.Drawing.Bitmap([int]($columns * $charWidth + 2 * $padding), [int]($lines.Count * $lineHeight + 2 * $padding))
            $graphics = [System.Drawing.Graphics]::FromImage($image)
            $graphics.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::ClearTypeGridFit
            $graphics.Clear([System.Drawing.ColorTranslator]::FromHtml($palette.Black))
            $y = $padding
            foreach ($line in $lines) {
                $column = 0
                foreach ($segment in $line) {
                    $hex = if ($palette.ContainsKey($segment.Color)) { $palette[$segment.Color] } else { $palette.Gray }
                    $brush = New-Object System.Drawing.SolidBrush([System.Drawing.ColorTranslator]::FromHtml($hex))
                    # Typographic drawing drops leading spaces; place the text after them instead.
                    $lead = $segment.Text.Length - $segment.Text.TrimStart().Length
                    $graphics.DrawString($segment.Text.TrimStart(), $font, $brush, [float]($padding + ($column + $lead) * $charWidth), [float]$y, $format)
                    $brush.Dispose()
                    $column += $segment.Text.Length
                }
                $y += $lineHeight
            }
            $graphics.Dispose()
            Save-Screenshot $image
            $image.Dispose()
        }
    }
} finally {
    Remove-Item -LiteralPath $dataFolder -Recurse -Force -ErrorAction SilentlyContinue
}
if ($script:ScreenshotFailed) { exit 1 }
exit 0
