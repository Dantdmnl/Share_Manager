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
