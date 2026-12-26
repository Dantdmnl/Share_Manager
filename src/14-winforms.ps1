#region WinForms Interface

function Show-GUI {
    Write-ActionLog -Message "Entering GUI mode" -Level INFO -Category 'Startup'
    Write-StartupStep -Text 'Building the window'

    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing

    # Read theme preference
    $cfgTheme = try { (Import-AllShares).Preferences.Theme } catch { "Classic" }
    if (-not $cfgTheme) { $cfgTheme = "Classic" }

    # Track sort state for visual arrows
    $script:SortColumn = -1
    $script:SortAscending = $true

    # Provide a simple comparer for ListView sorting (defined once per session)
    if (-not ("ListViewItemComparer" -as [type])) {
        $lvComparerCode = @"
using System;
using System.Windows.Forms;
using System.Collections;

public class ListViewItemComparer : IComparer {
    private int col;
    private bool asc;
    public ListViewItemComparer(int column, bool ascending) { col = column; asc = ascending; }
    public void Set(int column, bool ascending) { col = column; asc = ascending; }
    private int Dir(int result) { return asc ? result : -result; }
    public int Compare(object x, object y) {
        var a = x as ListViewItem;
        var b = y as ListViewItem;
        if (a == null || b == null) return 0;
        string sa = (col == 0) ? a.Text : (col < a.SubItems.Count ? a.SubItems[col].Text : "");
        string sb = (col == 0) ? b.Text : (col < b.SubItems.Count ? b.SubItems[col].Text : "");
            // Status column: show connected first (when ascending)
            if (col == 0) {
                int va = sa != null && sa.Contains("*") ? 1 : 0;
                int vb = sb != null && sb.Contains("*") ? 1 : 0;
                int cr = vb.CompareTo(va);  // Reversed: connected (1) before disconnected (0)
                if (cr != 0) return Dir(cr);
            }
        // Drive column: compare by drive letter
        if (col == 2) {
            if (!string.IsNullOrEmpty(sa) && sa.EndsWith(":")) sa = sa.Substring(0, 1);
            if (!string.IsNullOrEmpty(sb) && sb.EndsWith(":")) sb = sb.Substring(0, 1);
        }
            // Enabled column: Yes before No (when ascending)
            if (col == 4) {
                int va = (sa != null && sa.Equals("Yes", StringComparison.OrdinalIgnoreCase)) ? 1 : 0;
                int vb = (sb != null && sb.Equals("Yes", StringComparison.OrdinalIgnoreCase)) ? 1 : 0;
                int cr = vb.CompareTo(va);  // Reversed: Yes (1) before No (0)
                if (cr != 0) return Dir(cr);
            }
        int res = StringComparer.CurrentCultureIgnoreCase.Compare(sa ?? string.Empty, sb ?? string.Empty);
        return Dir(res);
    }
}
"@
        Add-Type -TypeDefinition $lvComparerCode -ReferencedAssemblies System.Windows.Forms | Out-Null
    }

    Set-GuiVisualStyle -Theme $cfgTheme

    Hide-ConsoleWindow

    # Main Form
    $form = New-Object System.Windows.Forms.Form
    $form.Text            = "Share Manager v$version - by $author"
    $form.Width           = 700
    $form.Height          = 650
    $form.StartPosition   = "CenterScreen"
    $form.FormBorderStyle = "Sizable"
    $form.MinimumSize     = New-Object System.Drawing.Size(700, 650)
    $form.MaximizeBox     = $true
    # Expose main form for cross-function operations (e.g., restart)
    $script:MainForm = $form
    # Classic theme: no styling; Modern theme: keep native defaults (EnableVisualStyles handles it)

    # Top menu bar for professional navigation.
    $mainMenu = New-Object System.Windows.Forms.MenuStrip
    $mainMenu.RenderMode = [System.Windows.Forms.ToolStripRenderMode]::System
    $mainMenu.Dock = [System.Windows.Forms.DockStyle]::Top
    $form.MainMenuStrip = $mainMenu
    $form.Controls.Add($mainMenu)

    # Keep content below the menu strip.
    $headerTop = 35
    $hintTop = 65
    $listTop = 90
    $listHeight = 330

    # Title Label
    $lblTitle = New-Object System.Windows.Forms.Label
    $lblTitle.Text     = "Network Shares"
    # Always ensure the title pops
    $lblTitle.Font     = New-Object System.Drawing.Font("Segoe UI",12,[System.Drawing.FontStyle]::Bold)
    $lblTitle.AutoSize = $true
    $lblTitle.Top      = $headerTop
    $lblTitle.Left     = 15
    $lblTitle.Anchor   = 'Top,Left'
    $form.Controls.Add($lblTitle)
    
    # Search/Filter Box
    $txtSearch = New-Object System.Windows.Forms.TextBox
    $txtSearch.Width = 200
    $txtSearch.Top = $headerTop
    $txtSearch.Left = 370
    $txtSearch.Text = "Search shares..."
    $txtSearch.ForeColor = [System.Drawing.Color]::Gray
    $txtSearch.Anchor = 'Top,Right'
    
    # Category Filter
    $cmbCategory = New-Object System.Windows.Forms.ComboBox
    $cmbCategory.Width = 120
    $cmbCategory.Top = $headerTop
    $cmbCategory.Left = 240
    $cmbCategory.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
    $cmbCategory.Anchor = 'Top,Right'
    [void]$cmbCategory.Items.Add("All Categories")
    
    # Add categories from shares
    $categories = Get-ShareCategories
    foreach ($cat in $categories) {
        [void]$cmbCategory.Items.Add($cat)
    }
    $cmbCategory.SelectedIndex = 0
    $form.Controls.Add($cmbCategory)
    
    # Checkbox for favorites only
    $chkFavoritesOnly = New-Object System.Windows.Forms.CheckBox
    $chkFavoritesOnly.Text = "<> Favorites"
    $chkFavoritesOnly.Width = 110
    $chkFavoritesOnly.Top = $headerTop
    $chkFavoritesOnly.Left = 580
    $chkFavoritesOnly.Anchor = 'Top,Right'
    $form.Controls.Add($chkFavoritesOnly)
    
    $form.Controls.Add($txtSearch)

    # Hint Label
    $lblHint = New-Object System.Windows.Forms.Label
    $lblHint.Text     = "Double-click to connect/disconnect | Right-click for more options"
    $lblHint.Font     = New-Object System.Drawing.Font("Segoe UI",8,[System.Drawing.FontStyle]::Italic)
    $lblHint.ForeColor = [System.Drawing.Color]::Gray
    $lblHint.AutoSize = $true
    $lblHint.AutoEllipsis = $true
    $lblHint.Top      = $hintTop
    $lblHint.Left     = 15
    $lblHint.Anchor   = 'Top,Left,Right'
    $form.Controls.Add($lblHint)

    # ListView for shares
    $listView = New-Object System.Windows.Forms.ListView
    $listView.View = 'Details'
    $listView.FullRowSelect = $true
    $listView.MultiSelect = $true
    # Modern: Explorer list styling (hover, selection, flat header) without grid lines. Classic keeps grid lines.
    $listView.GridLines = ($cfgTheme -ne 'Modern')
    $listView.HeaderStyle = [System.Windows.Forms.ColumnHeaderStyle]::Clickable
    $listView.AllowColumnReorder = ($cfgTheme -eq 'Modern')
    $listView.OwnerDraw = $false
    if ($cfgTheme -eq 'Modern') {
        $listView.Add_HandleCreated({ Set-ExplorerControlTheme -Control $listView })
    }
    $listView.Top = $listTop
    $listView.Left = 15
    $listView.Width = 660
    $listView.Height = $listHeight
    $listView.Anchor = 'Top,Left,Right,Bottom'
    # Define columns with alignment for a more defined, button-like header
    $colStatus = New-Object System.Windows.Forms.ColumnHeader
    $colStatus.Text = "Status"
    $colStatus.Width = 70
    $colStatus.TextAlign = [System.Windows.Forms.HorizontalAlignment]::Center

    $colName = New-Object System.Windows.Forms.ColumnHeader
    $colName.Text = "Name"
    $colName.Width = 140
    $colName.TextAlign = [System.Windows.Forms.HorizontalAlignment]::Left

    $colDrive = New-Object System.Windows.Forms.ColumnHeader
    $colDrive.Text = "Drive"
    $colDrive.Width = 50
    $colDrive.TextAlign = [System.Windows.Forms.HorizontalAlignment]::Center

    $colCategory = New-Object System.Windows.Forms.ColumnHeader
    $colCategory.Text = "Category"
    $colCategory.Width = 80
    $colCategory.TextAlign = [System.Windows.Forms.HorizontalAlignment]::Left

    $colPath = New-Object System.Windows.Forms.ColumnHeader
    $colPath.Text = "Path"
    $colPath.Width = 200
    $colPath.TextAlign = [System.Windows.Forms.HorizontalAlignment]::Left

    $colEnabled = New-Object System.Windows.Forms.ColumnHeader
    $colEnabled.Text = "Enabled"
    $colEnabled.Width = 65
    $colEnabled.TextAlign = [System.Windows.Forms.HorizontalAlignment]::Center

    $listView.Columns.AddRange([System.Windows.Forms.ColumnHeader[]]@($colStatus, $colName, $colDrive, $colCategory, $colPath, $colEnabled))
    $form.Controls.Add($listView)

    # Dynamically fit columns to avoid horizontal scrollbar while using available width
    $padding = 1  # tiny fudge to avoid the horizontal scrollbar while minimizing empty space
    $fixedStatus = 70; $fixedDrive = 60; $fixedCategory = 80; $fixedEnabled = 65
    $ratioName = 140.0; $ratioPath = 200.0
    function Set-ListViewColumns {
        try {
            $clientW = $listView.ClientSize.Width
            if ($clientW -le 0) { return }
            $fixedSum = $fixedStatus + $fixedDrive + $fixedCategory + $fixedEnabled
            $available = $clientW - $fixedSum - $padding
            if ($available -lt 100) { $available = 100 }
            $nameW = [int][Math]::Round($available * ($ratioName / ($ratioName + $ratioPath)))
            # Ensure the last column (Path) takes the exact remainder to eliminate visible gap
            $pathW = [int]($clientW - ($fixedSum + $nameW) - $padding)

            $colStatus.Width = $fixedStatus
            $colDrive.Width = $fixedDrive
            $colCategory.Width = $fixedCategory
            $colEnabled.Width = $fixedEnabled
            $colName.Width = [Math]::Max(100, $nameW)
            # The list keeps a horizontal scrollbar it showed while shrinking (after Restore Down from
            # a maximized window) until a column width changes: set the last one twice so it re-measures.
            $colPath.Width = [Math]::Max(150, $pathW) - 1
            $colPath.Width = [Math]::Max(150, $pathW)
        } catch {
            Write-ActionLog -Message "Set-ListViewColumns failed: $_" -Level 'DEBUG' -Category 'UI' -OncePerSeconds 5
        }
    }

    # Initial sizing and reactive updates on resize
    Set-ListViewColumns
    $listView.Add_SizeChanged({ Set-ListViewColumns })
    $form.Add_Resize({
        Set-ListViewColumns
        Update-MainLayout
    })

    # Sorting state and handler
    $script:SortColumn = -1
    $script:SortAscending = $true
    $script:LvComparer = $null
    $listView.Add_ColumnClick({
        $clickedCol = $args[1].Column
        if ($script:SortColumn -eq $clickedCol) {
            $script:SortAscending = -not $script:SortAscending
        } else {
            $script:SortColumn = $clickedCol
            $script:SortAscending = $true
        }
        if (-not $script:LvComparer) {
            $script:LvComparer = New-Object ListViewItemComparer($script:SortColumn, $script:SortAscending)
        } else {
            $script:LvComparer.Set($script:SortColumn, $script:SortAscending)
        }
        $listView.ListViewItemSorter = $script:LvComparer
        $listView.Sort()
    })

    # Context menu for right-click on shares. Every action works on all selected shares.
    $contextMenu = New-Object System.Windows.Forms.ContextMenuStrip
    $getSelectedIds = { @($listView.SelectedItems | ForEach-Object { [string]$_.Tag }) }
    $getSelectedRows = {
        @(Get-GuiSelectedShares -ShareIds (& $getSelectedIds) | ForEach-Object {
            [PSCustomObject]@{
                Id = [string]$_.Id
                Enabled = if ($_.PSObject.Properties['Enabled']) { [bool]$_.Enabled } else { $true }
                IsConnected = [bool]($script:WinFormsConnectionStates -and $script:WinFormsConnectionStates[[string]$_.DriveLetter])
                IsFavorite = [bool]($_.PSObject.Properties['IsFavorite'] -and $_.IsFavorite)
            }
        })
    }
    
    $menuConnect = New-Object System.Windows.Forms.ToolStripMenuItem
    $menuConnect.Text = "Connect"
    $menuConnect.Add_Click({
        $ids = & $getSelectedIds
        if ($ids.Count -eq 0) { return }
        Invoke-WinFormsCommand { Invoke-GuiConnectSelectedShares -ShareIds $ids -OnStatus $guiStatus -OnBusy $guiBusy; Update-ShareList }
    })
    [void]$contextMenu.Items.Add($menuConnect)
    
    $menuDisconnect = New-Object System.Windows.Forms.ToolStripMenuItem
    $menuDisconnect.Text = "Disconnect"
    $menuDisconnect.Add_Click({
        $ids = & $getSelectedIds
        if ($ids.Count -eq 0) { return }
        Invoke-WinFormsCommand { Invoke-GuiDisconnectSelectedShares -ShareIds $ids -OnStatus $guiStatus -OnBusy $guiBusy; Update-ShareList }
    })
    [void]$contextMenu.Items.Add($menuDisconnect)
    
    [void]$contextMenu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    
    $openSelectedShare = {
        $ids = & $getSelectedIds
        if ($ids.Count -ne 1) { return }
        Invoke-WinFormsCommand { Invoke-GuiOpenShare -ShareId $ids[0] -OnStatus $guiStatus }
    }
    $menuOpen = New-Object System.Windows.Forms.ToolStripMenuItem
    $menuOpen.Text = "Open in Explorer"
    $menuOpen.ShortcutKeyDisplayString = 'Ctrl+O'
    $menuOpen.Add_Click({ & $openSelectedShare })
    [void]$contextMenu.Items.Add($menuOpen)

    $menuCopyPath = New-Object System.Windows.Forms.ToolStripMenuItem
    $menuCopyPath.Text = "Copy Path"
    $menuCopyPath.ShortcutKeyDisplayString = 'Ctrl+C'
    $menuCopyPath.Add_Click({ Copy-GuiSharePath -ShareIds (& $getSelectedIds) -OnStatus $guiStatus })
    [void]$contextMenu.Items.Add($menuCopyPath)

    [void]$contextMenu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))

    $menuEdit = New-Object System.Windows.Forms.ToolStripMenuItem
    $menuEdit.Text = "Edit..."
    $menuEdit.Add_Click({
        if ($listView.SelectedItems.Count -eq 0) { return }
        $shareId = $listView.SelectedItems[0].Tag
        Invoke-WinFormsCommand { Show-ManageShareDialog -ShareId $shareId; Update-ShareList }
    })
    [void]$contextMenu.Items.Add($menuEdit)
    
    $menuToggle = New-Object System.Windows.Forms.ToolStripMenuItem
    $menuToggle.Text = "Disable"
    $menuToggle.Add_Click({
        $ids = & $getSelectedIds
        if ($ids.Count -eq 0) { return }
        $enable = (Get-GuiSelectionActions -Rows (& $getSelectedRows)).Enable
        Invoke-WinFormsCommand {
            $changed = Set-GuiSharesEnabled -ShareIds $ids -Enabled $enable
            if ($ids.Count -gt 1) { Show-GuiStatusMessage -Message "$(if ($enable) { 'Enabled' } else { 'Disabled' }) $changed share(s)" -DurationMs 2500 }
            Update-ShareList -Cached
        }
    })
    [void]$contextMenu.Items.Add($menuToggle)
    
    $menuFavorite = New-Object System.Windows.Forms.ToolStripMenuItem
    $menuFavorite.Text = "* Add to Favorites"
    $menuFavorite.Add_Click({
        $ids = & $getSelectedIds
        if ($ids.Count -eq 0) { return }
        $favorite = (Get-GuiSelectionActions -Rows (& $getSelectedRows)).Favorite
        Invoke-WinFormsCommand { [void](Set-GuiSharesFavorite -ShareIds $ids -IsFavorite $favorite); Update-ShareList -Cached }
    })
    [void]$contextMenu.Items.Add($menuFavorite)
    
    [void]$contextMenu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    
    $menuDelete = New-Object System.Windows.Forms.ToolStripMenuItem
    $menuDelete.Text = "Delete..."
    $menuDelete.ForeColor = [System.Drawing.Color]::Red
    $menuDelete.Add_Click({
        if ($listView.SelectedItems.Count -eq 0) { return }
        Invoke-WinFormsCommand { if (Invoke-GuiRemoveShares -ShareIds @($listView.SelectedItems | ForEach-Object { $_.Tag })) { Update-ShareList -Cached } }
    })
    [void]$contextMenu.Items.Add($menuDelete)
    
    $listView.ContextMenuStrip = $contextMenu
    
    # Double-click to toggle connection
    $listView.Add_DoubleClick({
        $ids = & $getSelectedIds
        if ($ids.Count -eq 0) { return }
        Invoke-WinFormsCommand { Invoke-GuiToggleSelectedConnections -ShareIds $ids -OnStatus $guiStatus -OnBusy $guiBusy; Update-ShareList }
    })

    # Toolbar panel (below ListView)
    # ListView: Top=90, Height=330, so bottom is at 420
    $toolbarY = 430
    
    # Group: Share Actions
    $grpShares = New-Object System.Windows.Forms.GroupBox
    $grpShares.Text = "Share Actions"
    $grpShares.Top = $toolbarY
    $grpShares.Left = 15
    $grpShares.Width = 435
    $grpShares.Height = 75
    $grpShares.Anchor = 'Left,Right,Bottom'
    $form.Controls.Add($grpShares)


    $btnAdd = New-Object System.Windows.Forms.Button
    $btnAdd.Text = "Add New"
    $btnAdd.Width = 100
    $btnAdd.Height = 40
    $btnAdd.Top = 25
    $btnAdd.Left = 10
    $btnAdd.Add_Click({
        Invoke-WinFormsCommand { Show-AddShareDialog; Update-ShareList }
    })
    $grpShares.Controls.Add($btnAdd)

    $btnConnectAll = New-Object System.Windows.Forms.Button
    $btnConnectAll.Text = "Connect All"
    $btnConnectAll.Width = 100
    $btnConnectAll.Height = 40
    $btnConnectAll.Top = 25
    $btnConnectAll.Left = 115
    $btnConnectAll.Add_Click({
        Invoke-WinFormsCommand { Invoke-GuiConnectAllShares -OnStatus $guiStatus -OnBusy $guiBusy; Update-ShareList }
    })
    $grpShares.Controls.Add($btnConnectAll)

    $btnDisconnectAll = New-Object System.Windows.Forms.Button
    $btnDisconnectAll.Text = "Disconnect All"
    $btnDisconnectAll.Width = 100
    $btnDisconnectAll.Height = 40
    $btnDisconnectAll.Top = 25
    $btnDisconnectAll.Left = 220
    $btnDisconnectAll.Add_Click({
        Invoke-WinFormsCommand { Invoke-GuiDisconnectAllShares -OnStatus $guiStatus -OnBusy $guiBusy; Update-ShareList }
    })
    $grpShares.Controls.Add($btnDisconnectAll)

    $btnRefresh = New-Object System.Windows.Forms.Button
    $btnRefresh.Text = "Refresh"
    $btnRefresh.Width = 100
    $btnRefresh.Height = 40
    $btnRefresh.Top = 25
    $btnRefresh.Left = 325
    $btnRefresh.Add_Click({
        Write-ActionLog -Message "Manual refresh requested" -Level DEBUG -Category 'GUI'
        Invoke-WinFormsCommand {
            Clear-ConfigCache
            Show-GuiStatusMessage -Message 'Checking connections...' -DurationMs 0
            Update-ShareList
            Show-GuiStatusMessage -Message "Share list refreshed" -DurationMs 2200
        }
    })
    $grpShares.Controls.Add($btnRefresh)
    
    # Group: System
    $grpSystem = New-Object System.Windows.Forms.GroupBox
    $grpSystem.Text = "System"
    $grpSystem.Top = $toolbarY
    $grpSystem.Left = 460
    $grpSystem.Width = 215
    $grpSystem.Height = 120
    $grpSystem.Anchor = 'Right,Bottom'
    $form.Controls.Add($grpSystem)
    
    $btnCredentials = New-Object System.Windows.Forms.Button
    $btnCredentials.Text = "Credentials..."
    $btnCredentials.Width = 95
    $btnCredentials.Height = 40
    $btnCredentials.Top = 25
    $btnCredentials.Left = 10

    # Primary action opens the full credential center.
    $btnCredentials.Add_Click({
        Show-CredentialsDialog -StartPage Credentials
    })

    # Right-click quick menu for common credential tasks.
    $invokeCredentialImport = {
        param([bool]$MergeMode)
        Invoke-GuiCredentialImport -MergeMode $MergeMode
    }

    $credMenu = New-Object System.Windows.Forms.ContextMenuStrip
    $miOpenCredCenter = New-Object System.Windows.Forms.ToolStripMenuItem
    $miOpenCredCenter.Text = "Open Credential Center"
    $miOpenCredCenter.Add_Click({ Show-CredentialsDialog -StartPage Credentials })
    $credMenu.Items.Add($miOpenCredCenter) | Out-Null

    $credMenu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null

    $miExportCreds = New-Object System.Windows.Forms.ToolStripMenuItem
    $miExportCreds.Text = "Export Credentials Backup..."
    $miExportCreds.Add_Click({ Export-Credentials })
    $credMenu.Items.Add($miExportCreds) | Out-Null

    $miImportMerge = New-Object System.Windows.Forms.ToolStripMenuItem
    $miImportMerge.Text = "Import and Merge..."
    $miImportMerge.Add_Click({ & $invokeCredentialImport $true })
    $credMenu.Items.Add($miImportMerge) | Out-Null

    $miImportReplace = New-Object System.Windows.Forms.ToolStripMenuItem
    $miImportReplace.Text = "Import and Replace..."
    $miImportReplace.Add_Click({ & $invokeCredentialImport $false })
    $credMenu.Items.Add($miImportReplace) | Out-Null

    $btnCredentials.ContextMenuStrip = $credMenu
    $grpSystem.Controls.Add($btnCredentials)
    
    $btnSettings = New-Object System.Windows.Forms.Button
    $btnSettings.Text = "Settings"
    $btnSettings.Width = 95
    $btnSettings.Height = 40
    $btnSettings.Top = 25
    $btnSettings.Left = 110
    $btnSettings.Add_Click({
        $formSettings = New-Object System.Windows.Forms.Form
        $formSettings.Text = "System Tools"
        $formSettings.Width = 380
        $formSettings.Height = 280
        $formSettings.StartPosition = "CenterParent"
        $formSettings.FormBorderStyle = "FixedDialog"
        $formSettings.MaximizeBox = $false
        
        $lblTools = New-Object System.Windows.Forms.Label
        $lblTools.Text = "Open the section you want to manage:"
        $lblTools.Top = 15
        $lblTools.Left = 30
        $lblTools.Width = 310
        $lblTools.Height = 18
        $lblTools.ForeColor = [System.Drawing.Color]::DimGray
        $formSettings.Controls.Add($lblTools)

        $yPos = 40

        $btnCredentialCenter = New-Object System.Windows.Forms.Button
        $btnCredentialCenter.Text = "Credential Center"
        $btnCredentialCenter.Width = 300
        $btnCredentialCenter.Height = 35
        $btnCredentialCenter.Top = $yPos
        $btnCredentialCenter.Left = 30
        $btnCredentialCenter.Add_Click({
            Show-CredentialsDialog -StartPage Credentials
        })
        $formSettings.Controls.Add($btnCredentialCenter)

        $yPos += 45
        
        $btnPref = New-Object System.Windows.Forms.Button
        $btnPref.Text = "Preferences"
        $btnPref.Width = 300
        $btnPref.Height = 35
        $btnPref.Top = $yPos
        $btnPref.Left = 30
        $btnPref.Add_Click({
            Show-PreferencesDialog
        })
        $formSettings.Controls.Add($btnPref)
        
        $yPos += 45
        
        $btnBackup = New-Object System.Windows.Forms.Button
        $btnBackup.Text = "Backup / Restore"
        $btnBackup.Width = 300
        $btnBackup.Height = 35
        $btnBackup.Top = $yPos
        $btnBackup.Left = 30
        $btnBackup.Add_Click({
            Show-BackupDialog
        })
        $formSettings.Controls.Add($btnBackup)
        
        $yPos += 45
        
        $btnLog = New-Object System.Windows.Forms.Button
        $btnLog.Text = "Open Log..."
        $btnLog.Width = 300
        $btnLog.Height = 35
        $btnLog.Top = $yPos
        $btnLog.Left = 30

        # Context menu for log choices
        $logMenu = New-Object System.Windows.Forms.ContextMenuStrip
        $miText   = New-Object System.Windows.Forms.ToolStripMenuItem
        $miText.Text = "Open Text Log (Share_Manager.log)"
        $miText.Add_Click({ Invoke-LogFileOpen -Target text })
        $logMenu.Items.Add($miText) | Out-Null

        $miEvents = New-Object System.Windows.Forms.ToolStripMenuItem
        $miEvents.Text = "Open Structured Log (Share_Manager.events.jsonl)"
        $miEvents.Add_Click({ Invoke-LogFileOpen -Target events })
        $logMenu.Items.Add($miEvents) | Out-Null

        $miFolder = New-Object System.Windows.Forms.ToolStripMenuItem
        $miFolder.Text = "Open Logs Folder"
        $miFolder.Add_Click({ Invoke-LogFileOpen -Target folder })
        $logMenu.Items.Add($miFolder) | Out-Null

        $btnLog.Add_Click({
            $logMenu.Show($btnLog, [System.Drawing.Point]::new(0, $btnLog.Height))
        })
        $formSettings.Controls.Add($btnLog)
        
        Enable-GuiFormScaling -Form $formSettings
        [void]$formSettings.ShowDialog()
    })
    $grpSystem.Controls.Add($btnSettings)

    # About button
    $btnAbout = New-Object System.Windows.Forms.Button
    $btnAbout.Text = "About"
    $btnAbout.Width = 95
    $btnAbout.Height = 35
    $btnAbout.Top = 70
    $btnAbout.Left = 10
    $btnAbout.Add_Click({ Show-GuiAbout })
    $grpSystem.Controls.Add($btnAbout)

    # Documentation button: opens the online docs in the browser.
    $btnDocs = New-Object System.Windows.Forms.Button
    $btnDocs.Text = "Open Docs"
    $btnDocs.Width = 95
    $btnDocs.Height = 35
    $btnDocs.Top = 70
    $btnDocs.Left = 110
    $btnDocs.Add_Click({ Invoke-GuiOpenDocumentation })
    $grpSystem.Controls.Add($btnDocs)
    
    # Bottom buttons (CLI/Exit) - position below the taller of the two groups
    $bottomY = $toolbarY + ([Math]::Max($grpShares.Height, $grpSystem.Height)) + 2
    
    $btnCLI = New-Object System.Windows.Forms.Button
    $btnCLI.Text = "Switch to CLI"
    $btnCLI.Width = 320
    $btnCLI.Height = 35
    $btnCLI.Top = $bottomY
    $btnCLI.Left = 15
    $btnCLI.Anchor = 'Bottom,Left'
    $btnCLI.Add_Click({
        if ($script:ApplicationPath) {
            $form.Close()
            Start-ShareManagerProcess -Mode CLI
        }
    })
    $form.Controls.Add($btnCLI)

    $btnExit = New-Object System.Windows.Forms.Button
    $btnExit.Text = "Exit"
    $btnExit.Width = 330
    $btnExit.Height = 35
    $btnExit.Top = $bottomY
    $btnExit.Left = 345
    $btnExit.Anchor = 'Bottom,Right'
    $btnExit.Add_Click({
        $form.Close()
    })
    $form.Controls.Add($btnExit)

    # Status bar. The standard window runs in Windows PowerShell 5.1; the StatusBar control does not
    # exist in the Windows Forms of PowerShell 7, so there (only when 5.1 is missing) a StatusStrip
    # with one label stands in. Both have the Text and Tag used below.
    if ($PSVersionTable.PSEdition -eq 'Core') {
        $statusStrip = New-Object System.Windows.Forms.StatusStrip
        $statusBar = New-Object System.Windows.Forms.ToolStripStatusLabel
        $statusBar.Spring = $true
        $statusBar.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
        [void]$statusStrip.Items.Add($statusBar)
        $form.Controls.Add($statusStrip)
    } else {
        $statusBar = New-Object System.Windows.Forms.StatusBar
        $form.Controls.Add($statusBar)
    }
    $statusBar.Text = "Ready"
    $statusBar.Tag = $statusBar.Text
    $script:GuiBulkOperationInProgress = $false

    $statusResetTimer = New-Object System.Windows.Forms.Timer
    $statusResetTimer.Interval = 3200
    $statusResetTimer.Add_Tick({
        $statusResetTimer.Stop()
        $lastStatusSummaryText = [string]$statusBar.Tag
        if ([string]::IsNullOrWhiteSpace($lastStatusSummaryText)) {
            $statusBar.Text = "Ready"
        } else {
            $statusBar.Text = $lastStatusSummaryText
        }
    })

    function Show-GuiStatusMessage {
        param(
            [string]$Message,
            [int]$DurationMs = 3200
        )

        if ([string]::IsNullOrWhiteSpace($Message)) { return }

        $statusResetTimer.Stop()
        $statusBar.Text = $Message
        if ($DurationMs -gt 0) {
            if ($DurationMs -lt 500) { $DurationMs = 500 }
            $statusResetTimer.Interval = $DurationMs
            $statusResetTimer.Start()
        }
    }

    function Set-GuiBulkOperationState {
        param(
            [bool]$InProgress,
            [string]$Message
        )

        $script:GuiBulkOperationInProgress = $InProgress
        Update-GuiBusyState
        if ($InProgress -and $Message) { Show-GuiStatusMessage -Message $Message -DurationMs 0 }
    }

    # While network work runs in the background the window stays usable; share commands wait.
    function Update-WinFormsCommandState {
        $busy = Test-GuiBusy
        $can = Get-GuiCommandState -Rows $script:WinFormsShareRows -Busy $busy -HasCredentials (Test-GuiCredentialSaved)
        foreach ($item in @($btnAdd, $btnRefresh, $btnCredentials, $btnSettings, $btnCLI, $miFileSwitchCli, $miShareAdd, $miShareRefresh,
                $miOpenCredCenter, $miImportMerge, $miImportReplace, $miCredCenter, $miCredBackup, $miCredImportMerge, $miCredImportReplace,
                $miToolsPreferences, $miToolsBackup, $miHelpUpdates)) { $item.Enabled = $can.Change }
        foreach ($item in @($btnConnectAll, $miShareConnectAll)) { $item.Enabled = $can.ConnectAll }
        foreach ($item in @($btnDisconnectAll, $miShareDisconnectAll)) { $item.Enabled = $can.DisconnectAll }
        foreach ($item in @($miExportCreds, $miCredExport)) { $item.Enabled = $can.ExportCredentials }
        Update-SelectedShareActions
        $form.Cursor = if ($busy) { [System.Windows.Forms.Cursors]::AppStarting } else { [System.Windows.Forms.Cursors]::Default }
    }
    $script:GuiBusyChanged = { param([bool]$Busy) $null = $Busy; Update-WinFormsCommandState }
    $script:WinFormsCommandRunning = $false
    function Invoke-WinFormsCommand {
        param([Parameter(Mandatory = $true)][scriptblock]$Action)
        if ((Test-GuiBusy) -or $script:WinFormsCommandRunning) {
            Show-GuiStatusMessage -Message 'Please wait until the current operation finishes.' -DurationMs 2500
            return
        }
        $script:WinFormsCommandRunning = $true
        try { & $Action } finally { $script:WinFormsCommandRunning = $false }
    }

    # Callbacks for the shared GUI actions.
    $guiStatus = { param([string]$Message, [int]$DurationMs) Show-GuiStatusMessage -Message $Message -DurationMs $DurationMs }
    $guiBusy = { param([bool]$InProgress, [string]$Message) Set-GuiBulkOperationState -InProgress $InProgress -Message $Message }

    $resetFilters = {
        if ($cmbCategory.Items.Count -gt 0) {
            $cmbCategory.SelectedIndex = 0
        }
        $chkFavoritesOnly.Checked = $false
        $txtSearch.Text = "Search shares..."
        $txtSearch.ForeColor = [System.Drawing.Color]::Gray
        Update-ShareList -Cached
        Show-GuiStatusMessage -Message "Filters reset" -DurationMs 2200
    }

    $requireShareSelection = {
        if ($listView.SelectedItems.Count -gt 0) { return $true }

        (Show-GuiMessage -Message ("Select at least one share first.") -Title ("No Selection") -Buttons 'OK' -Icon 'Information') | Out-Null

        return $false
    }

    function Show-KeyboardShortcutsDialog {
        $shortcutForm = New-Object System.Windows.Forms.Form
        $shortcutForm.Text = "Keyboard Shortcuts"
        $shortcutForm.Width = 640
        $shortcutForm.Height = 470
        $shortcutForm.StartPosition = "CenterParent"
        $shortcutForm.FormBorderStyle = "Sizable"
        $shortcutForm.MinimumSize = New-Object System.Drawing.Size(640, 470)

        $lblIntro = New-Object System.Windows.Forms.Label
        $lblIntro.Text = "Available shortcuts in GUI mode (grouped by workflow)"
        $lblIntro.Left = 12
        $lblIntro.Top = 12
        $lblIntro.Width = 600
        $lblIntro.Height = 18
        $lblIntro.Anchor = 'Top,Left,Right'
        $lblIntro.ForeColor = [System.Drawing.Color]::DimGray
        $shortcutForm.Controls.Add($lblIntro)

        $shortcutList = New-Object System.Windows.Forms.ListView
        $shortcutList.View = 'Details'
        $shortcutList.FullRowSelect = $true
        $shortcutList.GridLines = $true
        $shortcutList.MultiSelect = $false
        $shortcutList.HideSelection = $false
        $shortcutList.Left = 12
        $shortcutList.Top = 36
        $shortcutList.Width = 600
        $shortcutList.Height = 350
        $shortcutList.Anchor = 'Top,Left,Right,Bottom'
        $shortcutList.ShowGroups = $true
        [void]$shortcutList.Columns.Add("Shortcut", 190)
        [void]$shortcutList.Columns.Add("Action", 390)

        $groupNavigation = New-Object System.Windows.Forms.ListViewGroup
        $groupNavigation.Header = "Navigation and Filters"
        $groupNavigation.Name = "navigation"
        [void]$shortcutList.Groups.Add($groupNavigation)

        $groupSelection = New-Object System.Windows.Forms.ListViewGroup
        $groupSelection.Header = "Selection and Share Actions"
        $groupSelection.Name = "selection"
        [void]$shortcutList.Groups.Add($groupSelection)

        $groupCredentials = New-Object System.Windows.Forms.ListViewGroup
        $groupCredentials.Header = "Credentials"
        $groupCredentials.Name = "credentials"
        [void]$shortcutList.Groups.Add($groupCredentials)

        $addShortcutRow = {
            param(
                [string]$Shortcut,
                [string]$Action,
                [System.Windows.Forms.ListViewGroup]$Group
            )

            $item = New-Object System.Windows.Forms.ListViewItem($Shortcut)
            [void]$item.SubItems.Add($Action)
            $item.Group = $Group
            [void]$shortcutList.Items.Add($item)
        }

        & $addShortcutRow 'Ctrl+N' 'Add new share' $groupNavigation
        & $addShortcutRow 'Ctrl+F' 'Focus search box' $groupNavigation
        & $addShortcutRow 'Ctrl+R' 'Refresh list' $groupNavigation
        & $addShortcutRow 'Ctrl+Shift+F' 'Reset all filters' $groupNavigation
        & $addShortcutRow 'F5' 'Refresh list' $groupNavigation

        & $addShortcutRow 'Ctrl+A' 'Select all visible shares or active text' $groupSelection
        & $addShortcutRow 'Ctrl+Shift+A' 'Connect all enabled shares' $groupSelection
        & $addShortcutRow 'Ctrl+D' 'Disconnect all connected shares' $groupSelection
        & $addShortcutRow 'Ctrl+O' 'Open the selected drive in Explorer' $groupSelection
        & $addShortcutRow 'Ctrl+C' 'Copy the path of the selected share(s)' $groupSelection
        & $addShortcutRow 'Delete' 'Delete selected share(s)' $groupSelection

        & $addShortcutRow 'Ctrl+Shift+K' 'Open Credential Center' $groupCredentials

        if ($shortcutList.Items.Count -gt 0) {
            $shortcutList.Items[0].Selected = $true
            $shortcutList.Items[0].Focused = $true
        }
        $shortcutForm.Controls.Add($shortcutList)

        $btnCloseShortcuts = New-Object System.Windows.Forms.Button
        $btnCloseShortcuts.Text = "Close"
        $btnCloseShortcuts.Left = 512
        $btnCloseShortcuts.Top = 394
        $btnCloseShortcuts.Width = 100
        $btnCloseShortcuts.Height = 30
        $btnCloseShortcuts.Anchor = 'Right,Bottom'
        $btnCloseShortcuts.Add_Click({ $shortcutForm.Close() })
        $shortcutForm.Controls.Add($btnCloseShortcuts)

        $shortcutForm.AcceptButton = $btnCloseShortcuts
        $shortcutForm.CancelButton = $btnCloseShortcuts

        Enable-GuiFormScaling -Form $shortcutForm
        [void]$shortcutForm.ShowDialog($form)
    }

    # File menu
    $menuFile = New-Object System.Windows.Forms.ToolStripMenuItem("&File")

    $miFileSwitchCli = New-Object System.Windows.Forms.ToolStripMenuItem("Switch to &CLI")
    $miFileSwitchCli.ShortcutKeys = [System.Windows.Forms.Keys]::Control -bor [System.Windows.Forms.Keys]::L
    $miFileSwitchCli.Add_Click({ $btnCLI.PerformClick() })
    $menuFile.DropDownItems.Add($miFileSwitchCli) | Out-Null

    $menuFile.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null

    $miFileExit = New-Object System.Windows.Forms.ToolStripMenuItem("E&xit")
    $miFileExit.ShortcutKeys = [System.Windows.Forms.Keys]::Alt -bor [System.Windows.Forms.Keys]::F4
    $miFileExit.Add_Click({ $btnExit.PerformClick() })
    $menuFile.DropDownItems.Add($miFileExit) | Out-Null

    # Shares menu
    $menuShares = New-Object System.Windows.Forms.ToolStripMenuItem("&Shares")

    $miShareAdd = New-Object System.Windows.Forms.ToolStripMenuItem("&Add New Share")
    $miShareAdd.ShortcutKeys = [System.Windows.Forms.Keys]::Control -bor [System.Windows.Forms.Keys]::N
    $miShareAdd.Add_Click({ $btnAdd.PerformClick() })
    $menuShares.DropDownItems.Add($miShareAdd) | Out-Null

    $miShareEdit = New-Object System.Windows.Forms.ToolStripMenuItem("&Edit Selected")
    $miShareEdit.Add_Click({
        if (-not (& $requireShareSelection)) { return }
        $menuEdit.PerformClick()
    })
    $menuShares.DropDownItems.Add($miShareEdit) | Out-Null

    $miShareDelete = New-Object System.Windows.Forms.ToolStripMenuItem("&Delete Selected")
    $miShareDelete.Add_Click({
        if (-not (& $requireShareSelection)) { return }
        $menuDelete.PerformClick()
    })
    $menuShares.DropDownItems.Add($miShareDelete) | Out-Null

    $menuShares.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null

    $miShareConnect = New-Object System.Windows.Forms.ToolStripMenuItem("&Connect Selected")
    $miShareConnect.Add_Click({
        if (-not (& $requireShareSelection)) { return }
        $menuConnect.PerformClick()
    })
    $menuShares.DropDownItems.Add($miShareConnect) | Out-Null

    $miShareDisconnect = New-Object System.Windows.Forms.ToolStripMenuItem("D&isconnect Selected")
    $miShareDisconnect.Add_Click({
        if (-not (& $requireShareSelection)) { return }
        $menuDisconnect.PerformClick()
    })
    $menuShares.DropDownItems.Add($miShareDisconnect) | Out-Null

    $menuShares.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null

    $miShareOpen = New-Object System.Windows.Forms.ToolStripMenuItem("&Open in Explorer")
    $miShareOpen.ShortcutKeyDisplayString = 'Ctrl+O'
    $miShareOpen.Add_Click({ & $openSelectedShare })
    $menuShares.DropDownItems.Add($miShareOpen) | Out-Null

    $miShareCopyPath = New-Object System.Windows.Forms.ToolStripMenuItem("Copy &Path")
    $miShareCopyPath.ShortcutKeyDisplayString = 'Ctrl+C'
    $miShareCopyPath.Add_Click({ Copy-GuiSharePath -ShareIds (& $getSelectedIds) -OnStatus $guiStatus })
    $menuShares.DropDownItems.Add($miShareCopyPath) | Out-Null

    $menuShares.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null

    $miShareConnectAll = New-Object System.Windows.Forms.ToolStripMenuItem("Connect &All")
    $miShareConnectAll.ShortcutKeys = [System.Windows.Forms.Keys]::Control -bor [System.Windows.Forms.Keys]::Shift -bor [System.Windows.Forms.Keys]::A
    $miShareConnectAll.Add_Click({ $btnConnectAll.PerformClick() })
    $menuShares.DropDownItems.Add($miShareConnectAll) | Out-Null

    $miShareDisconnectAll = New-Object System.Windows.Forms.ToolStripMenuItem("Disconnect A&ll")
    $miShareDisconnectAll.ShortcutKeys = [System.Windows.Forms.Keys]::Control -bor [System.Windows.Forms.Keys]::D
    $miShareDisconnectAll.Add_Click({ $btnDisconnectAll.PerformClick() })
    $menuShares.DropDownItems.Add($miShareDisconnectAll) | Out-Null

    $menuShares.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null

    $miShareRefresh = New-Object System.Windows.Forms.ToolStripMenuItem("&Refresh")
    $miShareRefresh.ShortcutKeys = [System.Windows.Forms.Keys]::F5
    $miShareRefresh.Add_Click({ $btnRefresh.PerformClick() })
    $menuShares.DropDownItems.Add($miShareRefresh) | Out-Null

    $menuShares.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null

    $miShareResetFilters = New-Object System.Windows.Forms.ToolStripMenuItem("Reset &Filters")
    $miShareResetFilters.ShortcutKeys = [System.Windows.Forms.Keys]::Control -bor [System.Windows.Forms.Keys]::Shift -bor [System.Windows.Forms.Keys]::F
    $miShareResetFilters.Add_Click({ & $resetFilters })
    $menuShares.DropDownItems.Add($miShareResetFilters) | Out-Null

    # Credentials menu
    $menuCreds = New-Object System.Windows.Forms.ToolStripMenuItem("&Credentials")

    $miCredCenter = New-Object System.Windows.Forms.ToolStripMenuItem("Open Credential &Center")
    $miCredCenter.ShortcutKeys = [System.Windows.Forms.Keys]::Control -bor [System.Windows.Forms.Keys]::Shift -bor [System.Windows.Forms.Keys]::K
    $miCredCenter.Add_Click({ Show-CredentialsDialog -StartPage Credentials })
    $menuCreds.DropDownItems.Add($miCredCenter) | Out-Null

    $miCredBackup = New-Object System.Windows.Forms.ToolStripMenuItem("Open Credential &Backups")
    $miCredBackup.Add_Click({ Show-CredentialsDialog -StartPage Backup })
    $menuCreds.DropDownItems.Add($miCredBackup) | Out-Null

    $menuCreds.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null

    $miCredExport = New-Object System.Windows.Forms.ToolStripMenuItem("&Export Credentials Backup...")
    $miCredExport.Add_Click({ Export-Credentials })
    $menuCreds.DropDownItems.Add($miCredExport) | Out-Null

    $miCredImportMerge = New-Object System.Windows.Forms.ToolStripMenuItem("Import and &Merge...")
    $miCredImportMerge.Add_Click({ & $invokeCredentialImport $true })
    $menuCreds.DropDownItems.Add($miCredImportMerge) | Out-Null

    $miCredImportReplace = New-Object System.Windows.Forms.ToolStripMenuItem("Import and &Replace...")
    $miCredImportReplace.Add_Click({ & $invokeCredentialImport $false })
    $menuCreds.DropDownItems.Add($miCredImportReplace) | Out-Null

    # Credentials can be saved or removed without the share list changing.
    $menuCreds.Add_DropDownOpening({ Update-WinFormsCommandState })
    $credMenu.Add_Opening({ Update-WinFormsCommandState })

    # Tools menu
    $menuTools = New-Object System.Windows.Forms.ToolStripMenuItem("&Tools")

    $miToolsPreferences = New-Object System.Windows.Forms.ToolStripMenuItem("&Preferences")
    $miToolsPreferences.Add_Click({ Show-PreferencesDialog })
    $menuTools.DropDownItems.Add($miToolsPreferences) | Out-Null

    $miToolsBackup = New-Object System.Windows.Forms.ToolStripMenuItem("Backup / &Restore")
    $miToolsBackup.Add_Click({ Show-BackupDialog })
    $menuTools.DropDownItems.Add($miToolsBackup) | Out-Null

    $menuToolsLogs = New-Object System.Windows.Forms.ToolStripMenuItem("Open &Logs")
    $miToolsLogText = New-Object System.Windows.Forms.ToolStripMenuItem("Open Text Log")
    $miToolsLogText.Add_Click({ Invoke-LogFileOpen -Target text })
    $menuToolsLogs.DropDownItems.Add($miToolsLogText) | Out-Null

    $miToolsLogEvents = New-Object System.Windows.Forms.ToolStripMenuItem("Open Structured Log")
    $miToolsLogEvents.Add_Click({ Invoke-LogFileOpen -Target events })
    $menuToolsLogs.DropDownItems.Add($miToolsLogEvents) | Out-Null

    $miToolsLogFolder = New-Object System.Windows.Forms.ToolStripMenuItem("Open Logs Folder")
    $miToolsLogFolder.Add_Click({ Invoke-LogFileOpen -Target folder })
    $menuToolsLogs.DropDownItems.Add($miToolsLogFolder) | Out-Null
    $menuTools.DropDownItems.Add($menuToolsLogs) | Out-Null

    # Help menu
    $menuHelp = New-Object System.Windows.Forms.ToolStripMenuItem("&Help")

    $miHelpDocs = New-Object System.Windows.Forms.ToolStripMenuItem("&Documentation")
    $miHelpDocs.Add_Click({ Invoke-GuiOpenDocumentation })
    $menuHelp.DropDownItems.Add($miHelpDocs) | Out-Null

    $miHelpShortcuts = New-Object System.Windows.Forms.ToolStripMenuItem("Keyboard &Shortcuts")
    $miHelpShortcuts.ShortcutKeys = [System.Windows.Forms.Keys]::F1
    $miHelpShortcuts.Add_Click({
        Show-KeyboardShortcutsDialog
    })
    $menuHelp.DropDownItems.Add($miHelpShortcuts) | Out-Null

    $miHelpUpdates = New-Object System.Windows.Forms.ToolStripMenuItem("Check for &Updates")
    $miHelpUpdates.Add_Click({ Update-ShareManager -UseGUI })
    $menuHelp.DropDownItems.Add($miHelpUpdates) | Out-Null

    $miHelpAbout = New-Object System.Windows.Forms.ToolStripMenuItem("&About")
    $miHelpAbout.Add_Click({ $btnAbout.PerformClick() })
    $menuHelp.DropDownItems.Add($miHelpAbout) | Out-Null

    $mainMenu.Items.AddRange([System.Windows.Forms.ToolStripItem[]]@($menuFile, $menuShares, $menuCreds, $menuTools, $menuHelp))

    function Update-SelectedShareActions {
        $actions = Get-GuiSelectionActions -Rows (& $getSelectedRows)
        $hasSelection = $actions.Count -gt 0
        $ready = -not (Test-GuiBusy)
        $suffix = if ($actions.Count -gt 1) { " $($actions.Count) Shares" } else { '' }

        $menuEdit.Enabled = $ready -and $actions.Count -eq 1
        $miShareEdit.Enabled = $ready -and $actions.Count -eq 1
        $menuDelete.Enabled = $ready -and $hasSelection
        $miShareDelete.Enabled = $ready -and $hasSelection
        $menuToggle.Enabled = $ready -and $hasSelection
        $menuFavorite.Enabled = $ready -and $hasSelection
        $menuConnect.Enabled = $ready -and $actions.CanConnect
        $miShareConnect.Enabled = $ready -and $actions.CanConnect
        $menuDisconnect.Enabled = $ready -and $actions.CanDisconnect
        $miShareDisconnect.Enabled = $ready -and $actions.CanDisconnect
        $menuOpen.Enabled = $ready -and $actions.CanOpen
        $miShareOpen.Enabled = $ready -and $actions.CanOpen
        $menuCopyPath.Enabled = $hasSelection
        $miShareCopyPath.Enabled = $hasSelection
        $menuCopyPath.Text = if ($actions.Count -gt 1) { "Copy $($actions.Count) Paths" } else { 'Copy Path' }

        $menuConnect.Text = "Connect$suffix"
        $menuDisconnect.Text = "Disconnect$suffix"
        $menuDelete.Text = "Delete$suffix..."
        $menuToggle.Text = "$(if ($actions.Enable) { 'Enable' } else { 'Disable' })$suffix"
        $menuFavorite.Text = if ($actions.Favorite) { "* Add$suffix to Favorites" } else { "* Remove$suffix from Favorites" }
    }

    # Keep toolbar and top filters readable across different window sizes.
    function Update-MainLayout {
        try {
            $clientWidth = $form.ClientSize.Width
            $rightMargin = 15
            $controlGap = 8

            # Right-align filter controls in the header row.
            $chkFavoritesOnly.Left = [Math]::Max(15, $clientWidth - $rightMargin - $chkFavoritesOnly.Width)
            $txtSearch.Left = [Math]::Max(15, $chkFavoritesOnly.Left - $controlGap - $txtSearch.Width)
            $cmbCategory.Left = [Math]::Max(15, $txtSearch.Left - $controlGap - $cmbCategory.Width)

            # Keep hint label readable when the form width is reduced.
            $hintWidth = [Math]::Max(100, $clientWidth - ($lblHint.Left + $rightMargin))
            $lblHint.MaximumSize = New-Object System.Drawing.Size($hintWidth, 0)

            # Maintain a stable split between share actions and system controls.
            $groupGap = 10
            $grpSystem.Left = [Math]::Max(15, $clientWidth - $rightMargin - $grpSystem.Width)
            $grpShares.Width = [Math]::Max(320, $grpSystem.Left - $groupGap - $grpShares.Left)

            # Layout buttons inside Share Actions group.
            $innerPadding = 10
            $buttonGap = 5
            $buttonCount = 4
            $availableWidth = $grpShares.ClientSize.Width - ($innerPadding * 2) - ($buttonGap * ($buttonCount - 1))
            $buttonWidth = [int][Math]::Floor($availableWidth / $buttonCount)
            if ($buttonWidth -lt 80) { $buttonWidth = 80 }

            $x = $innerPadding
            foreach ($btn in @($btnAdd, $btnConnectAll, $btnDisconnectAll, $btnRefresh)) {
                $btn.Left = $x
                $btn.Width = $buttonWidth
                $x += ($buttonWidth + $buttonGap)
            }

            # Let the final button absorb any remainder to avoid visual gaps.
            $remaining = $grpShares.ClientSize.Width - $innerPadding - ($btnRefresh.Left + $btnRefresh.Width)
            if ($remaining -gt 0) {
                $btnRefresh.Width += $remaining
            }

            # Layout buttons inside System group.
            $sysPad = 10
            $sysGap = 5
            $topButtonWidth = [int][Math]::Floor(($grpSystem.ClientSize.Width - ($sysPad * 2) - $sysGap) / 2)
            if ($topButtonWidth -lt 80) { $topButtonWidth = 80 }

            $btnCredentials.Left = $sysPad
            $btnCredentials.Width = $topButtonWidth
            $btnSettings.Left = $btnCredentials.Left + $btnCredentials.Width + $sysGap
            $btnSettings.Width = [Math]::Max(80, $grpSystem.ClientSize.Width - $sysPad - $btnSettings.Left)
            $btnAbout.Left = $sysPad
            $btnAbout.Width = $topButtonWidth
            $btnDocs.Left = $btnAbout.Left + $btnAbout.Width + $sysGap
            $btnDocs.Width = [Math]::Max(80, $grpSystem.ClientSize.Width - $sysPad - $btnDocs.Left)

            # Keep bottom action buttons balanced.
            $bottomGap = 10
            $halfWidth = [int][Math]::Floor(($clientWidth - 30 - $bottomGap) / 2)
            if ($halfWidth -lt 150) { $halfWidth = 150 }

            $btnCLI.Left = 15
            $btnCLI.Width = $halfWidth
            $btnExit.Left = $btnCLI.Right + $bottomGap
            $btnExit.Width = [Math]::Max(150, $clientWidth - 15 - $btnExit.Left)
        }
        catch {
            Write-ActionLog -Message "Update-MainLayout failed: $_" -Level DEBUG -Category 'GUI' -OncePerSeconds 5
        }
    }

    Update-MainLayout

    # Helper function to update the ListView
    function Update-ShareList {
        <# Reloads shares and checks connections in the background. -Cached only reapplies filters. #>
        param([switch]$Cached)
        if (-not $Cached -or $null -eq $script:WinFormsConnectionStates) {
            $script:WinFormsConnectionStates = Get-GuiConnectionStates -DriveLetters @(Get-ShareConfiguration | ForEach-Object { [string]$_.DriveLetter })
        }
        # Redraw once at the end and return to the same rows, instead of flashing an empty list.
        $keepSelected = @($listView.SelectedItems | ForEach-Object { [string]$_.Tag })
        $keepFocused = if ($listView.FocusedItem) { [string]$listView.FocusedItem.Tag } else { $null }
        $keepTop = if ($listView.Items.Count -gt 0 -and $listView.TopItem) { $listView.TopItem.Index } else { 0 }
        $listView.BeginUpdate()
        $listView.Items.Clear()
        # Force cache refresh to ensure we see latest config state
        $allShares = @(Get-ShareConfiguration)
        
        # Temporarily remove event handler to prevent cascading updates
        $cmbCategory.remove_SelectedIndexChanged($script:categoryChangedHandler)
        
        # Refresh category dropdown with latest categories
        $currentSelection = $cmbCategory.SelectedItem
        $cmbCategory.Items.Clear()
        [void]$cmbCategory.Items.Add("All Categories")
        $categories = Get-ShareCategories
        foreach ($cat in $categories) {
            [void]$cmbCategory.Items.Add($cat)
        }
        # Restore selection or default to "All Categories"
        if ($currentSelection -and $cmbCategory.Items.Contains($currentSelection)) {
            $cmbCategory.SelectedItem = $currentSelection
        } else {
            $cmbCategory.SelectedIndex = 0
        }
        
        # Re-attach event handler
        $cmbCategory.Add_SelectedIndexChanged($script:categoryChangedHandler)
        
        # Apply filters
        $shares = $allShares
        
        # Category filter
        if ($cmbCategory.SelectedItem -and $cmbCategory.SelectedItem -ne "All Categories") {
            $selectedCat = $cmbCategory.SelectedItem
            $shares = @($shares | Where-Object { 
                $cat = if ($_.PSObject.Properties['Category']) { $_.Category } else { 'General' }
                $cat -eq $selectedCat
            })
        }
        
        # Favorites filter
        if ($chkFavoritesOnly.Checked) {
            $shares = @($shares | Where-Object { 
                $isFav = if ($_.PSObject.Properties['IsFavorite']) { $_.IsFavorite } else { $false }
                $isFav -eq $true
            })
        }
        
        # Search filter
        $searchText = $txtSearch.Text
        if ($searchText -and $searchText -ne "Search shares..." -and $searchText.Trim().Length -gt 0) {
            $shares = @($shares | Where-Object {
                $_.Name -like "*$searchText*" -or
                $_.SharePath -like "*$searchText*" -or
                $_.DriveLetter -like "*$searchText*" -or
                $_.Description -like "*$searchText*"
            })
        }
        
        $shareCount = if ($shares) { $shares.Count } else { 0 }
        Write-ActionLog -Message "Update-ShareList: Refreshing list with $shareCount shares" -Level DEBUG -Category 'GUI'
        
        $connectedCount = 0
        foreach ($share in $shares) {
            $item = New-Object System.Windows.Forms.ListViewItem
            # Modern colors only the status column; Classic colors the whole row.
            $item.UseItemStyleForSubItems = ($cfgTheme -ne 'Modern')

            # Status column with favorite indicator
            $isConnected = [bool]$script:WinFormsConnectionStates[[string]$share.DriveLetter]
            if ($isConnected) { $connectedCount++ }
            $isFavorite = if ($share.PSObject.Properties['IsFavorite']) { $share.IsFavorite } else { $false }
            # Use angle brackets for favorites, square brackets for regular
            if ($isFavorite) {
                $statusText = if ($isConnected) { "<*>" } else { "< >" }
            } else {
                $statusText = if ($isConnected) { "[*]" } else { "[ ]" }
            }
            $item.Text = $statusText
            $item.ForeColor = if ($isConnected) { [System.Drawing.Color]::Green } else { [System.Drawing.Color]::Red }
            
            # Add tooltip with connection info
            $lastConnected = if ($share.LastConnected) { $share.LastConnected } else { "Never" }
            $connCount = if ($share.PSObject.Properties['ConnectionCount']) { $share.ConnectionCount } else { 0 }
            $item.ToolTipText = "Last Connected: $lastConnected`nConnection Count: $connCount"
            
            # Name column
            [void]$item.SubItems.Add($share.Name)
            
            # Drive column
            [void]$item.SubItems.Add("$($share.DriveLetter):")
            
            # Category column
            $category = if ($share.PSObject.Properties['Category'] -and -not [string]::IsNullOrWhiteSpace($share.Category)) { $share.Category } else { 'General' }
            [void]$item.SubItems.Add($category)
            
            # Path column
            [void]$item.SubItems.Add($share.SharePath)
            
            # Enabled column
            [void]$item.SubItems.Add($(if ($share.Enabled) { "Yes" } else { "No" }))
            
            # Store ShareId in Tag for later reference
            $item.Tag = $share.Id
            
            [void]$listView.Items.Add($item)
        }
        
        # Re-apply sorting if a sorter is set
        if ($listView.ListViewItemSorter) { $listView.Sort() }
        foreach ($listItem in $listView.Items) {
            if ($keepSelected -contains [string]$listItem.Tag) { $listItem.Selected = $true }
            if ($keepFocused -and [string]$listItem.Tag -eq $keepFocused) { $listItem.Focused = $true }
        }
        $listView.EndUpdate()
        if ($keepTop -gt 0 -and $listView.Items.Count -gt 0) {
            try { $listView.TopItem = $listView.Items[[Math]::Min($keepTop, $listView.Items.Count - 1)] } catch { $null = $_ }
        }
        
        # Update status bar
        $visible = $shares.Count
        $totalAvailable = if ($allShares) { $allShares.Count } else { 0 }
        $total = $shares.Count

        $activeFilters = @()
        if ($cmbCategory.SelectedItem -and $cmbCategory.SelectedItem -ne "All Categories") {
            $activeFilters += "Category"
        }
        if ($chkFavoritesOnly.Checked) {
            $activeFilters += "Favorites"
        }
        if ($searchText -and $searchText -ne "Search shares..." -and $searchText.Trim().Length -gt 0) {
            $activeFilters += "Search"
        }

        $statusBar.Text = "Visible: $visible | Total: $totalAvailable | Connected: $connectedCount | Disconnected: $($total - $connectedCount)"
        if ($activeFilters.Count -gt 0) {
            $statusBar.Text += " | Filters: " + ($activeFilters -join ', ')
        }
        $statusBar.Tag = $statusBar.Text
        
        # Connect All and Disconnect All work on every share, also the ones the filters hide.
        # Until the first check, right after the window opens, no state is known.
        $state = if ($script:WinFormsConnectionStates.Count -eq 0) { 'Checking' } else { 'Known' }
        $script:WinFormsShareRows = @($allShares | ForEach-Object {
            [PSCustomObject]@{ Enabled = [bool]$_.Enabled; IsConnected = [bool]$script:WinFormsConnectionStates[[string]$_.DriveLetter]; State = $state }
        })
        $miShareResetFilters.Enabled = $activeFilters.Count -gt 0
        Update-WinFormsCommandState
    }
    
    # Selection changed event to update context menu
    $listView.Add_SelectedIndexChanged({
        Update-SelectedShareActions
    })

    # Search box events
    $txtSearch.Add_Enter({
        if ($txtSearch.Text -eq "Search shares...") {
            $txtSearch.Text = ""
            $txtSearch.ForeColor = [System.Drawing.Color]::Black
        }
    })
    $txtSearch.Add_Leave({
        if ([string]::IsNullOrWhiteSpace($txtSearch.Text)) {
            $txtSearch.Text = "Search shares..."
            $txtSearch.ForeColor = [System.Drawing.Color]::Gray
        }
    })
    $txtSearch.Add_TextChanged({ Update-ShareList -Cached })
    
    # Category filter event
    # Event handlers
    $script:categoryChangedHandler = { Update-ShareList -Cached }
    $cmbCategory.Add_SelectedIndexChanged($script:categoryChangedHandler)
    
    # Favorites checkbox event
    $chkFavoritesOnly.Add_CheckedChanged({ Update-ShareList -Cached })
    
    # Keyboard shortcuts
    $form.KeyPreview = $true
    $form.Add_KeyDown({
        param($eventSender, $e)
        $null = $eventSender
        
        # Ctrl+N: Add New Share
        if ($e.Control -and $e.KeyCode -eq 'N') {
            $btnAdd.PerformClick()
            $e.Handled = $true
        }
        # Ctrl+F: Focus search
        elseif ($e.Control -and $e.KeyCode -eq 'F') {
            $txtSearch.Focus()
            $e.Handled = $true
        }
        # Ctrl+R: Refresh
        elseif ($e.Control -and $e.KeyCode -eq 'R') {
            $btnRefresh.PerformClick()
            $e.Handled = $true
        }
        # Ctrl+Shift+F: Reset all filters
        elseif ($e.Control -and $e.Shift -and $e.KeyCode -eq 'F') {
            & $resetFilters
            $e.Handled = $true
        }
        # F5: Refresh (alternative)
        elseif ($e.KeyCode -eq 'F5') {
            $btnRefresh.PerformClick()
            $e.Handled = $true
        }
        # Ctrl+Shift+A: Connect All
        elseif ($e.Control -and $e.Shift -and $e.KeyCode -eq 'A') {
            $btnConnectAll.PerformClick()
            $e.Handled = $true
        }
        # Ctrl+A: Select all (text or visible shares)
        elseif ($e.Control -and $e.KeyCode -eq 'A') {
            if ($form.ActiveControl -is [System.Windows.Forms.TextBoxBase]) {
                $form.ActiveControl.SelectAll()
            }
            elseif ($listView.Items.Count -gt 0) {
                $listView.Focus()
                $listView.BeginUpdate()
                try {
                    foreach ($item in $listView.Items) {
                        $item.Selected = $true
                    }
                    $listView.Items[0].Focused = $true
                    $listView.EnsureVisible(0)
                }
                finally {
                    $listView.EndUpdate()
                }
                Show-GuiStatusMessage -Message "Selected all visible shares" -DurationMs 2000
            }
            $e.SuppressKeyPress = $true
            $e.Handled = $true
        }
        # Ctrl+O: Open the selected drive in Explorer
        elseif ($e.Control -and -not $e.Shift -and $e.KeyCode -eq 'O') {
            & $openSelectedShare
            $e.SuppressKeyPress = $true
            $e.Handled = $true
        }
        # Ctrl+C in the list: Copy the path of the selected share(s)
        elseif ($e.Control -and -not $e.Shift -and $e.KeyCode -eq 'C' -and $form.ActiveControl -eq $listView -and $listView.SelectedItems.Count -gt 0) {
            Copy-GuiSharePath -ShareIds (& $getSelectedIds) -OnStatus $guiStatus
            $e.SuppressKeyPress = $true
            $e.Handled = $true
        }
        # Ctrl+D: Disconnect All
        elseif ($e.Control -and $e.KeyCode -eq 'D') {
            $btnDisconnectAll.PerformClick()
            $e.Handled = $true
        }
        # Enter in the list: connect or disconnect the selected share(s), like double-click.
        elseif ($e.KeyCode -eq 'Enter' -and $form.ActiveControl -eq $listView -and $listView.SelectedItems.Count -gt 0) {
            $ids = & $getSelectedIds
            Invoke-WinFormsCommand { Invoke-GuiToggleSelectedConnections -ShareIds $ids -OnStatus $guiStatus -OnBusy $guiBusy; Update-ShareList }
            $e.SuppressKeyPress = $true
            $e.Handled = $true
        }
        # Delete: Remove selected share(s)
        elseif ($e.KeyCode -eq 'Delete' -and $listView.SelectedItems.Count -gt 0 -and -not ($form.ActiveControl -is [System.Windows.Forms.TextBoxBase])) {
            Invoke-WinFormsCommand { if (Invoke-GuiRemoveShares -ShareIds @($listView.SelectedItems | ForEach-Object { $_.Tag })) { Update-ShareList -Cached } }
            $e.Handled = $true
        }
    })
    
    # Initial population; connection states are checked once the window is shown.
    Write-StartupStep -Text 'Loading your shares'
    $script:WinFormsConnectionStates = @{}
    Update-ShareList -Cached

    # Reconnect dropped drives (opt-in): re-check now and then, quietly, while nothing else runs.
    $script:GuiKeepConnectedPending = @()
    $keepConnectedTimer = New-Object System.Windows.Forms.Timer
    $keepConnectedTimer.Interval = $script:KEEP_CONNECTED_INTERVAL_SECONDS * 1000
    $keepConnectedTimer.Add_Tick({
        if ((Test-GuiBusy) -or $script:WinFormsCommandRunning) { return }
        if (-not (Get-PreferenceValue -Name 'KeepConnected' -Default $false -AsBoolean)) { return }
        Invoke-WinFormsCommand {
            $check = Invoke-GuiKeepConnectedCheck -Previous $script:WinFormsConnectionStates -OnStatus $guiStatus `
                -Refresh { $null = Update-ShareList; $script:WinFormsConnectionStates }
            if ($check.Reconnected -gt 0) { Update-ShareList -Cached }
        }
    })
    $keepConnectedTimer.Start()

    # Add form disposal handler for proper resource cleanup
    $form.Add_FormClosing({
        param($eventSender, $e)
        $null = $eventSender
        if ((Test-GuiBusy) -or $script:WinFormsCommandRunning) {
            $e.Cancel = $true
            Show-GuiStatusMessage -Message 'Wait for the current operation to finish, then close Share Manager.' -DurationMs 3500
            return
        }
        $script:GuiBusyChanged = $null
        Write-ActionLog -Message "User closed GUI" -Level INFO -Category 'Startup'
        try {
            # Dispose of context menu and its items
            if ($contextMenu) { $contextMenu.Dispose() }
            if ($statusResetTimer) {
                $statusResetTimer.Stop()
                $statusResetTimer.Dispose()
            }
            if ($keepConnectedTimer) {
                $keepConnectedTimer.Stop()
                $keepConnectedTimer.Dispose()
            }
            # ListView will be disposed automatically by form
        }
        catch {
            Write-ActionLog -Message "Error during form cleanup: $_" -Level DEBUG -Category 'GUI'
        }
    })

    # Bring window to front on launch
    $form.Add_Shown({
        # Take the front before the startup window closes, while Windows still allows it.
        $form.TopMost = $true
        $form.Activate()
        $form.BringToFront()
        [void](Set-GuiForeground -Handle $form.Handle)
        $form.TopMost = $false
        Complete-StartupSplash
        if ($listView.Items.Count -gt 0) {
            Show-GuiStatusMessage -Message 'Checking connections...' -DurationMs 0
            Update-ShareList
        }
        $hint = Get-DesktopShortcutHint
        if ($hint) { Show-GuiStatusMessage -Message $hint -DurationMs 8000 }
    })

    Start-GuiRunner
    Write-StartupStep -Text 'Drawing the window'
    try {
        Enable-GuiFormScaling -Form $form
        [void]$form.ShowDialog()
    } finally {
        $script:GuiBusyChanged = $null
        Stop-GuiRunner
    }
}

#endregion
