#region CLI Interface

function Resolve-CliPrefix {
    param([string]$InputText, [hashtable]$Commands)
    if ([string]::IsNullOrWhiteSpace($InputText)) { return $null }
    $value = $InputText.Trim().ToLowerInvariant() -replace '\s+', '-'
    $matchingNames = @($Commands.Keys | Where-Object {
        if ($value -match '^[a-z]+-[a-z]+$' -and $_ -match '^[a-z]+-[a-z]+$') {
            $requestedParts = $value.Split('-')
            $parts = $_.Split('-')
            $requestedParts[0].Length -ge 3 -and $requestedParts[1].Length -ge 1 -and
                $parts[0].StartsWith($requestedParts[0]) -and $parts[1].StartsWith($requestedParts[1])
        } else {
            $value.Length -ge 2 -and $_ -notmatch '-all$' -and $_.StartsWith($value)
        }
    })
    if ($matchingNames.Count -eq 1) { return $Commands[$matchingNames[0]] }
    return $null
}

function Resolve-CliCommand {
    param([string]$InputText)
    if ($null -eq $InputText) { return $null }
    $value = $InputText.Trim().ToLowerInvariant()
    $commands = @{
        '1' = '1'; 'add' = '1'; 'add-share' = '1'
        '2' = '2'; 'manage' = '2'; 'shares' = '2'
        '3' = '3'; 'status' = '3'
        'c' = 'C'; 'connect-all' = 'C'
        'd' = 'D'; 'disconnect-all' = 'D'
        'n' = 'N'; 'reconnect-all' = 'N'
        'p' = 'P'; 'preferences' = 'P'
        'k' = 'K'; 'credentials' = 'K'
        'b' = 'B'; 'backup' = 'B'
        'l' = 'L'; 'logs' = 'L'
        'u' = 'U'; 'updates' = 'U'
        'g' = 'G'; 'gui' = 'G'
        'h' = 'H'; 'help' = 'H'; '?' = 'H'
        'o' = 'O'; 'docs' = 'O'; 'documentation' = 'O'
        'q' = 'Q'; 'quit' = 'Q'; 'exit' = 'Q'
    }
    if ($commands.ContainsKey($value)) { return $commands[$value] }
    return Resolve-CliPrefix -InputText $value -Commands @{
        'add' = '1'; 'manage' = '2'; 'status' = '3'
        'connect-all' = 'C'; 'disconnect-all' = 'D'; 'reconnect-all' = 'N'
        'preferences' = 'P'; 'credentials' = 'K'; 'backup' = 'B'
        'logs' = 'L'; 'updates' = 'U'; 'gui' = 'G'; 'help' = 'H'; 'documentation' = 'O'; 'quit' = 'Q'
    }
}

function Write-CliMenuOption {
    param(
        [string]$Key,
        [string]$Label,
        [string]$Value = '',
        [string]$Indent = '  '
    )
    Write-Host "$Indent$Key" -NoNewline -ForegroundColor Yellow
    Write-Host " $Label" -NoNewline -ForegroundColor Gray
    if ($Value) { Write-Host $Value -ForegroundColor White }
    else { Write-Host '' }
}

function Show-CliHelp {
    param([switch]$NoPause)
    Clear-Host
    Write-Host ''
    Write-Host '  SHARE MANAGER COMMANDS' -ForegroundColor Cyan
    Write-Host '  ----------------------' -ForegroundColor DarkGray
    Write-CliMenuOption -Key 'Shares' -Label '      add, manage, status'
    Write-CliMenuOption -Key 'Connections' -Label ' connect-all, disconnect-all, reconnect-all'
    Write-CliMenuOption -Key 'Settings' -Label '    preferences, credentials'
    Write-CliMenuOption -Key 'Data' -Label '        backup, logs, updates'
    Write-CliMenuOption -Key 'App' -Label '         gui, help, docs, quit'
    Write-Host ''
    Write-Host '  Shortcuts shown on the main screen continue to work.' -ForegroundColor DarkGray
    Write-Host '  Unique prefixes work (stat, pref); bulk commands need all (con a).' -ForegroundColor DarkGray
    Write-Host ''
    if (-not $NoPause) {
        Write-Host '  Press any key to return...' -ForegroundColor DarkGray
        Wait-CliKey
    }
}

function Resolve-CliManageCommand {
    param([string]$InputText)
    if ($null -eq $InputText) { return $null }
    $value = $InputText.Trim().ToLowerInvariant()
    $commands = @{
        's' = 'S'; 'status' = 'S'
        'e' = 'E'; 'edit' = 'E'
        'r' = 'R'; 'remove' = 'R'; 'delete' = 'R'
        'f' = 'F'; 'filter' = 'F'; 'search' = 'F'
        'x' = 'X'; 'batch' = 'X'
        'b' = 'B'; 'back' = 'B'; 'q' = 'B'; 'quit' = 'B'
    }
    if ($commands.ContainsKey($value)) { return $commands[$value] }
    if ($value -match '^\d+$') { return $value }
    return Resolve-CliPrefix -InputText $value -Commands @{
        'status' = 'S'; 'edit' = 'E'; 'remove' = 'R'
        'filter' = 'F'; 'batch' = 'X'; 'back' = 'B'
    }
}

function Select-CliSharesByFilter {
    param([array]$Shares, [string]$FilterText)
    if ([string]::IsNullOrWhiteSpace($FilterText)) { return $Shares }
    $escapedFilter = [WildcardPattern]::Escape($FilterText.Trim())
    return @($Shares | Where-Object {
        $_.Name -like "*$escapedFilter*" -or $_.SharePath -like "*$escapedFilter*" -or $_.DriveLetter -like "*$escapedFilter*"
    })
}

function Test-CliInteractiveInput {
    try {
        return ($Host.Name -eq 'ConsoleHost' -and -not [Console]::IsInputRedirected)
    } catch {
        return $false
    }
}

function Wait-CliKey {
    # Waits for any key; tests replace this function.
    $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')
}

function Read-CliKey {
    return $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')
}

function Write-CliPromptLine {
    param([string]$Text, [int]$CursorIndex, [int]$PreviousLength, [int]$StartLeft, [int]$StartTop, [int]$Width)
    try {
        [Console]::SetCursorPosition($StartLeft, $StartTop)
        Write-Host ($Text + (' ' * [Math]::Max(0, $PreviousLength - $Text.Length))) -NoNewline
        $position = $StartLeft + $CursorIndex
        [Console]::SetCursorPosition(($position % $Width), ($StartTop + [int][Math]::Floor($position / $Width)))
        return $true
    } catch {
        return $false
    }
}

function Read-CliPrompt {
    param([string]$Prompt)
    if (-not (Test-CliInteractiveInput)) {
        if ($PSBoundParameters.ContainsKey('Prompt')) { return Read-Host $Prompt }
        return Read-Host
    }
    if ($Prompt) { Write-Host "${Prompt}: " -NoNewline -ForegroundColor Cyan }
    $value = New-Object System.Text.StringBuilder
    $cursorIndex = 0
    $canPosition = $false
    try {
        $startLeft = [Console]::CursorLeft
        $startTop = [Console]::CursorTop
        $bufferWidth = [Console]::BufferWidth
        $canPosition = ($bufferWidth -gt 0)
    } catch { $canPosition = $false }
    while ($true) {
        $key = Read-CliKey
        switch ($key.VirtualKeyCode) {
            27 {
                Write-Host ''
                throw [System.OperationCanceledException]::new('Input cancelled with Escape')
            }
            13 {
                Write-Host ''
                return $value.ToString()
            }
            8 {
                if ($cursorIndex -gt 0) {
                    $previousLength = $value.Length
                    $null = $value.Remove($cursorIndex - 1, 1)
                    $cursorIndex--
                    if (-not $canPosition -or -not (Write-CliPromptLine -Text $value.ToString() -CursorIndex $cursorIndex -PreviousLength $previousLength -StartLeft $startLeft -StartTop $startTop -Width $bufferWidth)) {
                        Write-Host "`b `b" -NoNewline
                    }
                }
                continue
            }
            37 { if ($canPosition -and $cursorIndex -gt 0) { $cursorIndex--; $null = Write-CliPromptLine -Text $value.ToString() -CursorIndex $cursorIndex -PreviousLength $value.Length -StartLeft $startLeft -StartTop $startTop -Width $bufferWidth }; continue }
            39 { if ($canPosition -and $cursorIndex -lt $value.Length) { $cursorIndex++; $null = Write-CliPromptLine -Text $value.ToString() -CursorIndex $cursorIndex -PreviousLength $value.Length -StartLeft $startLeft -StartTop $startTop -Width $bufferWidth }; continue }
            36 { if ($canPosition) { $cursorIndex = 0; $null = Write-CliPromptLine -Text $value.ToString() -CursorIndex $cursorIndex -PreviousLength $value.Length -StartLeft $startLeft -StartTop $startTop -Width $bufferWidth }; continue }
            35 { if ($canPosition) { $cursorIndex = $value.Length; $null = Write-CliPromptLine -Text $value.ToString() -CursorIndex $cursorIndex -PreviousLength $value.Length -StartLeft $startLeft -StartTop $startTop -Width $bufferWidth }; continue }
            46 {
                if ($canPosition -and $cursorIndex -lt $value.Length) {
                    $previousLength = $value.Length
                    $null = $value.Remove($cursorIndex, 1)
                    $null = Write-CliPromptLine -Text $value.ToString() -CursorIndex $cursorIndex -PreviousLength $previousLength -StartLeft $startLeft -StartTop $startTop -Width $bufferWidth
                }
                continue
            }
        }
        if (-not [char]::IsControl($key.Character)) {
            $previousLength = $value.Length
            if ($canPosition) { $null = $value.Insert($cursorIndex, $key.Character) }
            else { $null = $value.Append($key.Character) }
            $cursorIndex++
            if (-not $canPosition -or -not (Write-CliPromptLine -Text $value.ToString() -CursorIndex $cursorIndex -PreviousLength $previousLength -StartLeft $startLeft -StartTop $startTop -Width $bufferWidth)) {
                Write-Host $key.Character -NoNewline
            }
        }
    }
}

function Get-CliManageTargets {
    param([array]$VisibleShares, [int]$FocusedIndex, [hashtable]$SelectedIds)
    $selected = @($VisibleShares | Where-Object { $SelectedIds.ContainsKey([string]$_.Id) })
    if ($selected.Count -gt 0) { return $selected }
    if ($FocusedIndex -ge 0 -and $FocusedIndex -lt $VisibleShares.Count) {
        return @($VisibleShares[$FocusedIndex])
    }
    return @()
}

function Invoke-CliManageAction {
    param([ValidateSet('C', 'D', 'E', 'R', 'Enable', 'Disable')][string]$Action, [array]$Targets)
    $ids = @($Targets | ForEach-Object { [string]$_.Id })
    $shares = @(Get-ShareConfiguration | Where-Object { $ids -contains [string]$_.Id })
    if ($shares.Count -eq 0) {
        Write-Host '  The selected shares no longer exist. Refresh Manage Shares.' -ForegroundColor Yellow
        return $true
    }
    if ($Action -in @('E', 'R')) {
        if ($shares.Count -ne 1) {
            Write-Host '  Select one share to edit or remove it.' -ForegroundColor Yellow
            return $true
        }
        if ($Action -eq 'E') { Edit-ShareCli -Shares $shares -Direct }
        else { Remove-ShareCli -Shares $shares -Direct }
        return $true
    }

    Write-Host ''
    Write-Host "  $Action $($shares.Count) share(s):" -ForegroundColor Cyan
    foreach ($share in $shares) { Write-Host "    $($share.Name) [$($share.DriveLetter):]" -ForegroundColor Gray }
    if ($shares.Count -gt 1 -or $Action -in @('Enable', 'Disable')) {
        $confirm = Read-CliPrompt '  Continue? (Y/N) [N]'
        if ($confirm -notmatch '^[Yy]$') {
            return $false
        }
    }

    if ($Action -in @('Enable', 'Disable')) {
        $config = Get-CachedConfig -Force
        $enabled = ($Action -eq 'Enable')
        $changed = 0
        foreach ($share in $config.Shares) {
            if ($ids -contains [string]$share.Id -and $share.Enabled -ne $enabled) {
                $share.Enabled = $enabled
                $changed++
            }
        }
        if ($changed -eq 0) { Write-Host '  No changes needed.' -ForegroundColor DarkGray }
        elseif (Save-AllShares -Config $config) {
            Write-Host "  [OK] Updated $changed share(s)." -ForegroundColor Green
        } else { Write-Host '  [X] Could not save changes.' -ForegroundColor Red }
        return $true
    }

    foreach ($share in $shares) {
        if ($Action -eq 'C') {
            if (-not $share.Enabled) {
                Write-Host "  [ ] $($share.Name): disabled" -ForegroundColor Yellow
                continue
            }
            if (Test-ShareConnection -DriveLetter $share.DriveLetter) {
                Write-Host "  [ ] $($share.Name): already connected" -ForegroundColor DarkGray
                continue
            }
            $cred = Get-CredentialForShare -Username $share.Username
            if (-not $cred) {
                Write-Host "  Password needed for $($share.Name) ($($share.Username))." -ForegroundColor Yellow
                $password = Read-Password '  Password: '
                if (-not $password -or $password.Length -eq 0) {
                    Write-Host "  [ ] $($share.Name): skipped" -ForegroundColor Yellow
                    continue
                }
                $cred = New-Object System.Management.Automation.PSCredential($share.Username, $password)
            }
            Write-Host "  Connecting $($share.Name) [$($share.DriveLetter):]..." -ForegroundColor Cyan
            $result = Connect-NetworkShare -SharePath $share.SharePath -DriveLetter $share.DriveLetter -Credential $cred -ReturnStatus -Silent
            if ($result.Success) { Write-Host '  [OK] Mapping succeeded.' -ForegroundColor Green }
            else { Write-Host "  [X] $($result.ErrorMessage)" -ForegroundColor Red }
        } else {
            Write-Host "  Disconnecting $($share.Name) [$($share.DriveLetter):]..." -ForegroundColor Cyan
            $result = Disconnect-NetworkShare -DriveLetter $share.DriveLetter -ReturnStatus -Silent
            if ($result.Success) { Write-Host '  [OK] Disconnected.' -ForegroundColor Green }
            elseif ($result.ErrorType -eq 'NotMapped') { Write-Host '  [ ] Not mapped.' -ForegroundColor DarkGray }
            else { Write-Host "  [X] $($result.ErrorMessage)" -ForegroundColor Red }
        }
    }
    return $true
}

function Show-CliShareDetails {
    param($Share, [bool]$Connected)
    Clear-Host
    Write-Host ''
    Write-Host "  ======[ $($Share.Name) ]======" -ForegroundColor Cyan
    Write-Host "  Drive       $($Share.DriveLetter):" -ForegroundColor White
    Write-Host "  Path        $($Share.SharePath)" -ForegroundColor Gray
    Write-Host "  Connection  $(if ($Connected) { 'Connected' } else { 'Disconnected' })" -ForegroundColor $(if ($Connected) { 'Green' } else { 'Yellow' })
    Write-Host "  Enabled     $($Share.Enabled)" -ForegroundColor Gray
    if ($Share.Description) { Write-Host "  Description $($Share.Description)" -ForegroundColor Gray }
    Write-Host ''
    if ($Share.Enabled -and -not $Connected) { Write-CliMenuOption -Key 'C' -Label 'Connect' }
    if ($Connected) { Write-CliMenuOption -Key 'D' -Label 'Disconnect' }
    Write-CliMenuOption -Key 'E' -Label 'Edit'
    Write-CliMenuOption -Key 'R' -Label 'Remove'
    Write-CliMenuOption -Key 'Esc' -Label 'Back'
    $key = Read-CliKey
    if ($key.VirtualKeyCode -eq 27) { return $null }
    $action = [string]$key.Character
    if ($action -match '^[cder]$') {
        if ($action -eq 'c' -and ($Connected -or -not $Share.Enabled)) { return $null }
        if ($action -eq 'd' -and -not $Connected) { return $null }
        return $action.ToUpperInvariant()
    }
    return $null
}

function Show-CliManageHelp {
    Clear-Host
    Write-Host ''
    Write-Host '  MANAGE SHARES - KEYS' -ForegroundColor Cyan
    Write-CliMenuOption -Key 'Up/Down' -Label '   Move focus'
    Write-CliMenuOption -Key 'Enter' -Label '     Open focused share'
    Write-CliMenuOption -Key 'Space' -Label '     Select or unselect focused share'
    Write-CliMenuOption -Key 'A / U' -Label '     Select all shown / clear selection'
    Write-CliMenuOption -Key 'C / D' -Label '     Connect / disconnect selected shares'
    Write-CliMenuOption -Key 'X' -Label '         Enable or disable selected shares'
    Write-CliMenuOption -Key 'E / R' -Label '     Edit or remove one selected share'
    Write-CliMenuOption -Key '/' -Label '         Search by name, path, or drive'
    Write-CliMenuOption -Key 'S / T' -Label '     Status / refresh connection states'
    Write-CliMenuOption -Key ':' -Label '         Switch to the numbered menu'
    Write-CliMenuOption -Key 'Esc' -Label '       Return to the main menu'
    Write-Host ''
    Write-Host '  Press any key to return...' -ForegroundColor DarkGray
    $null = Read-CliKey
}

function Show-CliInteractiveManageShares {
    $filterText = ''
    $selectedIds = @{}
    $focusedIndex = 0
    $statusCache = @{}
    while ($true) {
        $allShares = @(Get-ShareConfiguration)
        $shares = @(Select-CliSharesByFilter -Shares $allShares -FilterText $filterText)
        if ($shares.Count -eq 0 -and $allShares.Count -eq 0) {
            Write-Host '  No shares configured. Add one from the main menu.' -ForegroundColor Yellow
            Write-Host '  Press any key to return...' -ForegroundColor DarkGray
            $null = Read-CliKey
            return $true
        }
        if ($focusedIndex -ge $shares.Count) { $focusedIndex = [Math]::Max(0, $shares.Count - 1) }
        $windowHeight = 25
        try { $windowHeight = [Math]::Max(12, [Console]::WindowHeight) } catch { $windowHeight = 25 }
        $pageSize = [Math]::Max(1, [int][Math]::Floor(($windowHeight - 11) / 2))
        $pageStart = [int][Math]::Floor($focusedIndex / $pageSize) * $pageSize
        $pageEnd = [Math]::Min($shares.Count, $pageStart + $pageSize)
        for ($i = $pageStart; $i -lt $pageEnd; $i++) {
            $share = $shares[$i]
            $id = [string]$share.Id
            if (-not $statusCache.ContainsKey($id)) {
                $statusCache[$id] = [bool](Test-ShareConnection -DriveLetter $share.DriveLetter)
            }
        }
        $visibleIds = @($shares | ForEach-Object { [string]$_.Id })
        foreach ($id in @($selectedIds.Keys)) {
            if ($visibleIds -notcontains $id) { $selectedIds.Remove($id) }
        }
        $selectedShares = @($shares | Where-Object { $selectedIds.ContainsKey([string]$_.Id) })
        foreach ($share in $selectedShares) {
            $id = [string]$share.Id
            if (-not $statusCache.ContainsKey($id)) {
                $statusCache[$id] = [bool](Test-ShareConnection -DriveLetter $share.DriveLetter)
            }
        }
        $canConnect = @($selectedShares | Where-Object { $_.Enabled -and -not $statusCache[[string]$_.Id] }).Count -gt 0
        Clear-Host
        Write-Host ''
        Write-Host "  MANAGE SHARES  ($($shares.Count) shown)" -ForegroundColor Cyan
        if ($filterText) { Write-Host "  Search: $filterText" -ForegroundColor Yellow }
        if ($shares.Count -gt $pageSize) { Write-Host "  Rows $($pageStart + 1)-$pageEnd of $($shares.Count)" -ForegroundColor DarkGray }
        Write-Host ''
        if ($shares.Count -eq 0) { Write-Host '  No matching shares. Press / to search again.' -ForegroundColor Yellow }
        for ($i = $pageStart; $i -lt $pageEnd; $i++) {
            $share = $shares[$i]
            $id = [string]$share.Id
            $cursor = if ($i -eq $focusedIndex) { '>' } else { ' ' }
            $mark = if ($selectedIds.ContainsKey($id)) { '[x]' } else { '[ ]' }
            $state = if (-not $share.Enabled) { 'Disabled' } elseif ($statusCache[$id]) { 'Connected' } else { 'Disconnected' }
            $nameColor = if (-not $share.Enabled) { 'DarkGray' } elseif ($i -eq $focusedIndex) { 'White' } else { 'Gray' }
            $stateColor = if (-not $share.Enabled) { 'DarkGray' } elseif ($statusCache[$id]) { 'Green' } else { 'Yellow' }
            Write-Host "  $cursor " -NoNewline -ForegroundColor $(if ($i -eq $focusedIndex) { 'Cyan' } else { 'DarkGray' })
            Write-Host "$mark " -NoNewline -ForegroundColor $(if ($selectedIds.ContainsKey($id)) { 'Yellow' } else { 'DarkGray' })
            Write-Host "$($share.Name) [$($share.DriveLetter):]  " -NoNewline -ForegroundColor $nameColor
            Write-Host $state -ForegroundColor $stateColor
            Write-Host "          $($share.SharePath)" -ForegroundColor DarkGray
        }
        Write-Host ''
        if ($selectedIds.Count -gt 0) {
            Write-Host "  $($selectedIds.Count) selected" -ForegroundColor Cyan
            if ($canConnect) {
                Write-Host '  C' -NoNewline -ForegroundColor Yellow
                Write-Host ' Connect   ' -NoNewline -ForegroundColor Gray
            } else { Write-Host '  ' -NoNewline }
            Write-Host 'D' -NoNewline -ForegroundColor Yellow
            Write-Host ' Disconnect   ' -NoNewline -ForegroundColor Gray
            Write-Host 'X' -NoNewline -ForegroundColor Yellow
            Write-Host ' Enable/disable' -ForegroundColor Gray
            if ($selectedIds.Count -eq 1) {
                Write-Host '  E' -NoNewline -ForegroundColor Yellow
                Write-Host ' Edit   ' -NoNewline -ForegroundColor Gray
                Write-Host 'R' -NoNewline -ForegroundColor Yellow
                Write-Host ' Remove' -ForegroundColor Gray
            }
        }
        Write-Host '  Up/Down' -NoNewline -ForegroundColor Yellow
        Write-Host ' Move   ' -NoNewline -ForegroundColor Gray
        Write-Host 'Enter' -NoNewline -ForegroundColor Yellow
        Write-Host ' Open   ' -NoNewline -ForegroundColor Gray
        Write-Host 'Space' -NoNewline -ForegroundColor Yellow
        Write-Host ' Select   ' -NoNewline -ForegroundColor Gray
        Write-Host '/' -NoNewline -ForegroundColor Yellow
        Write-Host ' Search' -ForegroundColor Gray
        Write-Host '  Esc' -NoNewline -ForegroundColor Yellow
        Write-Host ' Back       ' -NoNewline -ForegroundColor Gray
        Write-Host '?' -NoNewline -ForegroundColor Yellow
        Write-Host ' More' -ForegroundColor Gray
        try { $key = Read-CliKey }
        catch { return $false }
        switch ($key.VirtualKeyCode) {
            38 { if ($focusedIndex -gt 0) { $focusedIndex-- }; continue }
            40 { if ($focusedIndex -lt $shares.Count - 1) { $focusedIndex++ }; continue }
            27 { return $true }
            13 {
                if ($shares.Count -eq 0) { continue }
                $share = $shares[$focusedIndex]
                $action = Show-CliShareDetails -Share $share -Connected $statusCache[[string]$share.Id]
                if ($action) {
                    try { $shouldPause = Invoke-CliManageAction -Action $action -Targets @($share) }
                    catch [System.OperationCanceledException] { continue }
                    if ($shouldPause) {
                        Write-Host '  Press any key to return...' -ForegroundColor DarkGray
                        $null = Read-CliKey
                    }
                    $statusCache = @{}
                }
                continue
            }
            32 {
                if ($shares.Count -gt 0) {
                    $id = [string]$shares[$focusedIndex].Id
                    if ($selectedIds.ContainsKey($id)) { $selectedIds.Remove($id) }
                    else { $selectedIds[$id] = $true }
                }
                continue
            }
        }
        $letter = ([string]$key.Character).ToUpperInvariant()
        if ($letter -eq 'B') { return $true }
        if ($letter -eq '?') { Show-CliManageHelp; continue }
        if ($letter -eq ':') { return $false }
        if ($letter -eq '/') {
            try { $filterText = (Read-CliPrompt '  Search by name, path, or drive (blank clears)').Trim() }
            catch [System.OperationCanceledException] { continue }
            $focusedIndex = 0
            $selectedIds = @{}
            continue
        }
        if ($letter -eq 'A') {
            foreach ($share in $shares) { $selectedIds[[string]$share.Id] = $true }
            continue
        }
        if ($letter -eq 'U') { $selectedIds = @{}; continue }
        if ($letter -eq 'T') { $statusCache = @{}; continue }
        if ($letter -eq 'S') {
            Show-ShareStatusCli
            Write-Host '  Press any key to return...' -ForegroundColor DarkGray
            $null = Read-CliKey
            continue
        }
        if ($letter -notin @('C', 'D', 'E', 'R', 'X')) { continue }
        if ($selectedIds.Count -eq 0) { continue }
        if ($letter -eq 'C' -and -not $canConnect) { continue }
        $targets = @(Get-CliManageTargets -VisibleShares $shares -FocusedIndex $focusedIndex -SelectedIds $selectedIds)
        if ($targets.Count -eq 0) { continue }
        if ($letter -eq 'X') {
            $hasDisabled = @($targets | Where-Object { -not $_.Enabled }).Count -gt 0
            $hasEnabled = @($targets | Where-Object { $_.Enabled }).Count -gt 0
            if ($hasDisabled) { Write-CliMenuOption -Key '1' -Label 'Enable selected' }
            if ($hasEnabled) { Write-CliMenuOption -Key '2' -Label 'Disable selected' }
            Write-CliMenuOption -Key 'Esc' -Label 'Cancel'
            $operation = Read-CliKey
            try {
                if ($operation.Character -eq '1' -and $hasDisabled) { $shouldPause = Invoke-CliManageAction -Action Enable -Targets $targets }
                elseif ($operation.Character -eq '2' -and $hasEnabled) { $shouldPause = Invoke-CliManageAction -Action Disable -Targets $targets }
                else { continue }
            } catch [System.OperationCanceledException] { continue }
        } else {
            try { $shouldPause = Invoke-CliManageAction -Action $letter -Targets $targets }
            catch [System.OperationCanceledException] { continue }
        }
        if ($shouldPause) {
            Write-Host '  Press any key to return...' -ForegroundColor DarkGray
            $null = Read-CliKey
        }
        $statusCache = @{}
        $selectedIds = @{}
    }
}

function Start-CliMode {
    Write-ActionLog -Message "Entering CLI mode" -Level INFO -Category 'Startup'
    Set-TerminalBlackBackground
    
    # Migrate legacy config if needed
    Convert-LegacyConfig
    
    # Ensure automap scripts exist if persistent mapping is enabled
    $persistent = Get-PreferenceValue -Name "PersistentMapping" -Default $false -AsBoolean
    if ($persistent) {
        # Always call Install-LogonScript to ensure scripts are up-to-date
        Install-LogonScript -Silent
    }
    
    do {
        Show-CLI-Menu
        Write-Host ''
        Write-Host '  Choice (Esc quits): ' -NoNewline -ForegroundColor Cyan
        try { $rawChoice = Read-CliPrompt }
        catch [System.OperationCanceledException] {
            Write-ActionLog -Message 'User exited CLI mode with Escape' -Level INFO -Category 'Startup'
            return
        }
        $choice = Resolve-CliCommand -InputText $rawChoice
        
        Write-Host ""
        
    # Auto-continue actions that don't need user confirmation
    $autoContinue = @("L","1","2","C","D","N")
        
        try {
        switch ($choice) {
            # Quick Actions
            "C" { 
                # Check if any shares are disconnected
                $shares = @(Get-ShareConfiguration | Where-Object { $_.Enabled })
                $hasDisconnected = $false
                foreach ($share in $shares) {
                    if (-not (Test-ShareConnection -DriveLetter $share.DriveLetter)) {
                        $hasDisconnected = $true
                        break
                    }
                }
                if ($hasDisconnected) {
                    Connect-AllSharesCli
                } else {
                    Write-Host "  All shares are already connected." -ForegroundColor DarkGray
                    Start-Sleep -Seconds 1
                }
            }
            "D" { 
                Disconnect-AllSharesCli
            }
            "N" { 
                # Check if any shares are connected or can be connected
                $shares = @(Get-ShareConfiguration | Where-Object { $_.Enabled })
                if ($shares.Count -gt 0) {
                        Reset-AllSharesCli
                } else {
                    Write-Host "  No enabled shares configured." -ForegroundColor DarkGray
                    Start-Sleep -Seconds 1
                }
            }
            
            # Manage Shares
            "1" { Add-NewShareCli }
            "2" { Show-ManageSharesMenu }
            "3" { 
                Show-ShareStatusCli
                Write-Host ""
                Write-Host "  Press any key..." -ForegroundColor DarkGray
                Wait-CliKey
            }
            
            # Settings & Tools
            "P" { Set-CliPreferences }
            "K" { Update-CliCredentialsMenu }
            "B" { Import-ExportConfigCli }
            "U" { Update-ShareManager }
            "L" { 
                Write-Host "`n=== Log Menu ===" -ForegroundColor Cyan
                Write-CliMenuOption -Key '1.' -Label 'Open Log File'
                Write-CliMenuOption -Key '2.' -Label 'Query Events'
                Write-CliMenuOption -Key '3.' -Label 'Back'
                $logChoice = Read-CliPrompt "Select (1-3)"
                switch ($logChoice) {
                    "1" { Invoke-LogFileOpen -Prompt; Start-Sleep -Seconds 1 }
                    "2" {
                        Write-Host "`n=== Query Log Events ===" -ForegroundColor Cyan
                        Write-Host "Category filter (leave blank for all):"
                        Write-Host "  Config, Credentials, BackupRestore, Migration, Mapping, Log, Startup, AutoMap" -ForegroundColor Gray
                        $cat = Read-CliPrompt "Category"
                        
                        Write-Host "`nLevel filter (leave blank for all):"
                        Write-Host "  DEBUG, INFO, WARN, ERROR" -ForegroundColor Gray
                        $lvl = Read-CliPrompt "Level"
                        
                        $lastN = Read-CliPrompt "Show last N events (leave blank for all)"
                        
                        $params = @{}
                        if (-not [string]::IsNullOrWhiteSpace($cat)) { $params['Category'] = $cat.Trim() }
                        if (-not [string]::IsNullOrWhiteSpace($lvl)) {
                            # Accept the start of a level name, such as warn, warning or err.
                            $levelMatch = @('DEBUG', 'INFO', 'WARN', 'ERROR') | Where-Object { $lvl.Trim().ToUpperInvariant().StartsWith($_) -or $_.StartsWith($lvl.Trim().ToUpperInvariant()) } | Select-Object -First 1
                            if ($levelMatch) { $params['Level'] = $levelMatch }
                            else { Write-Host "  Unknown level '$($lvl.Trim())'; showing all levels." -ForegroundColor Yellow }
                        }
                        if ($lastN -match '^\d+$') { $params['Last'] = [int]$lastN }
                        
                        Write-Host ""
                        Get-LogEvents @params
                        Write-Host ""
                        Write-Host "  Press any key to continue..." -ForegroundColor DarkGray
                        Wait-CliKey
                    }
                    default { }
                }
            }
            
            "H" { Show-CliHelp }
            "O" {
                Write-Host ''
                if (Open-ShareManagerDocumentation) {
                    Write-Host '  Opened the documentation in your web browser.' -ForegroundColor Green
                } else {
                    Write-Host '  Could not open a web browser. The documentation is at:' -ForegroundColor Yellow
                }
                Write-Host "  $($script:DocumentationUrl)" -ForegroundColor Cyan
                Write-Host '  Press any key to continue...' -ForegroundColor DarkGray
                Wait-CliKey
            }

            # Navigation
            "G" {
                Write-Host "  Switching to GUI mode..." -ForegroundColor Cyan
                Write-ActionLog -Message "Switching from CLI to GUI mode" -Level INFO -Category 'Startup'
                Start-ShareManagerProcess -Mode GUI
                exit
            }
            "Q" { 
                Write-ActionLog -Message "User exited CLI mode" -Level INFO -Category 'Startup'
                exit 
            }
            
            default { 
                if ([string]::IsNullOrWhiteSpace($rawChoice)) {
                    Write-Host "  Enter a command, or type 'help' to see available commands." -ForegroundColor Yellow
                } else {
                    Write-Host "  Unknown choice '$($rawChoice.Trim())'. Enter a shown key or type help." -ForegroundColor Red
                }
                Write-Host "  Press any key to continue..." -ForegroundColor DarkGray
                Wait-CliKey
            }
        }
        
        # Only pause for actions that need it (skip for actions with their own pause)
        if ($choice -and $choice -notin @("Q", "G", "H", "3", "B", "P", "K", "D", "C", "N") + $autoContinue) {
            Write-Host ""
            Write-Host "  Press any key..." -ForegroundColor DarkGray
            Wait-CliKey
        }
        } catch [System.OperationCanceledException] {
            continue
        } catch {
            # One failing action must not end the CLI: report it and return to the menu.
            Write-ActionLog -Message "CLI action '$choice' failed: $($_.Exception.Message)" -Level ERROR -Category 'CLI'
            Write-Host ''
            Write-Host "  [X] Something went wrong: $($_.Exception.Message)" -ForegroundColor Red
            Write-Host '  Press any key to return to the menu...' -ForegroundColor DarkGray
            try { Wait-CliKey } catch { return }
        }
    } while ($true)
}

function Show-ManageSharesMenu {
    <#
    .SYNOPSIS
        Shows submenu for managing existing shares with filtering and batch operations
    #>
    if (Test-CliInteractiveInput) {
        if (Show-CliInteractiveManageShares) { return }
    }
    $filterText = ""
    
    do {
        Clear-Host
        Write-Host ""
        Write-Host "  ======[ MANAGE SHARES ]======" -ForegroundColor Cyan
        
    $allShares = @(Get-ShareConfiguration)
        
        if ($allShares.Count -eq 0) {
            Write-Host "  No shares configured." -ForegroundColor Yellow
            Write-Host "  Add a share from the main menu to get started." -ForegroundColor DarkGray
            Write-Host "  Press any key to return..." -ForegroundColor DarkGray
            Wait-CliKey
            return
        }
        
        # Apply filter if set
        if ($filterText) {
            $shares = @(Select-CliSharesByFilter -Shares $allShares -FilterText $filterText)
            Write-Host ""
            Write-Host "  Filter: " -NoNewline -ForegroundColor Yellow
            Write-Host "'$filterText'" -ForegroundColor White
            Write-Host "  Showing $($shares.Count) of $($allShares.Count) shares" -ForegroundColor DarkGray
        } else {
            $shares = $allShares
        }
        
        if ($shares.Count -eq 0) {
            Write-Host ""
            Write-Host "  No shares match filter." -ForegroundColor Yellow
            Write-Host ""
            Write-Host "  F" -NoNewline -ForegroundColor Yellow
            Write-Host " - Clear Filter  " -NoNewline -ForegroundColor Gray
            Write-Host "B" -NoNewline -ForegroundColor Yellow
            Write-Host " - Back" -ForegroundColor Gray
            Write-Host ""
            Write-Host "  Manage choice: " -NoNewline -ForegroundColor Cyan
            $rawChoice = Read-CliPrompt
            $choice = Resolve-CliManageCommand -InputText $rawChoice
            
            if ($choice -eq "F") { $filterText = "" }
            elseif ($choice -eq "B") { return }
            continue
        }
        
        Write-Host ""
        Write-Host "  Status  #  Name" -ForegroundColor DarkGray
        Write-Host "  ------  -- ----" -ForegroundColor DarkGray
        # Show shares with quick actions
        $index = 1
        foreach ($share in $shares) {
            $connected = Test-ShareConnection -DriveLetter $share.DriveLetter
            $statusText = if ($connected) { "MAPPED" } else { " ---- " }
            $statusColor = if ($connected) { "Green" } else { "DarkGray" }
            $nameColor = if ($connected) { "White" } else { if ($share.Enabled) { "Gray" } else { "DarkGray" } }
            $enabledIndicator = if (-not $share.Enabled) { " [DISABLED]" } else { "" }
            
            # Format: [STATUS] # Name [X:] (\\path)
            Write-Host "  [" -NoNewline -ForegroundColor DarkGray
            Write-Host $statusText -NoNewline -ForegroundColor $statusColor
            Write-Host "] " -NoNewline -ForegroundColor DarkGray
            
            $idxStr = $index.ToString().PadLeft(2)
            Write-Host "$idxStr " -NoNewline -ForegroundColor Yellow
            
            Write-Host "$($share.Name)" -NoNewline -ForegroundColor $nameColor
            if ($enabledIndicator) {
                Write-Host $enabledIndicator -NoNewline -ForegroundColor DarkGray
            }
            Write-Host " " -NoNewline
            Write-Host "[$($share.DriveLetter):]" -NoNewline -ForegroundColor DarkGray
            Write-Host " " -NoNewline
            Write-Host "$($share.SharePath)" -ForegroundColor DarkGray
            
            $index++
        }
        
        Write-Host ""
        Write-Host "  Actions:" -ForegroundColor DarkGray
        Write-Host "    1-$($shares.Count)" -NoNewline -ForegroundColor Yellow
        Write-Host " - Toggle connect/disconnect  " -NoNewline -ForegroundColor Gray
        Write-Host "S" -NoNewline -ForegroundColor Yellow
        Write-Host " - Show status" -ForegroundColor Gray
        Write-Host "    E" -NoNewline -ForegroundColor Yellow
        Write-Host " - Edit share  " -NoNewline -ForegroundColor Gray
        Write-Host "R" -NoNewline -ForegroundColor Yellow
        Write-Host " - Remove share  " -NoNewline -ForegroundColor Gray
        Write-Host "F" -NoNewline -ForegroundColor Yellow
        Write-Host " - Filter shares" -ForegroundColor Gray
        Write-Host "    X" -NoNewline -ForegroundColor Yellow
        Write-Host " - Batch enable/disable  " -NoNewline -ForegroundColor Gray
        Write-Host "B" -NoNewline -ForegroundColor Yellow
        Write-Host " - Back to main menu" -ForegroundColor Gray
        Write-Host "    Type a share number or one of the action keys above." -ForegroundColor DarkGray
        Write-Host ""
        Write-Host "  Manage choice: " -NoNewline -ForegroundColor Cyan
        $rawChoice = Read-CliPrompt
        $choice = Resolve-CliManageCommand -InputText $rawChoice
        
        try {
        # Status command
        if ($choice -eq "S") {
            Clear-Host
            Write-Host ""
            Write-Host "  ======[ CONNECTION STATUS ]======" -ForegroundColor Cyan
            Write-Host ""
            
            $connected = @($shares | Where-Object { $_.Enabled -and (Test-ShareConnection -DriveLetter $_.DriveLetter) })
            $disconnected = @($shares | Where-Object { $_.Enabled -and -not (Test-ShareConnection -DriveLetter $_.DriveLetter) })
            $disabled = @($shares | Where-Object { -not $_.Enabled })
            
            Write-Host "  Connected: " -NoNewline -ForegroundColor Green
            Write-Host "$($connected.Count)" -ForegroundColor White
            if ($connected.Count -gt 0) {
                foreach ($s in $connected) {
                    Write-Host "    [$($s.DriveLetter):] " -NoNewline -ForegroundColor DarkGray
                    Write-Host "$($s.Name) " -NoNewline -ForegroundColor White
                    Write-Host "-> $($s.SharePath)" -ForegroundColor DarkGray
                }
            }
            
            Write-Host ""
            Write-Host "  Disconnected: " -NoNewline -ForegroundColor Yellow
            Write-Host "$($disconnected.Count)" -ForegroundColor White
            if ($disconnected.Count -gt 0) {
                foreach ($s in $disconnected) {
                    Write-Host "    [$($s.DriveLetter):] " -NoNewline -ForegroundColor DarkGray
                    Write-Host "$($s.Name)" -ForegroundColor Gray
                }
            }
            
            if ($disabled.Count -gt 0) {
                Write-Host ""
                Write-Host "  Disabled: " -NoNewline -ForegroundColor DarkGray
                Write-Host "$($disabled.Count)" -ForegroundColor White
                foreach ($s in $disabled) {
                    Write-Host "    [$($s.DriveLetter):] " -NoNewline -ForegroundColor DarkGray
                    Write-Host "$($s.Name)" -ForegroundColor DarkGray
                }
            }
            
            Write-Host ""
            Write-Host "  Press any key..." -ForegroundColor DarkGray
            Wait-CliKey
            continue
        }
        
        # Check if numeric choice
        $num = 0
        if ([int]::TryParse($choice, [ref]$num) -and $num -ge 1 -and $num -le $shares.Count) {
            $share = $shares[$num - 1]
            $connected = Test-ShareConnection -DriveLetter $share.DriveLetter
            
            if (-not $share.Enabled -and -not $connected) {
                Write-Host "  $($share.Name) is disabled. Use X - Batch enable/disable first." -ForegroundColor Yellow
                Write-Host "  Press any key to continue..." -ForegroundColor DarkGray
                Wait-CliKey
                continue
            }
            if ($connected) {
                Write-Host "  Disconnecting..." -ForegroundColor Yellow
                Disconnect-NetworkShare -DriveLetter $share.DriveLetter
            } else {
                Write-Host "  Connecting..." -ForegroundColor Green
                $cred = Get-CredentialForShare -Username $share.Username
                
                if (-not $cred) {
                    Write-Host "  No saved credentials" -ForegroundColor Yellow
                    $password = Read-Password "  Password: "
                    if ($password.Length -gt 0) {
                        $cred = New-Object System.Management.Automation.PSCredential($share.Username, $password)
                        Write-Host "  Save credentials? (Y/N) [Y]: " -NoNewline
                        $saveIt = Read-CliPrompt
                        if ($saveIt -eq "" -or $saveIt -match '^[Yy]$') {
                            Save-Credential -Credential $cred
                        }
                    }
                }
                
                if ($cred) {
                    $result = Connect-NetworkShare -SharePath $share.SharePath -DriveLetter $share.DriveLetter -Credential $cred -ReturnStatus

                    if ($result.Success) {
                        Write-Host "  [OK] $($share.Name) mapped to $($share.DriveLetter):" -ForegroundColor Green
                        $config = Get-CachedConfig
                        $shareObj = $config.Shares | Where-Object { $_.Id -eq $share.Id }
                        if ($shareObj) {
                            $shareObj.LastConnected = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
                            Save-AllShares -Config $config | Out-Null
                        }
                    }
                }
            }
            Write-Host "  Press any key to return to Manage..." -ForegroundColor DarkGray
            Wait-CliKey
        }
        elseif ($choice -eq "E") {
            Edit-ShareCli -Shares $shares
            $filterText = ""  # Clear filter after edit
        }
        elseif ($choice -eq "R") {
            Remove-ShareCli -Shares $shares
            $filterText = ""  # Clear filter after remove
        }
        elseif ($choice -eq "F") {
            Write-Host ""
            Write-Host "  ===[ FILTER SHARES ]===" -ForegroundColor Cyan
            Write-Host ""
            if ($filterText) {
                Write-Host "  Current filter: '$filterText'" -ForegroundColor Yellow
                Write-Host ""
            }
            Write-Host "  Enter search text to filter by:" -ForegroundColor White
            Write-Host "    - Share name (e.g., 'office', 'backup')" -ForegroundColor DarkGray
            Write-Host "    - Network path (e.g., 'nas', '192.168')" -ForegroundColor DarkGray
            Write-Host "    - Drive letter (e.g., 'Z', 'Y')" -ForegroundColor DarkGray
            Write-Host ""
            Write-Host "  Leave blank to clear any active filter" -ForegroundColor DarkGray
            Write-Host ""
            Write-Host "  > " -NoNewline -ForegroundColor Cyan
            $newFilter = Read-CliPrompt
            $filterText = $newFilter.Trim()
            if ($filterText) {
                Write-Host ""
                Write-Host "  Filter applied: '$filterText'" -ForegroundColor Green
                Start-Sleep -Milliseconds 600
            } elseif ($newFilter -eq "") {
                Write-Host ""
                Write-Host "  Filter cleared" -ForegroundColor Yellow
                Start-Sleep -Milliseconds 600
            }
        }
        elseif ($choice -eq "X") {
            Show-BatchOperationsMenu -CurrentFilter $filterText
            $filterText = ""  # Clear filter after batch ops
        }
        elseif ($choice -eq "B") {
            return
        }
        else {
            Write-Host "  Unknown command. Enter a share number or use status, edit, remove, filter, batch, or back." -ForegroundColor Red
            Write-Host "  Press any key to continue..." -ForegroundColor DarkGray
            Wait-CliKey
        }
        } catch [System.OperationCanceledException] {
            continue
        }
        
    } while ($true)
}

function Show-BatchOperationsMenu {
    <#
    .SYNOPSIS
        Batch operations menu for enabling/disabling multiple shares
    #>
    param([string]$CurrentFilter = "")
    
    do {
        Clear-Host
        Write-Host ""
        Write-Host "  ======[ BATCH OPERATIONS ]======" -ForegroundColor Cyan
        Write-Host ""
        Write-Host "  Quickly enable or disable multiple shares at once" -ForegroundColor DarkGray
        Write-Host ""
        
        # Always get fresh data to show current enabled/disabled states
        $allShares = @(Get-ShareConfiguration)
        Clear-ConfigCache
        $allShares = @(Get-CachedConfig -Force).Shares
        
        if ($allShares.Count -eq 0) {
            Write-Host "  No shares configured." -ForegroundColor Yellow
            Write-Host ""
            Write-Host "  Press any key..." -ForegroundColor DarkGray
            Wait-CliKey
            return
        }
        
        # Apply filter if provided
        if ($CurrentFilter) {
            $shares = @(Select-CliSharesByFilter -Shares $allShares -FilterText $CurrentFilter)
            Write-Host "  Active filter: " -NoNewline -ForegroundColor Yellow
            Write-Host "'$CurrentFilter'" -ForegroundColor White
            Write-Host "  Showing $($shares.Count) of $($allShares.Count) shares" -ForegroundColor DarkGray
        } else {
            Write-Host "  All $($allShares.Count) shares available" -ForegroundColor DarkGray
            $shares = $allShares
        }
        
        if ($shares.Count -eq 0) {
            Write-Host ""
            Write-Host "  No shares match current filter." -ForegroundColor Yellow
            Write-Host ""
            Write-Host "  Press any key..." -ForegroundColor DarkGray
            Wait-CliKey
            return
        }
        
        Write-Host ""
        Write-Host "  Choose an operation:" -ForegroundColor White
        Write-Host ""
        Write-Host "  1" -NoNewline -ForegroundColor Yellow
        Write-Host " - Pick shares to enable" -NoNewline -ForegroundColor Gray
        Write-Host "   (interactive selection)" -ForegroundColor DarkGray
        Write-Host "  2" -NoNewline -ForegroundColor Yellow
        Write-Host " - Pick shares to disable" -NoNewline -ForegroundColor Gray
        Write-Host "  (interactive selection)" -ForegroundColor DarkGray
        Write-Host ""
        Write-Host "  3" -NoNewline -ForegroundColor Yellow
        Write-Host " - Enable all $($shares.Count) $(if ($CurrentFilter) { '(filtered)' } else { '' })" -ForegroundColor Gray
        Write-Host "  4" -NoNewline -ForegroundColor Yellow
        Write-Host " - Disable all $($shares.Count) $(if ($CurrentFilter) { '(filtered)' } else { '' })" -ForegroundColor Gray
        Write-Host ""
        Write-Host "  B" -NoNewline -ForegroundColor Yellow
        Write-Host " - Back to manage menu" -ForegroundColor Gray
        Write-Host ""
        Write-Host "  > " -NoNewline -ForegroundColor Cyan
        $choice = Read-CliPrompt
        $choice = $choice.Trim().ToUpper()
        
        switch ($choice) {
            "1" {
                # Enable selected
                $selectedIndices = @(Select-SharesInteractive -Shares $shares -Title "SELECT SHARES TO ENABLE" -ShowStatus)
                if ($selectedIndices.Count -gt 0) {
                    # Force reload to get absolute latest state
                    Clear-ConfigCache
                    $config = Get-CachedConfig -Force
                    $enabled = 0
                    $shareNames = @()
                    foreach ($index in @($selectedIndices)) {
                        $selectedShare = $shares[$index]
                        $shareName = $selectedShare.Name
                        $configShare = $config.Shares | Where-Object { $_.Id -eq $selectedShare.Id } | Select-Object -First 1
                        if ($configShare -and -not $configShare.Enabled) {
                            $configShare.Enabled = $true
                            $shareNames += $shareName
                            $enabled++
                        }
                    }
                    if ($enabled -gt 0 -and (Save-AllShares -Config $config)) {
                        Write-Host ""
                        Write-Host "  [OK] Enabled $enabled share(s):" -ForegroundColor Green
                        foreach ($name in $shareNames) {
                            Write-Host "    - $name" -ForegroundColor Gray
                        }
                        Write-ActionLog -Message "Batch enabled $enabled shares" -Category 'Config'
                    } elseif ($enabled -eq 0) {
                        Write-Host ""
                        Write-Host "  [!] Selected shares are already enabled" -ForegroundColor Yellow
                    }
                } else {
                    Write-Host ""
                    Write-Host "  Operation cancelled - no changes made" -ForegroundColor Yellow
                }
                Write-Host ""
                Write-Host "  Press any key..." -ForegroundColor DarkGray
                Wait-CliKey
            }
            "2" {
                # Disable selected
                $selectedIndices = @(Select-SharesInteractive -Shares $shares -Title "SELECT SHARES TO DISABLE" -ShowStatus)
                if ($selectedIndices.Count -gt 0) {
                    # Force reload to get absolute latest state
                    Clear-ConfigCache
                    $config = Get-CachedConfig -Force
                    $disabled = 0
                    $shareNames = @()
                    # Ensure we iterate through individual indices, not arrays
                    foreach ($index in @($selectedIndices)) {
                        $selectedShare = $shares[$index]
                        $shareName = $selectedShare.Name
                        $configShare = $config.Shares | Where-Object { $_.Id -eq $selectedShare.Id } | Select-Object -First 1
                        if ($configShare -and $configShare.Enabled) {
                            $configShare.Enabled = $false
                            $shareNames += $shareName
                            $disabled++
                        }
                    }
                    if ($disabled -gt 0 -and (Save-AllShares -Config $config)) {
                        Write-Host ""
                        Write-Host "  [OK] Disabled $disabled share(s):" -ForegroundColor Green
                        foreach ($name in $shareNames) {
                            Write-Host "    - $name" -ForegroundColor Gray
                        }
                        Write-ActionLog -Message "Batch disabled $disabled shares" -Category 'Config'
                    } elseif ($disabled -eq 0) {
                        Write-Host ""
                        Write-Host "  [!] Selected shares are already disabled" -ForegroundColor Yellow
                    }
                } else {
                    Write-Host ""
                    Write-Host "  Operation cancelled - no changes made" -ForegroundColor Yellow
                }
                Write-Host ""
                Write-Host "  Press any key..." -ForegroundColor DarkGray
                Wait-CliKey
            }
            "3" {
                # Enable all
                Write-Host ""
                Write-Host "  Enable all $($shares.Count) share(s)? (Y/N) [N]: " -NoNewline
                $confirm = Read-CliPrompt
                if ($confirm -match '^[Yy]$') {
                    $config = Get-CachedConfig -Force
                    $enabled = 0
                    foreach ($share in $shares) {
                        $configShare = $config.Shares | Where-Object { $_.Id -eq $share.Id } | Select-Object -First 1
                        if ($configShare) {
                            $configShare.Enabled = $true
                            $enabled++
                        }
                    }
                    if (Save-AllShares -Config $config) {
                        Write-Host ""
                        Write-Host "  [OK] Enabled all $enabled share(s)" -ForegroundColor Green
                        Write-ActionLog -Message "Batch enabled all shares $(if ($CurrentFilter) { "(filtered: $CurrentFilter)" } else { '' })" -Category 'Config'
                    }
                } else {
                    Write-Host ""
                    Write-Host "  Cancelled" -ForegroundColor Yellow
                }
                Write-Host ""
                Write-Host "  Press any key..." -ForegroundColor DarkGray
                Wait-CliKey
            }
            "4" {
                # Disable all
                Write-Host ""
                Write-Host "  Disable all $($shares.Count) share(s)? (Y/N) [N]: " -NoNewline
                $confirm = Read-CliPrompt
                if ($confirm -match '^[Yy]$') {
                    $config = Get-CachedConfig -Force
                    $disabled = 0
                    foreach ($share in $shares) {
                        $configShare = $config.Shares | Where-Object { $_.Id -eq $share.Id } | Select-Object -First 1
                        if ($configShare) {
                            $configShare.Enabled = $false
                            $disabled++
                        }
                    }
                    if (Save-AllShares -Config $config) {
                        Write-Host ""
                        Write-Host "  [OK] Disabled all $disabled share(s)" -ForegroundColor Green
                        Write-ActionLog -Message "Batch disabled all shares $(if ($CurrentFilter) { "(filtered: $CurrentFilter)" } else { '' })" -Category 'Config'
                    }
                } else {
                    Write-Host ""
                    Write-Host "  Cancelled" -ForegroundColor Yellow
                }
                Write-Host ""
                Write-Host "  Press any key..." -ForegroundColor DarkGray
                Wait-CliKey
            }
            "B" { return }
            default {
                Write-Host "  Invalid choice" -ForegroundColor Red
                Start-Sleep -Milliseconds 800
            }
        }
    } while ($true)
}

function Select-SharesInteractive {
    <#
    .SYNOPSIS
        Interactive share selection with toggle interface - returns selected indices
    #>
    param(
        [Parameter(Mandatory)][array]$Shares,
        [string]$Title = "SELECT SHARES",
        [switch]$ShowStatus
    )
    
    $selection = @{}
    for ($i = 0; $i -lt $Shares.Count; $i++) {
        $selection[$i] = $false
    }
    
    do {
        Clear-Host
        Write-Host ""
        Write-Host "  ======[ $Title ]======" -ForegroundColor Cyan
        Write-Host ""
        Write-Host "  How to use:" -ForegroundColor White
        Write-Host "    - Type a number to toggle that share on/off" -ForegroundColor DarkGray
        Write-Host "    - Press " -NoNewline -ForegroundColor DarkGray
        Write-Host "A" -NoNewline -ForegroundColor Yellow
        Write-Host " when done to apply changes" -ForegroundColor DarkGray
        Write-Host "    - Press " -NoNewline -ForegroundColor DarkGray
        Write-Host "C" -NoNewline -ForegroundColor Yellow
        Write-Host " to cancel without changes" -ForegroundColor DarkGray
        Write-Host ""
        
        for ($i = 0; $i -lt $Shares.Count; $i++) {
            $share = $Shares[$i]
            $checkbox = if ($selection[$i]) { "[X]" } else { "[ ]" }
            $color = if ($selection[$i]) { "Green" } else { "DarkGray" }
            
            Write-Host "  $checkbox $($i + 1). " -ForegroundColor $color -NoNewline
            Write-Host "$($share.Name) " -ForegroundColor $(if ($selection[$i]) { "White" } else { "Gray" }) -NoNewline
            Write-Host "[$($share.DriveLetter):] " -NoNewline -ForegroundColor DarkGray
            
            if ($ShowStatus) {
                if ($share.Enabled) {
                    Write-Host "[ENABLED]" -ForegroundColor Green
                } else {
                    Write-Host "[DISABLED]" -ForegroundColor DarkGray
                }
            } else {
                Write-Host ""
            }
        }
        
        Write-Host ""
        $selectedCount = ($selection.Values | Where-Object { $_ }).Count
        if ($selectedCount -eq 0) {
            Write-Host "  No shares selected yet" -ForegroundColor Yellow
        } else {
            Write-Host "  Selected: " -NoNewline -ForegroundColor Cyan
            Write-Host "$selectedCount" -NoNewline -ForegroundColor White
            Write-Host " of $($Shares.Count)" -ForegroundColor Gray
        }
        Write-Host ""
        Write-Host "  > " -NoNewline -ForegroundColor Cyan
        $choice = Read-CliPrompt
        $choice = $choice.Trim().ToUpper()
        
        # Check for numeric toggle
        $num = 0
        if ([int]::TryParse($choice, [ref]$num) -and $num -ge 1 -and $num -le $Shares.Count) {
            $selection[$num - 1] = -not $selection[$num - 1]
        }
        elseif ($choice -eq "A") {
            # Apply - return selected share indices
            $result = @()
            for ($i = 0; $i -lt $Shares.Count; $i++) {
                if ($selection[$i]) {
                    $result += $i
                }
            }
            if ($result.Count -eq 0) {
                Write-Host ""
                Write-Host "  No shares selected. Press any key to continue..." -ForegroundColor Yellow
                Wait-CliKey
                continue
            }
            return $result
        }
        elseif ($choice -eq "C") {
            # Cancel
            return @()
        }
        else {
            Write-Host ""
            Write-Host "  Invalid choice. Enter a number (1-$($Shares.Count)), A to apply, or C to cancel" -ForegroundColor Red
            Start-Sleep -Milliseconds 800
        }
    } while ($true)
}

function Edit-ShareCli {
    <#
    .SYNOPSIS
        Edit an existing share with full property access
    #>
    param([array]$Shares, [switch]$Direct)
    Clear-Host
    Write-Host ""
    Write-Host "  ======[ EDIT SHARE ]======" -ForegroundColor Cyan
    Write-Host ""
    
    $shares = if ($PSBoundParameters.ContainsKey('Shares')) { @($Shares) } else { @(Get-ShareConfiguration) }
    if ($shares.Count -eq 0) {
        Write-Host "  No shares to edit" -ForegroundColor Yellow
        return
    }
    
    for ($i = 0; $i -lt $shares.Count; $i++) {
        Write-Host "  $($i + 1). $($shares[$i].Name)"
    }
    
    Write-Host ""
    if ($Direct -and $shares.Count -eq 1) { $choice = '1' }
    else {
        Write-Host "  Select share (or 0 to cancel): " -NoNewline -ForegroundColor White
        $choice = Read-CliPrompt
    }
    $num = 0
    
    if ([int]::TryParse($choice, [ref]$num) -and $num -gt 0 -and $num -le $shares.Count) {
        $share = $shares[$num - 1] | ConvertTo-Json -Depth 10 | ConvertFrom-Json
        
        Write-Host ""
        Write-Host "  Editing: $($share.Name)" -ForegroundColor Cyan
        Write-Host "  (Leave blank to keep current value)" -ForegroundColor DarkGray
        Write-Host ""
        
        # Name
        Write-Host "  Name [$($share.Name)]: " -NoNewline
        $newName = Read-CliPrompt
        if (-not [string]::IsNullOrWhiteSpace($newName)) {
            $share.Name = $newName
        }
        
        # SharePath
        Write-Host "  Share Path [$($share.SharePath)]: " -NoNewline
        $newPath = Read-CliPrompt
        if (-not [string]::IsNullOrWhiteSpace($newPath)) {
            # The same corrections and checks as when adding a share.
            $inputPath = ConvertTo-UncPathInput -Path $newPath
            $candidate = $inputPath.Path
            $suggestion = $inputPath.Suggestion
            $validation = Get-UncPathValidation -Path $candidate
            if (-not $suggestion -and -not $validation.Valid) { $suggestion = $validation.Suggestion }
            if ($suggestion) {
                if (-not $validation.Valid) { Write-Host "  $($validation.Message)" -ForegroundColor Yellow }
                $accept = Read-CliPrompt "  Use $suggestion instead? (Y/N) [Y]"
                if ($accept -eq '' -or $accept -match '^[Yy]$') { $candidate = $suggestion; $validation = Get-UncPathValidation -Path $candidate }
            }
            if ($validation.Valid) {
                $share.SharePath = $candidate
            } else {
                Write-Host "  $($validation.Message) Keeping the current path." -ForegroundColor Yellow
            }
        }
        
        # DriveLetter
        Write-Host "  Drive Letter [$($share.DriveLetter)]: " -NoNewline
        $newDrive = Read-CliPrompt
        if (-not [string]::IsNullOrWhiteSpace($newDrive)) {
            $newDrive = $newDrive.ToUpper() -replace '[^A-Z]', ''
            if ($newDrive.Length -eq 1) {
                $share.DriveLetter = $newDrive
            } else {
                Write-Host "  Invalid drive letter, keeping current." -ForegroundColor Yellow
            }
        }
        
        # Username
        Write-Host "  Saved credentials: $((@(Get-RecentUsernames)) -join ', ')" -ForegroundColor Gray
        Write-Host "  Enter keeps credentials; /password updates this share's saved password." -ForegroundColor DarkGray
        Write-Host "  Username [$($share.Username)]: " -NoNewline
        $newUser = Read-CliPrompt
        $changePassword = ($newUser.Trim() -eq '/password')
        $keepCredential = [string]::IsNullOrWhiteSpace($newUser) -or $newUser.Trim() -eq $share.Username
        if (-not $changePassword -and -not [string]::IsNullOrWhiteSpace($newUser)) {
            $share.Username = $newUser.Trim()
        }
        if (-not (Confirm-ShareCredential -Username $share.Username -KeepExisting:$keepCredential -ReplaceExisting:$changePassword -ShareId $share.Id)) { return }
        
        # Description
        Write-Host "  Description [$($share.Description)]: " -NoNewline
        $newDesc = Read-CliPrompt
        if (-not [string]::IsNullOrWhiteSpace($newDesc)) {
            $share.Description = $newDesc
        }
        
        # Category
        $currentCategory = if ($share.PSObject.Properties['Category']) { $share.Category } else { "General" }
        Write-Host "  Categories: $((Get-ShareCategories -IncludeSuggestions) -join ', ')" -ForegroundColor Gray
        Write-Host "  Category [$currentCategory]: " -NoNewline
        $newCategory = Read-CliPrompt
        
        # Enabled
        Write-Host "  Enabled [$($share.Enabled)] (Y/N/blank): " -NoNewline
        $toggle = Read-CliPrompt
        if ($toggle -match '^[Yy]$') {
            $share.Enabled = $true
        } elseif ($toggle -match '^[Nn]$') {
            $share.Enabled = $false
        }
        
        # Save changes using Update-ShareConfiguration for proper validation and auto-unmap
        $result = Update-ShareConfiguration `
            -ShareId $share.Id `
            -Name $share.Name `
            -SharePath $share.SharePath `
            -DriveLetter $share.DriveLetter `
            -Username $share.Username `
            -Description $share.Description `
            -Enabled $share.Enabled
        
        if ($result) {
            if (-not [string]::IsNullOrWhiteSpace($newCategory)) {
                Set-ShareCategory -ShareId $share.Id -Category $newCategory
            }
            Write-Host ""
            Write-Host "  [OK] Share updated!" -ForegroundColor Green
        } else {
            Write-Host ""
            Write-Host "  [X] Failed to save (check for conflicts)" -ForegroundColor Red
        }
    } else {
        Write-Host "  Cancelled" -ForegroundColor Gray
    }
}

function Read-ValidatedInput {
    <#
    .SYNOPSIS
        Prompts for input with validation and retry limit
    .PARAMETER Prompt
        The prompt message to display
    .PARAMETER ValidationScript
        Script block that returns $true if input is valid
    .PARAMETER ErrorMessage
        Message to show on validation failure
    .PARAMETER MaxAttempts
        Maximum failed attempts before offering quit option (default: 3)
    .PARAMETER AllowEmpty
        Whether empty input is acceptable (default: $false)
    .PARAMETER DefaultValue
        Value to use if input is empty and AllowEmpty is true
    #>
    param(
        [string]$Prompt,
        [scriptblock]$ValidationScript,
        [string]$ErrorMessage = "Invalid input",
        [int]$MaxAttempts = 3,
        [switch]$AllowEmpty,
        [string]$DefaultValue = ""
    )
    
    $attempts = 0
    $firstAttempt = $true
    
    do {
        if (-not $firstAttempt) {
            Write-Host "  $ErrorMessage. Try again: " -ForegroundColor Yellow -NoNewline
        } else {
            if ([string]::IsNullOrWhiteSpace($Prompt)) {
                Write-Host "  > " -ForegroundColor Cyan -NoNewline
            }
            $firstAttempt = $false
        }
        
        if ([string]::IsNullOrWhiteSpace($Prompt)) {
            $userInput = Read-CliPrompt
        } else {
            $userInput = Read-CliPrompt $Prompt
        }
        
        # Handle empty input
        if ([string]::IsNullOrWhiteSpace($userInput)) {
            if ($AllowEmpty) {
                return $DefaultValue
            }
            $attempts++
        } else {
            # Validate with script block
            if ($null -eq $ValidationScript -or (& $ValidationScript $userInput)) {
                return $userInput
            }
            $attempts++
        }
        
        # Check if max attempts reached
        if ($attempts -ge $MaxAttempts) {
            Write-Host ""
            Write-Host "  Too many invalid attempts. Press Q to quit or any key to continue..." -ForegroundColor Red
            $key = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
            if ($key.Character -match '[Qq]') {
                return $null
            }
            $attempts = 0
            Write-Host ""
            $firstAttempt = $true
        }
    } while ($true)
}

function Read-CliUncPath {
    while ($true) {
        Write-Host '  > ' -NoNewline -ForegroundColor Cyan
        $entered = Read-CliPrompt
        $inputPath = ConvertTo-UncPathInput -Path $entered
        if ($inputPath.Suggestion) {
            Write-Host "  Suggested path: $($inputPath.Suggestion)" -ForegroundColor Yellow
            $accept = Read-CliPrompt '  Use suggested path? (Y/N) [Y]'
            if ($accept -eq '' -or $accept -match '^[Yy]$') { $inputPath.Path = $inputPath.Suggestion }
            else { continue }
        }
        $validation = Get-UncPathValidation -Path $inputPath.Path
        if ($validation.Valid) { return $inputPath.Path }
        Write-Host "  $($validation.Message)" -ForegroundColor Yellow
        if ($validation.Suggestion) {
            Write-Host "  Suggested path: $($validation.Suggestion)" -ForegroundColor Yellow
            $accept = Read-CliPrompt '  Use suggested path? (Y/N) [Y]'
            if ($accept -eq '' -or $accept -match '^[Yy]$') { return $validation.Suggestion }
        }
        Write-Host '  Try again, or press Esc to cancel.' -ForegroundColor DarkGray
    }
}

function Add-NewShareCli {
    Clear-Host
    Write-Host ""
    Write-Host "  ======[ ADD NEW SHARE ]======" -ForegroundColor Cyan
    Write-Host ""
    
    # Collect all fields, then confirm
    $name = ""
    $sharePath = ""
    $driveLetter = ""
    $username = ""
    $description = ""
    
    do {
        # Step 1: Name
        if ([string]::IsNullOrWhiteSpace($name)) {
            Write-Host '  Share name' -ForegroundColor White
            Write-Host '  e.g., Office Files' -ForegroundColor DarkGray
            $name = Read-ValidatedInput -ErrorMessage "Name cannot be empty"
            if ($null -eq $name) {
                Write-Host ""
                Write-Host "  [!] Operation cancelled" -ForegroundColor Yellow
                return
            }
            Write-Host ""
        }
        
        # Step 2: Path
        if ([string]::IsNullOrWhiteSpace($sharePath)) {
            Write-Host '  Network path' -ForegroundColor White
            Write-Host '  e.g., \\server\share or \\192.168.1.100\share' -ForegroundColor DarkGray
            $sharePath = Read-CliUncPath
            Write-Host ""
        }
        
        # Step 3: Drive Letter
        if ([string]::IsNullOrWhiteSpace($driveLetter)) {
            $existingShares = Get-ShareConfiguration
            $usedLetters = $existingShares | ForEach-Object { $_.DriveLetter }
            # Build a descending list of letters Z..A, then filter out A, B, C and used letters
            $allLetters = @()
            for ($c = [byte][char]'Z'; $c -ge [byte][char]'A'; $c--) { $allLetters += [string][char]$c }
            $availableLetters = $allLetters | Where-Object { $_ -notin $usedLetters -and $_ -notin @('A','B','C') }
            
            if ($availableLetters.Count -eq 0) {
                Write-Host "  No drive letters available!" -ForegroundColor Red
                return
            }
            
            Write-Host "  Drive letter [$($availableLetters[0])]" -ForegroundColor White
            $driveLetter = Read-ValidatedInput `
                -ValidationScript { param($d) $d = $d.ToUpper().Trim(); $d.Length -eq 1 -and $d -match '^[A-Z]$' -and $d -notin $usedLetters } `
                -ErrorMessage "Invalid or in-use letter" `
                -AllowEmpty `
                -DefaultValue $availableLetters[0]
            if ($null -eq $driveLetter) {
                Write-Host ""
                Write-Host "  [!] Operation cancelled" -ForegroundColor Yellow
                return
            }
            $driveLetter = $driveLetter.ToUpper().Trim()
            Write-Host ""
        }
        
        # Step 4: Username
        if ([string]::IsNullOrWhiteSpace($username)) {
            $savedUsers = @(Get-RecentUsernames)
            if ($savedUsers.Count -gt 0) {
                Write-Host "  Saved usernames: $($savedUsers -join ', ')" -ForegroundColor Gray
            }
            Write-Host '  Username' -ForegroundColor White
            Write-Host '  e.g., DOMAIN\user or user' -ForegroundColor DarkGray
            $username = Read-ValidatedInput -ErrorMessage "Username required"
            if ($null -eq $username) {
                Write-Host ""
                Write-Host "  [!] Operation cancelled" -ForegroundColor Yellow
                return
            }
            Write-Host ""
        }
        
        # Step 5: Description (optional, only ask once)
        if ($description -eq "") {
            Write-Host '  Description (optional)' -ForegroundColor White
            Write-Host "  > " -ForegroundColor Cyan -NoNewline
            $description = Read-CliPrompt
            if ([string]::IsNullOrWhiteSpace($description)) { $description = " " }  # Mark as collected
            Write-Host ""
        }
        
        # Review and confirm
        Write-Host "  ======[ REVIEW ]======" -ForegroundColor Cyan
        Write-Host "  Name        : " -NoNewline -ForegroundColor DarkGray
        Write-Host "$name" -ForegroundColor White
        Write-Host "  Path        : " -NoNewline -ForegroundColor DarkGray
        Write-Host "$sharePath" -ForegroundColor White
        Write-Host "  Drive       : " -NoNewline -ForegroundColor DarkGray
        Write-Host "${driveLetter}:" -ForegroundColor White
        Write-Host "  Username    : " -NoNewline -ForegroundColor DarkGray
        Write-Host "$username" -ForegroundColor White
        $savedCredential = Get-CredentialForShare -Username $username.Trim()
        Write-Host "  Credentials : " -NoNewline -ForegroundColor DarkGray
        if ($savedCredential) { Write-Host 'Saved password available' -ForegroundColor Green }
        else { Write-Host 'Password needed before saving' -ForegroundColor Yellow }
        if ($description.Trim().Length -gt 0) {
            Write-Host "  Description : " -NoNewline -ForegroundColor DarkGray
            Write-Host "$($description.Trim())" -ForegroundColor White
        }
        Write-Host ""
        Write-Host "  Options:" -ForegroundColor Cyan
        if ($savedCredential) {
            Write-CliMenuOption -Indent '    ' -Key '1)' -Label 'Save and connect'
            Write-CliMenuOption -Indent '    ' -Key '2)' -Label 'Save only'
        } else {
            Write-CliMenuOption -Indent '    ' -Key '1)' -Label 'Enter password, save and connect'
            Write-CliMenuOption -Indent '    ' -Key '2)' -Label 'Enter password and save only'
        }
        Write-CliMenuOption -Indent '    ' -Key '3)' -Label 'Edit Name'
        Write-CliMenuOption -Indent '    ' -Key '4)' -Label 'Edit Path'
        Write-CliMenuOption -Indent '    ' -Key '5)' -Label 'Edit Drive Letter'
        Write-CliMenuOption -Indent '    ' -Key '6)' -Label 'Edit Username'
        Write-CliMenuOption -Indent '    ' -Key '7)' -Label 'Edit Description'
        Write-CliMenuOption -Indent '    ' -Key 'C)' -Label 'Cancel'
        Write-Host ""
        Write-Host "  Choose (1-7, C) [1]: " -ForegroundColor Cyan -NoNewline
        $choice = Read-CliPrompt

        if ($choice -eq "" -or $choice -eq "1" -or $choice -eq "2") {
            $connectAfterSave = $choice -ne '2'
            $preCheckConfig = Get-CachedConfig -Force
            $conflict = $preCheckConfig.Shares | Where-Object { $_.DriveLetter -eq $driveLetter } | Select-Object -First 1
            if ($conflict) {
                Write-Host "  [!] Drive ${driveLetter}: is now assigned to '$($conflict.Name)'. Edit the drive letter." -ForegroundColor Yellow
                continue
            }
            $pathConflict = $preCheckConfig.Shares | Where-Object { $_.SharePath -eq $sharePath } | Select-Object -First 1
            if ($pathConflict) {
                Write-Host "  [!] This path is already configured as '$($pathConflict.Name)'. Edit the path." -ForegroundColor Yellow
                continue
            }
            $username = $username.Trim()
            $credentialsReady = $false
            try { $credentialsReady = Confirm-ShareCredential -Username $username -ReturnToReview }
            catch [System.OperationCanceledException] { $credentialsReady = $false }
            if (-not $credentialsReady) {
                Write-Host '  No share was saved. Your entries are still here for review.' -ForegroundColor Yellow
                continue
            }
            $credential = Get-CredentialForShare -Username $username
            if (-not $credential) {
                Write-Host '  Saved credentials could not be loaded. Your share entries are unchanged.' -ForegroundColor Yellow
                continue
            }
            break
        } elseif ($choice -eq "3") {
            $name = ""
            Clear-Host
            Write-Host ""
            Write-Host "  ======[ EDIT NAME ]======" -ForegroundColor Cyan
            Write-Host ""
        } elseif ($choice -eq "4") {
            $sharePath = ""
            Clear-Host
            Write-Host ""
            Write-Host "  ======[ EDIT PATH ]======" -ForegroundColor Cyan
            Write-Host ""
        } elseif ($choice -eq "5") {
            $driveLetter = ""
            Clear-Host
            Write-Host ""
            Write-Host "  ======[ EDIT DRIVE LETTER ]======" -ForegroundColor Cyan
            Write-Host ""
        } elseif ($choice -eq "6") {
            $username = ""
            Clear-Host
            Write-Host ""
            Write-Host "  ======[ EDIT USERNAME ]======" -ForegroundColor Cyan
            Write-Host ""
        } elseif ($choice -eq "7") {
            $description = ""
            Clear-Host
            Write-Host ""
            Write-Host "  ======[ EDIT DESCRIPTION ]======" -ForegroundColor Cyan
            Write-Host ""
        } elseif ($choice -match '^[Cc]$') {
            Write-Host ""
            Write-Host "  [!] Add share canceled" -ForegroundColor Yellow
            return
        } else {
            Write-Host "  Invalid choice" -ForegroundColor Red
            Start-Sleep -Seconds 1
            Clear-Host
            Write-Host ""
            Write-Host "  ======[ ADD NEW SHARE ]======" -ForegroundColor Cyan
            Write-Host ""
        }
    } while ($true)
    
    Write-Host ""
    
    # Clean description (remove marker if it was optional and empty)
    if ($description.Trim().Length -eq 0) { $description = "" }
    
    # Add the share
    $result = Add-ShareConfiguration -Name $name -SharePath $sharePath -DriveLetter $driveLetter -Username $username -Description $description
    
    if (-not $result) {
        Write-Host '  [X] Failed to save share.' -ForegroundColor Red
        return
    }

    Write-Host "  [OK] Share '$name' saved as ${driveLetter}:." -ForegroundColor Green
    if (-not $connectAfterSave) { return }

    Write-Host "  Connecting ${driveLetter}: to $sharePath..." -ForegroundColor Cyan
    $connection = Connect-NetworkShare -SharePath $sharePath -DriveLetter $driveLetter -Credential $credential -ReturnStatus -Silent
    if (-not $connection -or -not $connection.Success) {
        $reason = if ($connection -and $connection.ErrorMessage) { $connection.ErrorMessage } else { 'Check the network path and credentials.' }
        Write-Host "  [!] Share saved, but connection failed: $reason" -ForegroundColor Yellow
        return
    }
    if (-not $connection.Verified) {
        Write-Host '  [!] Mapping command succeeded, but the drive target could not be verified. Check Status before using it.' -ForegroundColor Yellow
        return
    }
    Write-Host "  [OK] Drive ${driveLetter}: connected and verified." -ForegroundColor Green
    $config = Get-CachedConfig -Force
    $savedShare = $config.Shares | Where-Object { $_.Id -eq $result.Id } | Select-Object -First 1
    if ($savedShare) {
        $savedShare.LastConnected = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Save-AllShares -Config $config | Out-Null
    }
}

function Remove-ShareCli {
    param([array]$Shares, [switch]$Direct)
    Clear-Host
    Write-Host ""
    Write-Host "  ======[ REMOVE SHARE ]======" -ForegroundColor Cyan
    Write-Host ""
    
    $shares = if ($PSBoundParameters.ContainsKey('Shares')) { @($Shares) } else { @(Get-ShareConfiguration) }
    if ($shares.Count -eq 0) {
        Write-Host "  No shares configured." -ForegroundColor Yellow
        return
    }
    
    # Show numbered list
    for ($i = 0; $i -lt $shares.Count; $i++) {
        Write-Host "  $($i + 1). " -NoNewline -ForegroundColor White
        Write-Host "$($shares[$i].Name)" -NoNewline
        Write-Host " [$($shares[$i].DriveLetter):]" -ForegroundColor DarkGray
    }
    
    Write-Host ""
    if ($Direct -and $shares.Count -eq 1) { $choice = '1' }
    else {
        Write-Host "  Select share to remove (or 0 to cancel): " -NoNewline -ForegroundColor White
        $choice = Read-CliPrompt
    }
    $num = 0
    if ([int]::TryParse($choice, [ref]$num) -and $num -gt 0 -and $num -le $shares.Count) {
        $share = $shares[$num - 1]
        
        Write-Host ""
        Write-Host "  Remove '$($share.Name)'? This cannot be undone." -ForegroundColor Yellow
        Write-Host "  Confirm (Y/N): " -NoNewline
        $confirm = Read-CliPrompt
        
        if ($confirm -match '^[Yy]$') {
            # Disconnect if connected
            if (Test-ShareConnection -DriveLetter $share.DriveLetter) {
                Write-Host "  Disconnecting..." -ForegroundColor Yellow
                Disconnect-NetworkShare -DriveLetter $share.DriveLetter
            }
            
            if (Remove-ShareConfiguration -ShareId $share.Id) {
                Write-Host ""
                Write-Host "  [OK] Share removed!" -ForegroundColor Green
            } else {
                Write-Host ""
                Write-Host "  [X] Failed to remove" -ForegroundColor Red
            }
        } else {
            Write-Host ""
            Write-Host "  Cancelled" -ForegroundColor Gray
        }
    } else {
        Write-Host "  Cancelled" -ForegroundColor Gray
    }
}

function Connect-AllSharesCli {
    Clear-Host
    Write-Host ""
    Write-Host "  ======[ CONNECT ALL ]======" -ForegroundColor Cyan
    Write-Host ""
    
    # Force reload to ensure we have the latest shares (especially important after adding new shares)
    $config = Get-CachedConfig -Force
    $shares = @($config.Shares | Where-Object { $_.Enabled })
    if ($shares.Count -eq 0) {
        Write-Host "  No enabled shares configured." -ForegroundColor Yellow
        return
    }
    
    $success = 0
    $failed = 0
    $skipped = 0
    $netUseTimeout = Get-PreferenceValue -Name "NetUseTimeoutSeconds" -Default 15 -AsInteger
    if ($netUseTimeout -lt 5) { $netUseTimeout = 5 }
    if ($netUseTimeout -gt 120) { $netUseTimeout = 120 }
    $index = 0
    
    foreach ($share in $shares) {
        $index++
        $shareName = if ($share.Name) { $share.Name } else { "Unknown" }
        if (Test-ShareConnection -DriveLetter $share.DriveLetter) {
            Write-Host "  [ ] " -NoNewline -ForegroundColor DarkGray
            Write-Host "($index/$($shares.Count)) $shareName" -NoNewline -ForegroundColor Gray
            Write-Host " (already connected)" -ForegroundColor DarkGray
            $skipped++
            continue
        }
        
        Write-Host "  [*] " -NoNewline -ForegroundColor Cyan
        Write-Host "($index/$($shares.Count)) $shareName" -NoNewline
        Write-Host " -> $($share.DriveLetter): " -NoNewline -ForegroundColor DarkGray
        Write-Host "(timeout ${netUseTimeout}s)... " -NoNewline -ForegroundColor DarkGray
        
        $cred = Get-CredentialForShare -Username $share.Username
        if (-not $cred) {
            Write-Host "" # New line
            Write-Host "  [!] No saved credentials for $($share.Username)" -ForegroundColor Yellow
            $password = Read-Password "  Enter password: "
            if ($password.Length -eq 0) {
                Write-Host "  [X] Skipped (no password)" -ForegroundColor Red
                $failed++
                continue
            }
            $cred = New-Object System.Management.Automation.PSCredential($share.Username, $password)
            Write-Host "  [*] Connecting $shareName... " -NoNewline -ForegroundColor Cyan
        }
        
        try {
            $result = Connect-NetworkShare -SharePath $share.SharePath -DriveLetter $share.DriveLetter -Credential $cred -ReturnStatus -Silent
            if ($result.Success -or (Test-ShareConnection -DriveLetter $share.DriveLetter)) {
                Write-Host "[OK]" -ForegroundColor Green
                $success++
                
                # Offer to save credentials if they weren't saved
                if (-not (Get-CredentialForShare -Username $share.Username)) {
                    Write-Host "  Save credentials for $($share.Username)? (Y/N) [Y]: " -NoNewline
                    $save = Read-CliPrompt
                    if ($save -eq "" -or $save -match '^[Yy]$') {
                        Save-Credential -Credential $cred
                    }
                }
                
                # Update last connected
                $config = Get-CachedConfig
                $shareObj = $config.Shares | Where-Object { $_.Id -eq $share.Id }
                if ($shareObj) {
                    $shareObj.LastConnected = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
                    Save-AllShares -Config $config | Out-Null
                }
            } else {
                Write-Host "[X]" -ForegroundColor Red
                $errorText = if ($result.ErrorMessage) { $result.ErrorMessage } else { "connection did not verify" }
                Write-Host "      $errorText" -ForegroundColor DarkGray
                $failed++
            }
        }
        catch {
            Write-Host "[X]" -ForegroundColor Red
            Write-Host "      $_" -ForegroundColor DarkGray
            $failed++
        }
    }
    
    Write-Host ""
    Write-Host "  ------------------------------------------" -ForegroundColor DarkGray
    Write-Host "  Results: " -NoNewline
    Write-Host "$success connected" -NoNewline -ForegroundColor Green
    if ($failed -gt 0) {
        Write-Host ", " -NoNewline
        Write-Host "$failed failed" -NoNewline -ForegroundColor Red
    }
    if ($skipped -gt 0) {
        Write-Host ", " -NoNewline
        Write-Host "$skipped already connected" -NoNewline -ForegroundColor DarkGray
    }
    Write-Host ""
    Write-Host "  ------------------------------------------" -ForegroundColor DarkGray
    Write-Host ""
    
    Write-ActionLog -Message "Connect All completed: $success connected, $failed failed, $skipped skipped" -Level INFO -Category 'Mapping'
    
    Write-Host "  Press any key to continue..." -ForegroundColor DarkGray
    Wait-CliKey
}

function Reset-AllSharesCli {
    <#
    .SYNOPSIS
        Disconnects and reconnects all enabled shares (forces refresh)
    #>
    Clear-Host
    Write-Host ""
    Write-Host "  ======[ RECONNECT ALL SHARES ]======" -ForegroundColor Cyan
    Write-Host ""
    
    # Force reload to ensure we have the latest shares
    $config = Get-CachedConfig -Force
    $shares = @($config.Shares | Where-Object { $_.Enabled })
    if ($shares.Count -eq 0) {
        Write-Host "  No enabled shares configured." -ForegroundColor Yellow
        Write-Host ""
        Write-Host "  Press any key..." -ForegroundColor DarkGray
        Wait-CliKey
        return
    }
    
        Write-Host "  This will disconnect and reconnect " -NoNewline -ForegroundColor Yellow
    Write-Host "$($shares.Count)" -NoNewline -ForegroundColor White
    Write-Host " share(s)." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  Continue? (Y/N) [Y]: " -NoNewline
    $confirm = Read-CliPrompt
    
    if ($confirm -ne "" -and $confirm -notmatch '^[Yy]$') {
        Write-Host "  Cancelled" -ForegroundColor Gray
        return
    }
    
    Write-Host ""
    Write-Host "  Disconnecting..." -ForegroundColor Yellow
    $disconnected = 0
    foreach ($share in $shares) {
        if (Test-ShareConnection -DriveLetter $share.DriveLetter) {
            Disconnect-NetworkShare -DriveLetter $share.DriveLetter -Silent
            $disconnected++
        }
    }
    
    Write-Host "  Disconnected $disconnected share(s)" -ForegroundColor DarkGray
    Write-Host ""
        Write-Host "  Reconnecting shares..." -ForegroundColor Green
    
    $success = 0
    $failed = 0
    
    foreach ($share in $shares) {
        Write-Host "  [*] " -NoNewline -ForegroundColor Cyan
        Write-Host "$($share.Name)" -NoNewline
        Write-Host "... " -NoNewline -ForegroundColor DarkGray
        
        $cred = Get-CredentialForShare -Username $share.Username
        if (-not $cred) {
            Write-Host "" # New line
            Write-Host "  [!] No saved credentials for $($share.Username)" -ForegroundColor Yellow
            $password = Read-Password "  Enter password: "
            if ($password.Length -eq 0) {
                Write-Host "  [X] Skipped (no password)" -ForegroundColor Red
                $failed++
                continue
            }
            $cred = New-Object System.Management.Automation.PSCredential($share.Username, $password)
            Write-Host "  [*] Connecting $($share.Name)... " -NoNewline -ForegroundColor Cyan
        }
        
        try {
            Connect-NetworkShare -SharePath $share.SharePath -DriveLetter $share.DriveLetter -Credential $cred -Silent
            if (Test-ShareConnection -DriveLetter $share.DriveLetter) {
                Write-Host "[OK]" -ForegroundColor Green
                $success++
                
                # Offer to save credentials if they weren't saved
                if (-not (Get-CredentialForShare -Username $share.Username)) {
                    Write-Host "  Save credentials for $($share.Username)? (Y/N) [Y]: " -NoNewline
                    $save = Read-CliPrompt
                    if ($save -eq "" -or $save -match '^[Yy]$') {
                        Save-Credential -Credential $cred
                    }
                }
                
                # Update last connected
                $config = Get-CachedConfig
                $shareObj = $config.Shares | Where-Object { $_.Id -eq $share.Id }
                if ($shareObj) {
                    $shareObj.LastConnected = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
                    Save-AllShares -Config $config | Out-Null
                }
            } else {
                Write-Host "[X]" -ForegroundColor Red
                $failed++
            }
        }
        catch {
            Write-Host "[X]" -ForegroundColor Red
            $failed++
        }
    }
    
    Write-Host ""
    Write-Host "  ------------------------------------------" -ForegroundColor DarkGray
    Write-Host "  Results: " -NoNewline
    Write-Host "$success reconnected" -NoNewline -ForegroundColor Green
    if ($failed -gt 0) {
        Write-Host ", " -NoNewline
        Write-Host "$failed failed" -NoNewline -ForegroundColor Red
    }
    Write-Host ""
    Write-Host "  ------------------------------------------" -ForegroundColor DarkGray
    Write-Host ""
    Write-Host "  Press any key to continue..." -ForegroundColor DarkGray
    Wait-CliKey
}

function Disconnect-AllSharesCli {
    Clear-Host
    Write-Host ""
    Write-Host "  ======[ DISCONNECT ALL ]======" -ForegroundColor Cyan
    Write-Host ""
    
    # Force reload to ensure we have the latest shares
    $config = Get-CachedConfig -Force
    $shares = if ($config -and $config.Shares) { $config.Shares } else { @() }
    
    $targets = @($shares | Where-Object { $_.DriveLetter })
    
    if ($targets.Count -eq 0) {
        Write-Host "  No shares with drive letters are configured." -ForegroundColor Yellow
        return
    }
    
    Write-Host "  This will attempt to disconnect " -NoNewline -ForegroundColor Yellow
    Write-Host "$($targets.Count)" -NoNewline -ForegroundColor White
    Write-Host " configured share(s)." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  Are you sure? (Y/N) [N]: " -NoNewline
    $confirm = Read-CliPrompt
    
    if ($confirm -notmatch '^[Yy]$') {
        Write-Host "  Cancelled" -ForegroundColor Gray
        return
    }
    
    Write-Host ""
    $disconnected = 0
    $notMapped = 0
    $failed = 0
    foreach ($share in $targets) {
        Write-Host "  [*] " -NoNewline -ForegroundColor Yellow
        Write-Host "$($share.Name)" -NoNewline
        Write-Host "... " -NoNewline -ForegroundColor DarkGray
        $result = Disconnect-NetworkShare -DriveLetter $share.DriveLetter -Silent -ReturnStatus
        if ($result.Success) {
            Write-Host "[OK]" -ForegroundColor Green
            $disconnected++
        } elseif ($result.ErrorType -eq "NotMapped") {
            Write-Host "[ ]" -ForegroundColor DarkGray
            Write-Host "      Not mapped" -ForegroundColor DarkGray
            $notMapped++
        } else {
            Write-Host "[X]" -ForegroundColor Red
            if ($result.ErrorMessage) {
                Write-Host "      $($result.ErrorMessage)" -ForegroundColor DarkGray
            }
            $failed++
        }
    }
    
    Write-Host ""
    Write-Host "  ------------------------------------------" -ForegroundColor DarkGray
    Write-Host "  Disconnected " -NoNewline
    Write-Host "$disconnected" -NoNewline -ForegroundColor Yellow
    Write-Host " share(s)" -ForegroundColor Gray
    if ($notMapped -gt 0) {
        Write-Host "  Not mapped " -NoNewline
        Write-Host "$notMapped" -NoNewline -ForegroundColor DarkGray
        Write-Host " share(s)" -ForegroundColor Gray
    }
    if ($failed -gt 0) {
        Write-Host "  Failed " -NoNewline
        Write-Host "$failed" -NoNewline -ForegroundColor Red
        Write-Host " share(s)" -ForegroundColor Gray
    }
    Write-Host "  ------------------------------------------" -ForegroundColor DarkGray
    Write-Host ""
    
    Write-ActionLog -Message "Disconnect All completed: $disconnected disconnected, $notMapped not mapped, $failed failed" -Level INFO -Category 'Mapping'
    
    Write-Host "  Press any key to continue..." -ForegroundColor DarkGray
    Wait-CliKey
}

function Show-ShareStatusCli {
    Clear-Host
    Write-Host ""
    Write-Host "  ======[ STATUS ]======" -ForegroundColor Cyan
    
    $shares = @(Get-ShareConfiguration)
    if ($shares.Count -eq 0) {
        Write-Host "  No shares configured." -ForegroundColor Yellow
        return
    }
    
    Write-Host ""
    $connectedCount = 0
    $enabledCount = @($shares | Where-Object { $_.Enabled }).Count
    foreach ($share in $shares) {
        $status = Get-DetailedShareStatus -ShareId $share.Id
        
        $icon = if ($status.IsConnected) { "[*]" } else { "[ ]" }
        $iconColor = if (-not $share.Enabled) { 'DarkGray' } elseif ($status.IsConnected) { 'Green' } else { 'Yellow' }
        
        if ($status.IsConnected -and $share.Enabled) { $connectedCount++ }
        
        Write-Host "  $icon " -NoNewline -ForegroundColor $iconColor
        Write-Host "$($share.Name) " -ForegroundColor $(if ($share.Enabled) { 'White' } else { 'DarkGray' }) -NoNewline
        Write-Host "[$($share.DriveLetter):]" -ForegroundColor DarkGray
        
        $statusLine = @()
        if (-not $share.Enabled) { $statusLine += '[ ] Disabled' }
        if ($status.IsConnected) { $statusLine += "[OK] Connected" } else { $statusLine += "[X] Disconnected" }
        if (-not $status.HostOnline) { $statusLine += "[X] Host Offline" }
        if (-not $status.HasCredentials) { $statusLine += "[!] No Creds" }
        if ($status.Issue -ne "None") { $statusLine += "[!] $($status.Issue)" }
        
        if ($statusLine.Count -gt 0) {
            Write-Host "      $($statusLine -join ' | ')" -ForegroundColor $(if ($status.IsConnected) { "DarkGray" } else { "Yellow" })
        }
        Write-Host "      $($share.SharePath)" -ForegroundColor DarkGray
    }
    
    Write-Host ""
    Write-Host "  " -NoNewline
    Write-Host "-" -NoNewline -ForegroundColor DarkGray
    for ($i = 0; $i -lt 40; $i++) { Write-Host "-" -NoNewline -ForegroundColor DarkGray }
    Write-Host ""
    Write-Host "  Summary: " -NoNewline -ForegroundColor Gray
    Write-Host "$connectedCount/$enabledCount" -NoNewline -ForegroundColor $(if ($enabledCount -gt 0 -and $connectedCount -eq $enabledCount) { "Green" } elseif ($connectedCount -eq 0) { "Red" } else { "Yellow" })
    Write-Host " enabled shares connected" -ForegroundColor Gray
}

function Import-ExportConfigCli {
    Clear-Host
    Write-Host ""
    Write-Host "  ======[ BACKUP & RESTORE ]======" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  1. " -NoNewline -ForegroundColor Yellow
    Write-Host "Export Configuration" -ForegroundColor Gray -NoNewline
    Write-Host " (Create backup)" -ForegroundColor DarkGray
    Write-Host "  2. " -NoNewline -ForegroundColor Yellow
    Write-Host "Import & Replace" -ForegroundColor Gray -NoNewline
    Write-Host " (Overwrite current)" -ForegroundColor DarkGray
    Write-Host "  3. " -NoNewline -ForegroundColor Yellow
    Write-Host "Import & Merge" -ForegroundColor Gray -NoNewline
    Write-Host " (Add to current)" -ForegroundColor DarkGray
    Write-Host "  4. " -NoNewline -ForegroundColor Yellow
    Write-Host "Back to Main Menu" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  Enter choice: " -NoNewline -ForegroundColor Cyan
    $choice = Read-CliPrompt
    
    Write-Host ""
    
    switch ($choice) {
        "1" {
            Write-Host "  +- EXPORT CONFIGURATION -----------------+" -ForegroundColor Cyan
            Write-Host ""
            
            $defaultPath = Join-Path $env:USERPROFILE "Desktop\ShareManager_Backup_$(Get-Date -Format 'yyyyMMdd_HHmmss').json"
            Write-Host "  Default location:" -ForegroundColor DarkGray
            Write-Host "  $defaultPath" -ForegroundColor Gray
            Write-Host ""
            Write-Host "  Enter path (or press Enter for default): " -NoNewline
            $exportPath = Read-CliPrompt
            if ([string]::IsNullOrWhiteSpace($exportPath)) {
                $exportPath = $defaultPath
            }
            
            Write-Host ""
            Write-Host "  Exporting..." -ForegroundColor Cyan
            
            if (Export-ShareConfiguration -ExportPath $exportPath) {
                Write-Host ""
                Write-Host "  [OK] Configuration exported successfully!" -ForegroundColor Green
                Write-Host "  Location: " -NoNewline -ForegroundColor DarkGray
                Write-Host "$exportPath" -ForegroundColor White
            } else {
                Write-Host ""
                Write-Host "  [X] Export failed. Check log for details." -ForegroundColor Red
            }
            Write-Host ""
            Write-Host "  Press any key..." -ForegroundColor DarkGray
            Wait-CliKey
        }
        "2" {
            Write-Host "  +- IMPORT & REPLACE ---------------------+" -ForegroundColor Yellow
            Write-Host ""
            Write-Host "  [!] WARNING: This will DELETE all current shares" -ForegroundColor Yellow
            Write-Host "            and replace with the imported config." -ForegroundColor Yellow
            Write-Host ""
            Write-Host "  Enter backup file path: " -NoNewline
            $importPath = Read-CliPrompt
            
            if (-not [string]::IsNullOrWhiteSpace($importPath)) {
                if (-not (Test-Path $importPath)) {
                    Write-Host ""
                    Write-Host "  [X] File not found: $importPath" -ForegroundColor Red
                    return
                }
                
                Write-Host ""
                Write-Host "  Type 'REPLACE' to confirm: " -NoNewline
                $confirm = Read-CliPrompt
                
                if ($confirm -eq "REPLACE") {
                    Write-Host ""
                    Write-Host "  Importing..." -ForegroundColor Cyan
                    
                    $result = Import-ShareConfiguration -ImportPath $importPath -Merge $false
                    
                    if ($result.Success) {
                        Write-Host ""
                        Write-Host "  [OK] Configuration replaced successfully!" -ForegroundColor Green
                        Write-Host "  Imported: " -NoNewline -ForegroundColor DarkGray
                        Write-Host "$($result.Added)" -NoNewline -ForegroundColor White
                        Write-Host " share(s)" -ForegroundColor DarkGray
                    } else {
                        Write-Host ""
                        Write-Host "  [X] Import failed" -ForegroundColor Red
                    }
                } else {
                    Write-Host ""
                    Write-Host "  Cancelled" -ForegroundColor Gray
                }
                Write-Host ""
                Write-Host "  Press any key..." -ForegroundColor DarkGray
                Wait-CliKey
            }
        }
        "3" {
            Write-Host "  +- IMPORT & MERGE -----------------------+" -ForegroundColor Cyan
            Write-Host ""
            Write-Host "  This will add shares from the backup file" -ForegroundColor Gray
            Write-Host "  to your current configuration." -ForegroundColor Gray
            Write-Host "  (Duplicates will be automatically skipped)" -ForegroundColor DarkGray
            Write-Host ""
            Write-Host "  Enter backup file path: " -NoNewline
            $importPath = Read-CliPrompt
            
            if (-not [string]::IsNullOrWhiteSpace($importPath)) {
                if (-not (Test-Path $importPath)) {
                    Write-Host ""
                    Write-Host "  [X] File not found: $importPath" -ForegroundColor Red
                    return
                }
                
                Write-Host ""
                Write-Host "  Merging..." -ForegroundColor Cyan
                
                $result = Import-ShareConfiguration -ImportPath $importPath -Merge $true
                
                if ($result.Success) {
                    Write-Host ""
                    Write-Host "  [OK] Configuration merged successfully!" -ForegroundColor Green
                    Write-Host "  Added: " -NoNewline -ForegroundColor DarkGray
                    Write-Host "$($result.Added)" -NoNewline -ForegroundColor White
                    Write-Host " new share(s)" -ForegroundColor DarkGray
                    if ($result.Skipped -gt 0) {
                        Write-Host "  Updated: " -NoNewline -ForegroundColor DarkGray
                        Write-Host "$($result.Skipped)" -NoNewline -ForegroundColor Cyan
                        Write-Host " existing share(s)" -ForegroundColor DarkGray
                    }
                } else {
                    Write-Host ""
                    Write-Host "  [X] Merge failed" -ForegroundColor Red
                }
                Write-Host ""
                Write-Host "  Press any key..." -ForegroundColor DarkGray
                Wait-CliKey
            }
        }
    }
}
function Show-CLI-Menu {
    Clear-Host
    
    # Show quick status summary
    $shares = @(Get-ShareConfiguration)
    $total = $shares.Count
    
    # Count connected shares properly
    $connected = 0
    $disconnected = 0
    $enabledCount = @($shares | Where-Object { $_.Enabled }).Count
    foreach ($share in @($shares | Where-Object { $_.Enabled })) {
        if (Test-ShareConnection -DriveLetter $share.DriveLetter) {
            $connected++
        } else {
            $disconnected++
        }
    }
    
    Write-Host ''
    Write-Host "  SHARE MANAGER v$version" -NoNewline -ForegroundColor Cyan
    Write-Host "   by $author" -ForegroundColor DarkGray
    Write-Host "  Status: " -NoNewline -ForegroundColor Gray
    
    if ($total -eq 0) {
        Write-Host "No shares configured" -ForegroundColor Yellow
    } elseif ($enabledCount -eq 0) {
        Write-Host "No enabled shares ($total disabled)" -ForegroundColor Yellow
    } else {
        Write-Host "$connected/$enabledCount" -NoNewline -ForegroundColor $(if ($enabledCount -gt 0 -and $connected -eq $enabledCount) { "Green" } elseif ($connected -eq 0) { "Red" } else { "Yellow" })
        Write-Host " connected (enabled shares)" -NoNewline -ForegroundColor Gray
        $disabledCount = $total - $enabledCount
        if ($disabledCount -gt 0) { Write-Host " ($disabledCount disabled)" -ForegroundColor DarkGray }
        else { Write-Host '' }
    }
    Write-Host ''
    Write-Host '  SHARES' -ForegroundColor Cyan
    Write-Host '  1' -NoNewline -ForegroundColor Yellow
    Write-Host ' Add share      ' -NoNewline -ForegroundColor Gray
    Write-Host '2' -NoNewline -ForegroundColor Yellow
    Write-Host ' Manage shares      ' -NoNewline -ForegroundColor Gray
    Write-Host '3' -NoNewline -ForegroundColor Yellow
    Write-Host ' Status' -ForegroundColor Gray

    if ($total -eq 0) {
        Write-Host '  Try adding a network share to get started!' -ForegroundColor Yellow
    } else {
        Write-Host ''
        Write-Host '  CONNECTIONS' -ForegroundColor Cyan
        if ($disconnected -gt 0) {
            Write-Host '  C' -NoNewline -ForegroundColor Yellow
            Write-Host " Connect all ($disconnected remaining)" -ForegroundColor Gray
        }
        if ($enabledCount -gt 0) {
            Write-Host '  D' -NoNewline -ForegroundColor Yellow
            Write-Host ' Disconnect all     ' -NoNewline -ForegroundColor Gray
            Write-Host 'N' -NoNewline -ForegroundColor Yellow
            Write-Host ' Reconnect all' -ForegroundColor Gray
        } else {
            Write-Host '  D' -NoNewline -ForegroundColor Yellow
            Write-Host ' Disconnect all' -ForegroundColor Gray
        }
    }

    Write-Host ''
    Write-Host '  TOOLS & SETTINGS' -ForegroundColor Cyan
    Write-Host '  P' -NoNewline -ForegroundColor Yellow
    Write-Host ' Preferences     ' -NoNewline -ForegroundColor Gray
    Write-Host 'K' -NoNewline -ForegroundColor Yellow
    Write-Host ' Credentials       ' -NoNewline -ForegroundColor Gray
    Write-Host 'B' -NoNewline -ForegroundColor Yellow
    Write-Host ' Backup/restore' -ForegroundColor Gray
    Write-Host '  L' -NoNewline -ForegroundColor Yellow
    Write-Host ' Logs            ' -NoNewline -ForegroundColor Gray
    Write-Host 'U' -NoNewline -ForegroundColor Yellow
    Write-Host ' Updates           ' -NoNewline -ForegroundColor Gray
    Write-Host 'H' -NoNewline -ForegroundColor Yellow
    Write-Host ' Help' -ForegroundColor Gray
    Write-Host '  G' -NoNewline -ForegroundColor Yellow
    Write-Host ' GUI mode        ' -NoNewline -ForegroundColor Gray
    Write-Host 'O' -NoNewline -ForegroundColor Yellow
    Write-Host ' Open docs         ' -NoNewline -ForegroundColor Gray
    Write-Host 'Q' -NoNewline -ForegroundColor Yellow
    Write-Host ' Quit' -ForegroundColor Gray
}

function Read-CliMenuKey {
    <# .SYNOPSIS
        Reads one menu choice. In a console a single key press is enough (Esc returns 'B'); with
        redirected input a line is read instead. Returns the choice in upper case.
    #>
    param([string]$Prompt = 'Choice (Esc goes back)')
    if (Test-CliInteractiveInput) {
        Write-Host "  ${Prompt}: " -NoNewline -ForegroundColor Cyan
        $key = Read-CliKey
        if ($key.VirtualKeyCode -eq 27) { Write-Host ''; return 'B' }
        if ($key.VirtualKeyCode -eq 13) { Write-Host ''; return '' }
        $text = [string]$key.Character
        Write-Host $text
        return $text.Trim().ToUpperInvariant()
    }
    try { $line = Read-CliPrompt "  $Prompt" } catch [System.OperationCanceledException] { return 'B' }
    if ($null -eq $line) { return 'B' }
    return $line.Trim().ToUpperInvariant()
}

function Wait-CliKeyPress {
    param([string]$Message = 'Press any key to continue...')
    Write-Host ''
    Write-Host "  $Message" -ForegroundColor DarkGray
    if (Test-CliInteractiveInput) { $null = Read-CliKey }
}

function Write-CliToggleOption {
    param([string]$Key, [string]$Label, [bool]$Value, [string]$Note = '')
    Write-Host "  $Key" -NoNewline -ForegroundColor Yellow
    Write-Host (" {0,-28}" -f $Label) -NoNewline -ForegroundColor Gray
    if ($Value) { Write-Host 'On ' -NoNewline -ForegroundColor Green }
    else { Write-Host 'Off' -NoNewline -ForegroundColor DarkGray }
    if ($Note) { Write-Host "  $Note" -ForegroundColor DarkGray } else { Write-Host '' }
}

function Write-CliValueOption {
    param([string]$Key, [string]$Label, [string]$Value, [string]$Note = '')
    Write-Host "  $Key" -NoNewline -ForegroundColor Yellow
    Write-Host (" {0,-28}" -f $Label) -NoNewline -ForegroundColor Gray
    Write-Host $Value -NoNewline -ForegroundColor White
    if ($Note) { Write-Host "  $Note" -ForegroundColor DarkGray } else { Write-Host '' }
}

function Read-CliNumber {
    <# .SYNOPSIS
        Asks for a whole number in a range. Enter keeps the current value; Esc cancels ($null).
    #>
    param([string]$Prompt, [int]$Minimum, [int]$Maximum, [int]$Current)
    while ($true) {
        try { $text = Read-CliPrompt "  $Prompt ($Minimum-$Maximum, Enter keeps $Current)" }
        catch [System.OperationCanceledException] { return $null }
        if ([string]::IsNullOrWhiteSpace($text)) { return $Current }
        $parsed = 0
        if ([int]::TryParse($text.Trim(), [ref]$parsed) -and $parsed -ge $Minimum -and $parsed -le $Maximum) { return $parsed }
        Write-Host "  Enter a number between $Minimum and $Maximum." -ForegroundColor Yellow
    }
}

function Set-CliPersistentMapping {
    param([bool]$Enabled)
    $previous = Get-PreferenceValue -Name 'PersistentMapping' -Default $false -AsBoolean
    [void](Set-PreferenceValue -Name 'PersistentMapping' -Value $Enabled)
    if ($Enabled -and -not $previous) {
        Install-LogonScript
        return 'Shares will reconnect at the next logon.'
    }
    if (-not $Enabled -and $previous) {
        Remove-LogonScript
        return 'Shares will no longer reconnect at logon.'
    }
    return ''
}

function Set-CliPreferences {
    $message = ''
    while ($true) {
        $persistent = Get-PreferenceValue -Name 'PersistentMapping' -Default $false -AsBoolean
        $keepConnected = Get-PreferenceValue -Name 'KeepConnected' -Default $false -AsBoolean
        $unmapOld = Get-PreferenceValue -Name 'UnmapOldMapping' -Default $false -AsBoolean
        $syncLabel = Get-PreferenceValue -Name 'SyncShareNameToDriveLabel' -Default $true -AsBoolean
        $uncTimeout = Get-PreferenceValue -Name 'UncProbeTimeoutSeconds' -Default 3 -AsInteger
        $netUseTimeout = Get-PreferenceValue -Name 'NetUseTimeoutSeconds' -Default 15 -AsInteger
        $mode = [string](Get-PreferenceValue -Name 'PreferredMode' -Default 'Prompt')
        if (-not $mode) { $mode = 'Prompt' }
        $modeText = if ($mode -eq 'Prompt') { 'Ask each time' } else { $mode }
        $shortcutStatus = Get-DesktopShortcutStatus
        $shortcutView = Get-DesktopShortcutView -Status $shortcutStatus
        # The state as the value, what key 8 does as the note.
        $shortcutState = switch ([string]$shortcutStatus.State) {
            'Current' { @('Opens this copy', '(8 removes it)') }
            'Other' { @('Another copy', '(8 points it here)') }
            'Broken' { @('Broken', '(8 repairs it)') }
            'Unreadable' { @('Unreadable', '(8 replaces it)') }
            default { @('None', '(8 creates it)') }
        }
        # GUI style: Classic, Modern, or Modern with the Windows 11 style (PowerShell 7.5+).
        $theme = [string](Get-PreferenceValue -Name 'Theme' -Default 'Classic')
        $fluentStyle = Get-PreferenceValue -Name 'FluentStyle' -Default $true -AsBoolean
        $styles = @('Classic', 'Modern')
        if ((Get-WindowsBuildNumber) -ge (Get-FluentRequirement).WindowsBuild) { $styles += 'Windows 11' }
        $style = if ($theme -ne 'Modern') { 'Classic' } elseif ($fluentStyle -and $styles -contains 'Windows 11') { 'Windows 11' } else { 'Modern' }

        Clear-Host
        Write-Host ''
        Write-Host '  PREFERENCES' -ForegroundColor Cyan
        Write-Host '  -----------' -ForegroundColor DarkGray
        Write-Host '  CONNECTIONS' -ForegroundColor Cyan
        Write-CliToggleOption -Key '1' -Label 'Reconnect at logon' -Value $persistent
        Write-CliToggleOption -Key '2' -Label 'Keep drives connected' -Value $keepConnected -Note '(while the GUI is open)'
        Write-CliToggleOption -Key '3' -Label 'Unmap old letter on change' -Value $unmapOld
        Write-CliToggleOption -Key '4' -Label 'Use share name as label' -Value $syncLabel
        Write-Host ''
        Write-Host '  TIMEOUTS' -ForegroundColor Cyan
        Write-CliValueOption -Key '5' -Label 'Share check' -Value "$uncTimeout s"
        Write-CliValueOption -Key '6' -Label 'Connect' -Value "$netUseTimeout s"
        Write-Host ''
        Write-Host '  STARTUP' -ForegroundColor Cyan
        Write-CliValueOption -Key '7' -Label 'Start in' -Value $modeText -Note '(CLI, GUI or Ask each time)'
        Write-CliValueOption -Key '8' -Label 'Desktop shortcut' -Value $shortcutState[0] -Note $shortcutState[1]
        if ($shortcutStatus.State -in @('Other', 'Broken') -and $shortcutStatus.TargetScript) {
            # Under the value column, so the path reads as part of the setting.
            Write-Host ((' ' * 32) + $shortcutStatus.TargetScript) -ForegroundColor DarkGray
        }
        Write-Host ''
        Write-Host '  WINDOW' -ForegroundColor Cyan
        Write-CliValueOption -Key '9' -Label 'Style' -Value $style -Note "($($styles -join ', ' -replace ', ([^,]+)$', ' or $1'))"
        Write-Host ''
        Write-CliMenuOption -Key 'B' -Label 'Back'
        Write-Host ''
        if ($message) {
            Write-Host "  $message" -ForegroundColor $(if ($message -match 'could not|failed') { 'Red' } else { 'Green' })
            Write-Host ''
            $message = ''
        }

        $choice = Read-CliMenuKey -Prompt 'Press a number to change (Esc goes back)'
        switch ($choice) {
            '1' { $message = Set-CliPersistentMapping -Enabled (-not $persistent); if (-not $message) { $message = 'Saved.' } }
            '2' {
                [void](Set-PreferenceValue -Name 'KeepConnected' -Value (-not $keepConnected))
                $message = if ($keepConnected) { 'Dropped drives are no longer reconnected.' } else { 'The GUI reconnects dropped drives every few minutes.' }
            }
            '3' { [void](Set-PreferenceValue -Name 'UnmapOldMapping' -Value (-not $unmapOld)); $message = 'Saved.' }
            '4' { [void](Set-PreferenceValue -Name 'SyncShareNameToDriveLabel' -Value (-not $syncLabel)); $message = 'Saved.' }
            '5' {
                $value = Read-CliNumber -Prompt 'Seconds to wait for a share to answer' -Minimum 1 -Maximum 30 -Current $uncTimeout
                if ($null -ne $value -and $value -ne $uncTimeout) { [void](Set-PreferenceValue -Name 'UncProbeTimeoutSeconds' -Value $value); $message = 'Saved.' }
            }
            '6' {
                $value = Read-CliNumber -Prompt 'Seconds to wait for a connection' -Minimum 5 -Maximum 120 -Current $netUseTimeout
                if ($null -ne $value -and $value -ne $netUseTimeout) { [void](Set-PreferenceValue -Name 'NetUseTimeoutSeconds' -Value $value); $message = 'Saved.' }
            }
            '7' {
                $modes = @('CLI', 'GUI', 'Prompt')
                $next = $modes[([array]::IndexOf($modes, $mode) + 1) % $modes.Count]
                [void](Set-PreferenceValue -Name 'PreferredMode' -Value $next)
                $message = "Share Manager now starts in: $(if ($next -eq 'Prompt') { 'Ask each time' } else { $next })"
            }
            '8' { $message = Invoke-DesktopShortcutAction -Action $shortcutView.Action }
            '9' {
                $next = $styles[([array]::IndexOf($styles, $style) + 1) % $styles.Count]
                [void](Set-PreferenceValue -Name 'Theme' -Value $(if ($next -eq 'Classic') { 'Classic' } else { 'Modern' }))
                if ($next -ne 'Classic') {
                    $wantFluent = $next -eq 'Windows 11'
                    [void](Set-PreferenceValue -Name 'FluentStyle' -Value $wantFluent)
                    # As in the GUI: turning the Windows 11 style on offers PowerShell 7 again when it is missing.
                    if ($wantFluent -and -not $fluentStyle) { [void](Set-PreferenceValue -Name 'PowerShell7Prompt' -Value 'Ask') }
                }
                $message = "The GUI opens in the $next style next time."
            }
            'B' { return }
            'Q' { return }
            '' { }
            default { $message = '' }
        }
    }
}

function Update-CliCredentialsMenu {
    $message = ''
    $messageColor = 'Green'
    while ($true) {
        $creds = @(Get-AllCredentials | Sort-Object Username)
        $allShares = @(Get-ShareConfiguration)
        Clear-Host
        Write-Host ''
        Write-Host '  CREDENTIALS' -ForegroundColor Cyan
        Write-Host '  -----------' -ForegroundColor DarkGray
        if ($creds.Count -eq 0) {
            Write-Host '  No saved credentials yet.' -ForegroundColor DarkGray
        } else {
            $index = 1
            foreach ($c in $creds) {
                $used = @($allShares | Where-Object { $_.Username -eq $c.Username }).Count
                Write-Host ("  {0,2}" -f $index) -NoNewline -ForegroundColor DarkGray
                Write-Host (" {0,-30}" -f $c.Username) -NoNewline -ForegroundColor White
                $usage = if ($used -eq 1) { 'used by 1 share' } elseif ($used -gt 1) { "used by $used shares" } else { 'not used' }
                Write-Host $usage -ForegroundColor DarkGray
                $index++
            }
        }
        Write-Host ''
        Write-CliMenuOption -Key 'A' -Label 'Add or change'
        if ($creds.Count -gt 0) { Write-CliMenuOption -Key 'R' -Label 'Remove' }
        Write-CliMenuOption -Key 'E' -Label 'Export backup'
        Write-CliMenuOption -Key 'I' -Label 'Import backup'
        Write-CliMenuOption -Key 'B' -Label 'Back'
        Write-Host ''
        if ($message) {
            Write-Host "  $message" -ForegroundColor $messageColor
            Write-Host ''
            $message = ''
            $messageColor = 'Green'
        }

        $choice = Read-CliMenuKey
        try {
            switch ($choice) {
                'A' {
                    $username = Read-CliPrompt '  Username (Esc cancels)'
                    if ([string]::IsNullOrWhiteSpace($username)) { $message = 'Nothing saved: the username was empty.'; $messageColor = 'Yellow'; break }
                    $username = $username.Trim()
                    $password = Read-Password "  Password for ${username}: "
                    if ($password.Length -eq 0) { $message = 'Nothing saved: the password was empty.'; $messageColor = 'Yellow'; break }
                    Save-Credential -Credential (New-Object System.Management.Automation.PSCredential($username, $password))
                    $message = "Saved the password for $username."
                }
                'R' {
                    if ($creds.Count -eq 0) { break }
                    $pick = Read-CliPrompt "  Number to remove (1-$($creds.Count), Esc cancels)"
                    $number = 0
                    if (-not [int]::TryParse(([string]$pick).Trim(), [ref]$number) -or $number -lt 1 -or $number -gt $creds.Count) {
                        $message = 'Nothing removed.'; $messageColor = 'Yellow'; break
                    }
                    $username = $creds[$number - 1].Username
                    $confirm = Read-CliPrompt "  Remove the password for ${username}? (Y/N)"
                    if ($confirm -notmatch '^\s*[Yy]') { $message = 'Nothing removed.'; $messageColor = 'Yellow'; break }
                    Remove-Credential -Username $username
                    $message = "Removed the password for $username."
                }
                'E' {
                    Write-Host ''
                    Export-Credentials
                    Wait-CliKeyPress
                }
                'I' {
                    Write-Host ''
                    Write-CliMenuOption -Key 'M' -Label 'Merge with the saved credentials (default)'
                    Write-CliMenuOption -Key 'R' -Label 'Replace all saved credentials'
                    $mode = Read-CliMenuKey -Prompt 'Import mode (Enter merges, Esc cancels)'
                    if ($mode -eq 'B') { break }
                    $path = Read-CliPrompt '  Path to the backup file (Esc cancels)'
                    $path = ([string]$path).Trim().Trim('"')
                    if (-not $path) { $message = 'Nothing imported.'; $messageColor = 'Yellow'; break }
                    Import-Credentials -ImportPath $path -Merge:($mode -ne 'R')
                    Wait-CliKeyPress
                }
                'B' { return }
                'Q' { return }
                default { }
            }
        } catch [System.OperationCanceledException] {
            $message = 'Cancelled.'
            $messageColor = 'Yellow'
        }
    }
}

function Get-AutoMapScriptContent {
    <# .SYNOPSIS
        The AutoMap logon script as Install-LogonScript writes it: the template below with the version,
        the Windows API source and the functions it shares with Share Manager filled in.
    #>
    $logonScript = @'
# Auto-generated by Share Manager v__SM_VERSION__ (multi-share, DPAPI-protected)
# Per-share retries and access verification
param()
$baseFolder = Join-Path $env:APPDATA "Share_Manager"
$keyPath    = Join-Path $baseFolder "key.bin"
$sharesPath = Join-Path $baseFolder "shares.json"
$credsPath  = Join-Path $baseFolder "creds.json"
$logPath    = Join-Path $baseFolder "LogonScript.log"

# Structured events log and session tracking
$eventsPath = Join-Path $baseFolder "LogonScript.events.jsonl"
$sessionId  = [guid]::NewGuid().ToString()

# Windows API for mapping and saving credentials: the password never goes on a command line.
$nativeNetworkSource = @"
__SM_NATIVE_NETWORK__
"@

# Shared with Share Manager: log redaction and native mapping.
__SM_NATIVE_FUNCTIONS__

function Invoke-LogFileRotation {
    param([string]$Path, [string]$Prefix)
    if (-not (Test-Path $Path)) { return }
    $fi = Get-Item $Path
    $ageDays = (Get-Date) - $fi.LastWriteTime
    $sizeMB  = [math]::Round($fi.Length / 1MB, 2)
    if ($ageDays.TotalDays -ge 30 -or $sizeMB -ge 5) {
        $stamp = (Get-Date).ToString("yyyy-MM-dd_HHmmss")
        $arch  = Join-Path $baseFolder ("$Prefix`_$stamp" + [System.IO.Path]::GetExtension($Path))
        Rename-Item -Path $Path -NewName (Split-Path $arch -Leaf) -ErrorAction SilentlyContinue
        New-Item -Path $Path -ItemType File -Force | Out-Null
    }
}

function Write-Log {
    param(
        [Parameter(Mandatory)] [string]$Message,
        [ValidateSet('DEBUG','INFO','WARN','ERROR')] [string]$Level = 'INFO',
        [string]$Category,
        [hashtable]$Data
    )
    if (-not (Test-Path $baseFolder)) { New-Item -Path $baseFolder -ItemType Directory -Force | Out-Null }
    if (-not (Test-Path $logPath))     { New-Item -Path $logPath -ItemType File -Force | Out-Null }
    if (-not (Test-Path $eventsPath))  { New-Item -Path $eventsPath -ItemType File -Force | Out-Null }
    # No network paths, profile folders, user or computer names in either log.
    $Message = Protect-LogText -Text $Message
    if ($Data) {
        $safeData = @{}
        foreach ($key in $Data.Keys) {
            $safeData[$key] = if ($Data[$key] -is [string]) { Protect-LogText -Text $Data[$key] } else { $Data[$key] }
        }
        $Data = $safeData
    }
    $ts = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $prefix = if ($Category) { "[$Level][$Category]" } else { "[$Level]" }
    if ($Level -ne 'DEBUG') {
        "$ts`t$prefix $Message" | Out-File -FilePath $logPath -Encoding UTF8 -Append
    }
    # GDPR: no personal data in structured logs
    $evt = [ordered]@{
        ts            = (Get-Date).ToString("o")
        level         = $Level
        msg           = $Message
        category      = $Category
        source        = 'AUTO'
        correlationId = $null
        sessionId     = $sessionId
        pid           = $PID
        ver           = '__SM_VERSION__'
        data          = $Data
    }
    ($evt | ConvertTo-Json -Compress) | Out-File -FilePath $eventsPath -Encoding UTF8 -Append
}

function Convert-SecureStringToPlainText {
    param([System.Security.SecureString]$SecureString)

    $bstrPtr = [IntPtr]::Zero
    try {
        $bstrPtr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecureString)
        return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstrPtr)
    }
    finally {
        if ($bstrPtr -ne [IntPtr]::Zero) {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstrPtr)
        }
    }
}

function Invoke-AutoMapNetUseDelete {
    param([string]$Drive, [int]$TimeoutSeconds = 15)

    $job = $null
    try {
        $job = Start-Job -ScriptBlock {
            param($drive)
            Add-Type -TypeDefinition @"
using System.Runtime.InteropServices;
public static class ShareManagerDisconnect {
    [DllImport("mpr.dll", CharSet = CharSet.Unicode)]
    public static extern int WNetCancelConnection2W(string name, int flags, bool force);
}
"@
            # Keep the remembered profile and refuse to close open files.
            $code = [ShareManagerDisconnect]::WNetCancelConnection2W($drive, 0, $false)
            [PSCustomObject]@{ ExitCode = $code; Output = "Disconnect returned $code." }
        } -ArgumentList $Drive
        if (Wait-Job -Job $job -Timeout $TimeoutSeconds) {
            return Receive-Job -Job $job -ErrorAction Stop
        }
        return [PSCustomObject]@{ ExitCode = 1460; Output = 'Disconnect timed out.' }
    } catch {
        return [PSCustomObject]@{ ExitCode = 1; Output = 'Disconnect failed.' }
    } finally {
        if ($job) {
            Stop-Job -Job $job -ErrorAction SilentlyContinue
            Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
        }
    }
}

function Invoke-AutoMapNetUseQuery {
    param([string]$Drive, [int]$TimeoutSeconds = 15)

    $job = $null
    try {
        $job = Start-Job -ScriptBlock {
            param($drive)
            if ($drive) { net use $drive 2>&1 | Out-String } else { net use 2>&1 | Out-String }
        } -ArgumentList $Drive
        if (Wait-Job -Job $job -Timeout $TimeoutSeconds) { return Receive-Job -Job $job -ErrorAction Stop }
        throw 'Mapping query timed out.'
    } finally {
        if ($job) {
            Stop-Job -Job $job -ErrorAction SilentlyContinue
            Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
        }
    }
}

function Get-AutoMapServerTarget {
    param([string]$SharePath)

    if ($SharePath -match '^\\\\([^\\]+)') {
        return "\\$($Matches[1])"
    }
    return $SharePath
}

function Get-AutoMapCredentialTargets {
    param([string]$SharePath)

    # The bare server name; Windows rejects "\\server" as a credential target (error 87).
    if ($SharePath -match '^\\\\([^\\]+)') {
        return @($Matches[1])
    }
    return @($SharePath)
}

function Get-AutoMapServerConnections {
    param([string]$ServerTarget)

    try { $allConnections = Invoke-AutoMapNetUseQuery -Drive '' } catch { return @() }
    $escaped = [regex]::Escape($ServerTarget)
    $matches = @()
    foreach ($line in ($allConnections -split "`r?`n")) {
        if ($line -match $escaped) {
            $matches += $line.Trim()
        }
    }
    return @($matches)
}

function Set-AutoMapCredentialTarget {
    param(
        [string]$ServerTarget,
        [string]$Username,
        [string]$Password
    )

    if ([string]::IsNullOrWhiteSpace($ServerTarget) -or
        [string]::IsNullOrWhiteSpace($Username) -or
        [string]::IsNullOrEmpty($Password)) {
        return [PSCustomObject]@{
            Updated = $false
            ExitCode = 0
            Output = "Skipped credential target update"
        }
    }

    # Credential Manager through its API, as cmdkey /add would save it.
    try {
        if (-not ('ShareManagerNetwork' -as [type])) { Add-Type -TypeDefinition $nativeNetworkSource }
        $code = [ShareManagerNetwork]::WriteDomainCredential($ServerTarget, $Username, $Password)
        $output = if ($code -eq 0) { 'Credential saved.' } else { (New-Object System.ComponentModel.Win32Exception($code)).Message }
    } catch {
        $code = 1
        $output = "Credential could not be saved: $($_.Exception.Message)"
    }
    return [PSCustomObject]@{
        Updated = ($code -eq 0)
        ExitCode = $code
        Output = $output
    }
}

function Get-AutoMapSmbMapping {
    param([string]$Drive, [int]$TimeoutSeconds = 15)
    $job = $null
    try {
        $job = Start-Job -ScriptBlock {
            param($drive)
            if (Get-Command Get-SmbMapping -ErrorAction SilentlyContinue) {
                Get-SmbMapping -LocalPath $drive -ErrorAction SilentlyContinue | Select-Object -First 1
            }
        } -ArgumentList $Drive
        if (Wait-Job -Job $job -Timeout $TimeoutSeconds) { return Receive-Job -Job $job -ErrorAction Stop }
        throw 'SMB mapping lookup timed out.'
    } finally {
        if ($job) {
            Stop-Job -Job $job -ErrorAction SilentlyContinue
            Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
        }
    }
}

function Invoke-AutoMapNetUseMap {
    param(
        [string]$Drive,
        [string]$Share,
        [string]$Username,
        [string]$Password,
        [int]$TimeoutSeconds,
        [bool]$CredentialPrepared = $false
    )

    $job = $null
    try {
        if ($Username -and [string]::IsNullOrEmpty($Password)) {
            return [PSCustomObject]@{ Output = 'Configured credentials are unavailable; refusing to use a different Windows identity.'; ExitCode = 1326 }
        }
        # The job receives the mapping function as text: it runs in another process.
        $job = Start-Job -ScriptBlock {
            param($drive, $share, $username, $password, $credentialPrepared, $mapText, $source)
            $smbSaveErrorCode = $null
            $smbSaveErrorType = $null
            $smbSaveErrorMessage = $null
            $smbCommand = Get-Command New-SmbMapping -ErrorAction SilentlyContinue
            if (-not $credentialPrepared -and $password -and $smbCommand -and $smbCommand.Parameters.ContainsKey('SaveCredentials')) {
                try {
                    New-SmbMapping -LocalPath $drive -RemotePath $share -UserName $username -Password $password -Persistent $true -SaveCredentials -ErrorAction Stop | Out-Null
                    return [PSCustomObject]@{ Output = 'SMB mapping created with saved credentials.'; ExitCode = 0; Backend = 'New-SmbMapping'; CredentialsSaved = $true; SaveErrorCode = $null }
                } catch {
                    # Preserve the explicit-credential fallback when saving credentials is unsupported by policy.
                    $smbSaveErrorCode = $_.Exception.HResult
                    $smbSaveErrorType = $_.Exception.GetType().FullName
                    $smbSaveErrorMessage = ([string]$_.Exception.Message).Replace($password, '[REDACTED]') -replace '[\r\n]+', ' '
                    $win32Code = $smbSaveErrorCode -band 0xFFFF
                    if ($win32Code -in @(5, 86, 1326, 1219, 1330, 1331, 1909)) {
                        return [PSCustomObject]@{ Output = "SMB authentication or session conflict ($win32Code)."; ExitCode = $win32Code; Backend = 'New-SmbMapping'; CredentialsSaved = $false; SaveErrorCode = $smbSaveErrorCode; SaveErrorType = $smbSaveErrorType; SaveErrorMessage = $smbSaveErrorMessage }
                    }
                }
            }
            # Without a password the signed-in identity (or a saved Windows credential) is used.
            $map = [scriptblock]::Create($mapText)
            $mapping = & $map -Drive $drive -Share $share -Username $username -Password $password -Remember $true -Source $source
            [PSCustomObject]@{
                Output = $mapping.Output
                ExitCode = $mapping.ExitCode
                Backend = 'WNetAddConnection2'
                CredentialsSaved = $false
                SaveErrorCode = $smbSaveErrorCode
                SaveErrorType = $smbSaveErrorType
                SaveErrorMessage = $smbSaveErrorMessage
            }
        } -ArgumentList $Drive, $Share, $Username, $Password, $CredentialPrepared, (Get-Command Invoke-NativeDriveMapping).ScriptBlock.ToString(), $nativeNetworkSource

        $completed = Wait-Job -Job $job -Timeout $TimeoutSeconds
        if ($completed) {
            $jobResult = Receive-Job -Job $job -ErrorAction SilentlyContinue
            if ($jobResult) {
                return [PSCustomObject]@{
                    Output = $jobResult.Output
                    ExitCode = [int]$jobResult.ExitCode
                    Backend = $jobResult.Backend
                    CredentialsSaved = $jobResult.CredentialsSaved
                    SaveErrorCode = $jobResult.SaveErrorCode
                    SaveErrorType = $jobResult.SaveErrorType
                    SaveErrorMessage = $jobResult.SaveErrorMessage
                }
            }
        }

        return [PSCustomObject]@{
            Output = "net use timed out after ${TimeoutSeconds}s"
            ExitCode = 1460
        }
    }
    catch {
        return [PSCustomObject]@{
            Output = "net use failed: $_"
            ExitCode = 1
        }
    }
    finally {
        if ($job) {
            try { Stop-Job -Job $job -ErrorAction Stop | Out-Null } catch { }
            try { Remove-Job -Job $job -Force | Out-Null } catch { }
        }
    }
}

function Test-AutoMapDriveAccess {
    param([string]$Drive, [int]$TimeoutSeconds = 15)

    $job = $null
    try {
        $job = Start-Job -ScriptBlock {
            param($root)
            Test-Path -LiteralPath $root -PathType Container -ErrorAction Stop
        } -ArgumentList ($Drive.TrimEnd('\') + '\')
        if (Wait-Job -Job $job -Timeout $TimeoutSeconds) {
            $result = @(Receive-Job -Job $job -ErrorAction Stop)
            return ($result.Count -eq 1 -and $result[0] -eq $true)
        }
        return $false
    } catch {
        return $false
    } finally {
        if ($job) {
            Stop-Job -Job $job -ErrorAction SilentlyContinue
            Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
        }
    }
}

function Get-AutoMapLocalDrive {
    param([string]$Drive)
    Get-PSDrive -Name $Drive.TrimEnd(':') -PSProvider FileSystem -ErrorAction SilentlyContinue
}

function Get-AutoMapExecutionContext {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return @{ elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); sessionId = (Get-Process -Id $PID).SessionId }
    } finally { $identity.Dispose() }
}

function Get-AutoMapFailureKind {
    param([int]$ExitCode, [string]$Output)
    if ($ExitCode -in @(5, 86, 1326, 1330, 1331, 1909) -or $Output -match '\b(1326|1330|1331|1909|86)\b') { return 'Authentication' }
    if ($ExitCode -eq 1219 -or $Output -match '\b1219\b') { return 'MultipleConnections' }
    if ($ExitCode -in @(85, 1202) -or $Output -match '\b(85|1202)\b') { return 'DriveInUse' }
    if ($ExitCode -eq 67 -or $Output -match '\b67\b') { return 'InvalidPath' }
    return 'NetworkOrAccess'
}

# Rotate and write a start marker
Invoke-LogFileRotation -Path $logPath -Prefix 'LogonScript'
Invoke-LogFileRotation -Path $eventsPath -Prefix 'LogonScript.events'

# Track script execution time
$scriptStartTime = Get-Date
$psVersion = $PSVersionTable.PSVersion.ToString()
$psEditionInfo = $PSVersionTable.PSEdition

Write-Log -Message "========================================" -Category 'AutoMap'
Write-Log -Message "AutoMap start (v__SM_VERSION__)" -Category 'AutoMap' -Data @{ psVersion = $psVersion; psEdition = $psEditionInfo }
Write-Log -Message "Environment: PowerShell $psVersion ($psEditionInfo)" -Level DEBUG -Category 'AutoMap'
try {
    $executionContextInfo = Get-AutoMapExecutionContext
    Write-Log -Message "AutoMap execution context: elevated=$($executionContextInfo.elevated), session=$($executionContextInfo.sessionId)" -Category 'AutoMap' -Data $executionContextInfo
    if ($executionContextInfo.elevated) {
        Write-Log -Message "AutoMap is elevated. Run it as the signed-in user without elevation so Explorer can use the mappings. No mapping changes made." -Level ERROR -Category 'AutoMap'
        exit 2
    }
} catch {
    Write-Log -Message "Could not establish the AutoMap execution context; no mapping changes made." -Level ERROR -Category 'AutoMap'
    exit 2
}

$autoMapMutex = New-Object System.Threading.Mutex($false, 'Local\ShareManager.AutoMap')
$lockHeld = $false
try {
    try { $lockHeld = $autoMapMutex.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $lockHeld = $true }
    if (-not $lockHeld) {
        Write-Log -Message 'Another AutoMap run is active in this session; skipping duplicate run.' -Category 'AutoMap'
        exit 0
    }

# Adapter state and Internet access do not establish reachability of a configured SMB server.
Write-Log -Message "Checking configured shares directly; mapping attempts use per-share timeouts and retries." -Category 'AutoMap'

if (!(Test-Path $sharesPath)) { 
    Write-Log "Missing shares.json in the Share Manager folder" -Level WARN -Category 'AutoMap'
    Write-Log -Message "AutoMap aborted (no config)" -Category 'AutoMap'
    Write-Log -Message "========================================" -Category 'AutoMap'
    exit 1
}

$cfg = $null
try { 
    $cfg = (Get-Content -Path $sharesPath -Raw) | ConvertFrom-Json 
} catch { 
    Write-Log "shares.json parse error: $_" -Level ERROR -Category 'AutoMap'
    Write-Log -Message "AutoMap aborted (parse error)" -Category 'AutoMap'
    Write-Log -Message "========================================" -Category 'AutoMap'
    exit 1
}

if (-not $cfg -or -not $cfg.PSObject.Properties['Shares']) {
    Write-Log -Message 'Configuration has no Shares collection.' -Level ERROR -Category 'AutoMap'
    exit 1
}
if (-not $cfg.Shares) {
    Write-Log "No shares in config" -Level INFO -Category 'AutoMap'
    Write-Log -Message "AutoMap complete (no shares)" -Category 'AutoMap'
    Write-Log -Message "========================================" -Category 'AutoMap'
    return 
}

$totalShares = @($cfg.Shares).Count
$enabledShares = @($cfg.Shares | Where-Object { $_.Enabled }).Count
Write-Log -Message "Found $totalShares total shares ($enabledShares enabled, $($totalShares - $enabledShares) disabled)" -Level INFO -Category 'AutoMap'

$netUseTimeoutSeconds = 15
try {
    if ($cfg.Preferences -and $cfg.Preferences.PSObject.Properties['NetUseTimeoutSeconds']) {
        $netUseTimeoutSeconds = [int]$cfg.Preferences.NetUseTimeoutSeconds
    }
} catch {
    $netUseTimeoutSeconds = 15
}
if ($netUseTimeoutSeconds -lt 5) { $netUseTimeoutSeconds = 5 }
if ($netUseTimeoutSeconds -gt 120) { $netUseTimeoutSeconds = 120 }
Write-Log -Message "Using net use timeout: ${netUseTimeoutSeconds}s" -Level INFO -Category 'AutoMap'

$serverUserMap = @{}
foreach ($s in @($cfg.Shares | Where-Object { $_.Enabled })) {
    $serverTarget = Get-AutoMapServerTarget -SharePath $s.SharePath
    if ([string]::IsNullOrWhiteSpace($serverTarget)) { continue }
    $serverKey = $serverTarget.ToLowerInvariant()
    $username = if ($s.Username) { [string]$s.Username } else { "" }
    if (-not $serverUserMap.ContainsKey($serverKey)) {
        $serverUserMap[$serverKey] = @{}
    }
    if (-not $serverUserMap[$serverKey].ContainsKey($username)) {
        $serverUserMap[$serverKey][$username] = @()
    }
    $serverUserMap[$serverKey][$username] += $s.Name
}
foreach ($serverKey in $serverUserMap.Keys) {
    $usernames = @($serverUserMap[$serverKey].Keys | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($usernames.Count -gt 1) {
        Write-Log -Message "Potential Windows credential conflict: $($usernames.Count) usernames configured for one server" -Level WARN -Category 'AutoMap' -Data @{ server = $serverKey; usernameCount = $usernames.Count }
    }
}

# Load credential map (username -> SecureString) with DPAPI/legacy AES support
$credMap = @{}
if (Test-Path $credsPath) {
    try {
        $store = (Get-Content -Path $credsPath -Raw) | ConvertFrom-Json
        if ($store -and $store.Entries) {
            $aesKey = $null
            if (Test-Path $keyPath) { $aesKey = [System.IO.File]::ReadAllBytes($keyPath) }
            
            $credLoadSuccess = 0
            $credLoadFail = 0
            foreach ($e in $store.Entries) {
                try { 
                    if ($e.EncryptionType -eq "DPAPI") {
                        # Modern DPAPI encryption
                        $credMap[$e.Username] = ($e.Encrypted | ConvertTo-SecureString -ErrorAction Stop)
                    } elseif ($aesKey) {
                        # Legacy AES encryption
                        $credMap[$e.Username] = ($e.Encrypted | ConvertTo-SecureString -Key $aesKey -ErrorAction Stop)
                    } else {
                        # Try DPAPI anyway
                        $credMap[$e.Username] = ($e.Encrypted | ConvertTo-SecureString -ErrorAction Stop)
                    }
                    $credLoadSuccess++
                } catch { 
                    Write-Log "A saved password could not be decrypted (saved by another Windows account or PC?)" -Level WARN -Category 'AutoMap'
                    $credLoadFail++
                }
            }
            Write-Log -Message "Loaded $credLoadSuccess credential(s), $credLoadFail failed to decrypt" -Level INFO -Category 'AutoMap'
        } else {
            Write-Log -Message "Credential store is empty" -Level WARN -Category 'AutoMap'
        }
    } catch { 
        Write-Log "Failed to load creds store: $_" -Level ERROR -Category 'AutoMap'
    }
} else {
    Write-Log -Message "No saved passwords (creds.json not found)" -Level INFO -Category 'AutoMap'
}

$successCount = 0
$failCount = 0
$skipCount = 0

foreach ($s in $cfg.Shares) {
    if (-not $s.Enabled) { 
        Write-Log "Skipping disabled share: $($s.Name)" -Level INFO -Category 'AutoMap'
        $skipCount++
        continue 
    }
    if ([string]$s.DriveLetter -notmatch '^[A-Za-z]$' -or [string]$s.SharePath -notmatch '^\\\\[^\\\s]+\\[^\\]+') {
        Write-Log -Message 'Invalid drive letter or UNC path in an enabled share; skipping it.' -Level ERROR -Category 'AutoMap'
        $failCount++
        continue
    }
    if (@($cfg.Shares | Where-Object { $_.Enabled -and $_.DriveLetter -eq $s.DriveLetter }).Count -ne 1) {
        Write-Log -Message 'Multiple enabled shares use the same drive letter; skipping the ambiguous mapping.' -Level ERROR -Category 'AutoMap'
        $failCount++
        continue
    }
    
    $drive = "$($s.DriveLetter):"
    $share = $s.SharePath
    $user  = $s.Username
    $name  = $s.Name
    $serverTarget = Get-AutoMapServerTarget -SharePath $share

    $plainPW = $null
    try {
    try {
        $existingMapping = Get-AutoMapSmbMapping -Drive $drive
        if ($existingMapping -and ([string]$existingMapping.RemotePath).TrimEnd('\') -ne $share.TrimEnd('\')) {
            throw 'The drive belongs to another SMB mapping.'
        }
        $existing = if ($existingMapping) { [string]$existingMapping.RemotePath } else { Invoke-AutoMapNetUseQuery -Drive $drive -TimeoutSeconds $netUseTimeoutSeconds }
        $sameTarget = $existing -match ('(?im)' + [regex]::Escape($share.TrimEnd('\')) + '\\?\s*$')
        if (-not $sameTarget -and (Get-AutoMapLocalDrive -Drive $drive)) { throw 'The drive letter is already occupied.' }
    } catch {
        Write-Log -Message "Cannot safely use drive $drive; existing resources left untouched. $($_.Exception.Message)" -Level ERROR -Category 'AutoMap'
        $failCount++
        continue
    }

    $plainPW = $null
    if ($user -and $credMap.ContainsKey($user)) {
        try {
            $plainPW = Convert-SecureStringToPlainText -SecureString $credMap[$user]
        } catch {
            Write-Log "Failed to decrypt the saved password for drive $drive" -Level ERROR -Category 'AutoMap'
        }
    }

    if ($user -and [string]::IsNullOrEmpty($plainPW)) {
        Write-Log -Message "Configured credential missing or unreadable for drive $drive. Re-save it in Share Manager under the Windows account that signs in. Existing mapping left untouched." -Level ERROR -Category 'AutoMap'
        $failCount++
        continue
    }

    $credentialPrepared = $false
    if ($plainPW) {
        foreach ($credentialTarget in @(Get-AutoMapCredentialTargets -SharePath $share)) {
            $cmdKeyResult = Set-AutoMapCredentialTarget -ServerTarget $credentialTarget -Username $user -Password $plainPW
            if ($cmdKeyResult.Updated) {
                if ($credentialTarget -eq $serverTarget.TrimStart('\')) { $credentialPrepared = $true }
                Write-Log -Message "Prepared a Windows credential target for drive $drive" -Level DEBUG -Category 'AutoMap'
            } elseif ($cmdKeyResult.ExitCode -ne 0) {
                Write-Log -Message "Could not prepare a Windows credential target for drive $drive (error $($cmdKeyResult.ExitCode)); continuing with explicit credentials" -Level DEBUG -Category 'AutoMap' -Data @{ output = $cmdKeyResult.Output }
            }
        }
        if (-not $credentialPrepared) {
            Write-Log -Message "Server credential preparation failed for $name; attempting native credential saving and explicit mapping." -Level WARN -Category 'AutoMap'
        }
    } else {
        Write-Log -Message "No stored password available for $name; attempting mapping without explicit password" -Level WARN -Category 'AutoMap'
    }

    if ($sameTarget -and (Test-AutoMapDriveAccess -Drive $drive -TimeoutSeconds $netUseTimeoutSeconds)) {
        Write-Log -Message "Drive $drive is already accessible; skipping remap." -Category 'AutoMap'
        $plainPW = $null
        $skipCount++
        continue
    }
    # Reconnect in place first. Give startup networking time between bounded attempts.
    $mapped = $false
    $resetAttempted = $false
    $maxAttempts = 3
    for ($i=1; $i -le $maxAttempts; $i++) {
        if ($i -gt 1) {
            $backoff = 30
            Write-Log -Message "Retry attempt $i/$maxAttempts after ${backoff}s delay for $name" -Level INFO -Category 'AutoMap' -Data @{ attempt = $i; backoff = $backoff }
            Start-Sleep -Seconds $backoff
        }
        
        Write-Log -Message "Mapping attempt ${i}: $drive ($name, timeout ${netUseTimeoutSeconds}s)" -Level INFO -Category 'AutoMap'
        $mapResult = Invoke-AutoMapNetUseMap -Drive $drive -Share $share -Username $user -Password $plainPW -TimeoutSeconds $netUseTimeoutSeconds -CredentialPrepared $credentialPrepared
        if ($mapResult.SaveErrorType) {
            $diagnosticLevel = if ($mapResult.ExitCode -eq 0) { 'DEBUG' } else { 'WARN' }
            Write-Log -Message "SMB mapping diagnostic for $drive - $($mapResult.SaveErrorType): $($mapResult.SaveErrorMessage)" -Level $diagnosticLevel -Category 'AutoMap'
        }
        Write-Log -Message "Mapping result for $drive - backend=$($mapResult.Backend), exit=$($mapResult.ExitCode), SMB credentials saved=$($mapResult.CredentialsSaved), save error=$($mapResult.SaveErrorCode)" -Category 'AutoMap' -Data @{ backend = $mapResult.Backend; credentialsSavedBySmb = $mapResult.CredentialsSaved; saveErrorCode = $mapResult.SaveErrorCode; exitCode = $mapResult.ExitCode }
        
        if ($mapResult.ExitCode -eq 0) {
            if (Test-AutoMapDriveAccess -Drive $drive -TimeoutSeconds $netUseTimeoutSeconds) {
                Write-Log -Message "Mapped and verified access to drive $drive" -Category 'AutoMap'
                $successCount++
                $mapped = $true
                break
            }
            Write-Log -Message "Mapping command succeeded but drive $drive is inaccessible; not counting this as success." -Level WARN -Category 'AutoMap'
            $errorType = 'Inaccessible'
        } else {
            $resultStr = $mapResult.Output | Out-String
            $errorType = Get-AutoMapFailureKind -ExitCode $mapResult.ExitCode -Output $resultStr

            if ($errorType -eq "MultipleConnections") {
                $activeServerConnections = @(Get-AutoMapServerConnections -ServerTarget $serverTarget)
                Write-Log -Message "Windows reported credential conflict for $serverTarget. Existing SMB sessions may need to be disconnected." -Level WARN -Category 'AutoMap' -Data @{ server = $serverTarget; activeConnections = ($activeServerConnections -join ' | ') }
            }
            
            Write-Log -Message "Attempt $i failed for $name`: $errorType" -Level WARN -Category 'AutoMap' -Data @{ attempt = $i; errorType = $errorType; exitCode = $mapResult.ExitCode; share = $name; netUseOutput = $resultStr }
        }
        if ($errorType -in @('Authentication', 'MultipleConnections', 'InvalidPath')) {
            Write-Log -Message "Stopping retries for drive $drive ($errorType). Check the saved credential, share permissions, or existing server sessions." -Level ERROR -Category 'AutoMap'
            break
        }
        if ($errorType -in @('DriveInUse', 'Inaccessible') -and $sameTarget -and -not $resetAttempted -and $i -lt $maxAttempts) {
            $resetAttempted = $true
            $currentMapping = Get-AutoMapSmbMapping -Drive $drive
            if (-not $currentMapping -or ([string]$currentMapping.RemotePath).TrimEnd('\') -ne $share.TrimEnd('\')) { break }
            $removed = Invoke-AutoMapNetUseDelete -Drive $drive -TimeoutSeconds $netUseTimeoutSeconds
            if ($removed.ExitCode -notin @(0, 2250)) {
                Write-Log -Message "Drive $drive could not be disconnected without forcing open files; leaving it untouched." -Level ERROR -Category 'AutoMap'
                break
            }
        }
    }
    $plainPW = $null
    if (-not $mapped) { 
        $attemptsUsed = [Math]::Min($i, $maxAttempts)
        Write-Log -Message "Failed mapping drive $drive after $attemptsUsed attempts" -Level ERROR -Category 'AutoMap' -Data @{ drive = $drive; attempts = $attemptsUsed }
        $failCount++
    }
    } catch {
        $failCount++
        Write-Log -Message "Unexpected mapping failure for drive $drive; continuing with other shares." -Level ERROR -Category 'AutoMap' -Data @{ errorType = $_.Exception.GetType().FullName; errorCode = $_.Exception.HResult }
    } finally {
        $plainPW = $null
    }
}

$scriptEndTime = Get-Date
$duration = ($scriptEndTime - $scriptStartTime).TotalSeconds

Write-Log -Message "AutoMap complete: $successCount success, $failCount failed, $skipCount skipped (duration: ${duration}s)" -Category 'AutoMap' -Data @{ 
    success = $successCount; 
    failed = $failCount; 
    skipped = $skipCount; 
    totalEnabled = $enabledShares; 
    durationSeconds = $duration;
    startTime = $scriptStartTime.ToString("o");
    endTime = $scriptEndTime.ToString("o")
}
Write-Log -Message "========================================" -Category 'AutoMap'
if ($failCount -gt 0) { exit 1 }
} finally {
    if ($lockHeld) { $autoMapMutex.ReleaseMutex() }
    $autoMapMutex.Dispose()
}
'@
    # The template is literal; the version, the Windows API source and the shared functions are filled in.
    $sharedFunctions = foreach ($name in @('Protect-LogText', 'Invoke-NativeDriveMapping')) {
        $definition = (Get-Command -Name $name -CommandType Function).ScriptBlock.Ast
        if ($definition -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $definition = $definition.Parent }
        $definition.Extent.Text
    }
    $logonScript = $logonScript.Replace('__SM_VERSION__', $version)
    $logonScript = $logonScript.Replace('__SM_NATIVE_NETWORK__', (Get-NativeNetworkSource).Trim())
    $logonScript = $logonScript.Replace('__SM_NATIVE_FUNCTIONS__', ($sharedFunctions -join "`r`n`r`n"))
    return $logonScript
}

function Install-LogonScript {
    param([switch]$Silent)

    $startupFolder = Get-StartupFolder
    $baseFolder = Join-Path $env:APPDATA "Share_Manager"
    $ps1Path = Join-Path $baseFolder 'Share_Manager_AutoMap.ps1'
    $cmdPath = Join-Path $startupFolder 'Share_Manager_AutoMap.cmd'
    $logonScript = Get-AutoMapScriptContent
    $cmdScript = @"
@echo off
setlocal DisableDelayedExpansion
REM Auto-generated by Share Manager v$version - current-user logon launcher.
title Share Manager v$version - AutoMap
echo Share Manager v$version is reconnecting your network drives.
echo AutoMap runs in the background and may retry while the network becomes available.
echo Check Share Manager for drive status.
echo Log: "%APPDATA%\Share_Manager\LogonScript.log"
echo.
if /I not "%~1"=="HIDDEN" (
    start "" /min "%~f0" HIDDEN
    exit /b
)
set "SCRIPT=%APPDATA%\Share_Manager\Share_Manager_AutoMap.ps1"
set "LOG=%APPDATA%\Share_Manager\LogonScript.log"
set "TEMP_LOG=%TEMP%\ShareManager_AutoMap_%RANDOM%_%RANDOM%.log"
set "SHELL=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
REM Started from PowerShell 7, PSModulePath lists PowerShell 7 modules that Windows PowerShell
REM cannot load, and saved passwords could not be decrypted. Windows PowerShell rebuilds the default.
set "PSModulePath="

if not exist "%SCRIPT%" (
    echo AutoMap script missing. Open Share Manager to regenerate it.
    echo [ERROR][CMD] AutoMap script missing. Open Share Manager to regenerate it. >>"%LOG%"
    exit /b 1
)
echo %DATE% %TIME% [INFO][CMD] AutoMap launcher started >>"%LOG%"
"%SHELL%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "%SCRIPT%" >"%TEMP_LOG%" 2>&1
set "EXIT_CODE=%ERRORLEVEL%"
if exist "%TEMP_LOG%" (
    if not "%EXIT_CODE%"=="0" type "%TEMP_LOG%" >>"%LOG%"
    del /q "%TEMP_LOG%" >nul 2>&1
)
if "%EXIT_CODE%"=="0" (
    echo AutoMap finished. See the log for individual drive results.
    echo %DATE% %TIME% [INFO][CMD] AutoMap launcher completed successfully >>"%LOG%"
) else (
    echo AutoMap needs attention. Open Share Manager or check the log for details.
    echo %DATE% %TIME% [ERROR][CMD] AutoMap launcher failed with exit code %EXIT_CODE% >>"%LOG%"
)
exit /b %EXIT_CODE%
"@
    if (-not (Test-Path $baseFolder)) {
        New-Item -Path $baseFolder -ItemType Directory -Force | Out-Null
    }
    
    # Smart update: Only write if content changed or files don't exist
    $ps1Updated = $false
    $cmdUpdated = $false
    
    if (Test-Path $ps1Path) {
        $existingPs1 = Get-Content -Path $ps1Path -Raw -Encoding UTF8
        if ($existingPs1 -ne $logonScript) {
            Set-Content -Path $ps1Path -Value $logonScript -Encoding UTF8 -Force
            $ps1Updated = $true
            Write-ActionLog -Message "Updated AutoMap PS1 script (content changed)" -Level DEBUG -Category 'Startup'
        }
    } else {
        Set-Content -Path $ps1Path -Value $logonScript -Encoding UTF8 -Force
        $ps1Updated = $true
        Write-ActionLog -Message "Created AutoMap PS1 script" -Level DEBUG -Category 'Startup'
    }
    
    if (Test-Path $cmdPath) {
        $existingCmd = Get-Content -Path $cmdPath -Raw -Encoding ASCII
        if ($existingCmd -ne $cmdScript) {
            Set-Content -Path $cmdPath -Value $cmdScript -Encoding ASCII -Force
            $cmdUpdated = $true
            Write-ActionLog -Message "Updated AutoMap CMD wrapper (content changed)" -Level DEBUG -Category 'Startup'
        }
    } else {
        Set-Content -Path $cmdPath -Value $cmdScript -Encoding ASCII -Force
        $cmdUpdated = $true
        Write-ActionLog -Message "Created AutoMap CMD wrapper" -Level DEBUG -Category 'Startup'
    }
    
    if (-not $Silent) {
        if ($ps1Updated -or $cmdUpdated) {
            if ($UseGUI) {
                [void](Show-GuiMessage -Message ("Persistent mapping enabled. Logon script installed to $cmdPath.") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Information')
            } else {
                Write-Host "Persistent mapping enabled. Logon script installed to $cmdPath." -ForegroundColor Green
            }
        }
    }
    
    if ($ps1Updated -or $cmdUpdated) {
        Write-ActionLog -Message "Logon script installed/updated: $cmdPath and $ps1Path" -Category 'Startup' -Key 'InstallLogonScript' -OncePerSeconds 10
    } else {
        Write-ActionLog -Message "Logon script already up-to-date (no changes)" -Level DEBUG -Category 'Startup'
    }
}

function Remove-LogonScript {
    param([switch]$Silent)
    
    $startupFolder = Get-StartupFolder
    $baseFolder = Join-Path $env:APPDATA "Share_Manager"
    $ps1Path = Join-Path $baseFolder 'Share_Manager_AutoMap.ps1'
    $cmdPath = Join-Path $startupFolder 'Share_Manager_AutoMap.cmd'
    $logPath = Join-Path $baseFolder 'LogonScript.log'
    $removed = $false
    if (Test-Path $ps1Path) { Remove-Item $ps1Path -Force; $removed = $true }
    if (Test-Path $cmdPath) { Remove-Item $cmdPath -Force; $removed = $true }
    if (Test-Path $logPath) { Remove-Item $logPath -Force }
    if ($removed -and -not $Silent) {
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("Persistent mapping removed. Logon script removed from $startupFolder.") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Information')
        } else {
            Write-Host "Persistent mapping removed. Logon script removed from $startupFolder." -ForegroundColor Yellow
        }
    Write-ActionLog -Message "Logon script removed from $startupFolder and $ps1Path" -Category 'Startup'
    }
}

#endregion
