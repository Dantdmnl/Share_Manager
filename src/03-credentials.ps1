#region Credential Storage (DPAPI)

function Get-Key {
    # Reads key.bin from before 2.0; only Invoke-CredentialStorageMigration and old entries need it.
    if (Test-Path $keyPath) {
        return [System.IO.File]::ReadAllBytes($keyPath)
    }
    return $null
}

function Save-Credential {
    param ([System.Management.Automation.PSCredential]$Credential, [switch]$PassThru)

    # Save credential by username in JSON store using DPAPI encryption
    try {
        $user        = $Credential.UserName
        $securePW    = $Credential.Password
        # Use DPAPI encryption (no key needed - Windows manages it per-user)
        $encryptedPW = $securePW | ConvertFrom-SecureString

        # Load store (migrate legacy if needed)
        $store = Import-CredentialStore
        if (-not $store) { $store = [PSCustomObject]@{ Entries = @() } }
        
        # Replace or add
        $existing = $store.Entries | Where-Object { $_.Username -eq $user }
        if ($existing) {
            $existing.Encrypted = $encryptedPW
            $existing.EncryptionType = "DPAPI"
        } else {
            $store.Entries += [PSCustomObject]@{ 
                Username = $user
                Encrypted = $encryptedPW
                EncryptionType = "DPAPI"
            }
        }
        
        # Persist JSON
        $store | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $credentialsStorePath -Encoding UTF8 -Force -ErrorAction Stop

        # Silent in GUI (caller handles messaging), verbose in CLI
        if (-not $UseGUI) {
            Write-Host "  [OK] Credentials saved for $user" -ForegroundColor Green
        }
        Write-ActionLog -Message "Saved credential for $user" -Level DEBUG -Category 'Credentials'
        if ($PassThru) { return $true }
    }
    catch {
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("Error: Failed to save credentials.`n$_") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
        }
        else {
            Write-Host "Error: Failed to save credentials: $_" -ForegroundColor Red
        }
        Write-ActionLog -Message "Failed to save credential: $_" -Level ERROR -Category 'Credentials' -Data @{ error = ("$_") }
        if ($PassThru) { return $false }
    }
}

# Utility: Get-StartupFolder (returns user's Startup folder)
function Get-StartupFolder {
    # Use direct path for Windows 11+ compatibility (COM object can be unreliable)
    $startupPath = [System.IO.Path]::Combine($env:APPDATA, 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup')
    if (-not (Test-Path $startupPath)) {
        try {
            New-Item -Path $startupPath -ItemType Directory -Force | Out-Null
        } catch {
            # Fallback to COM object if direct path fails
            try {
                $shell = New-Object -ComObject WScript.Shell
                return $shell.SpecialFolders.Item('Startup')
            } catch {
                # Last resort: use well-known path
                return [System.IO.Path]::Combine($env:USERPROFILE, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup')
            }
        }
    }
    return $startupPath
}



# Utility: Add Ctrl+A support to textbox for select all
function Add-CtrlASupport {
    param(
        [System.Windows.Forms.Control]$TextBox,
        [System.Windows.Forms.Control]$NextControl = $null
    )
    
    # Capture the NextControl in a local variable for the closure
    $next = $NextControl
    
    $TextBox.Add_KeyDown({
        param($s, $e)
        if ($e.Control -and $e.KeyCode -eq 'A') {
            $s.SelectAll()
            $e.SuppressKeyPress = $true
            $e.Handled = $true
        }
        elseif ($e.KeyCode -eq 'Enter') {
            if ($next) {
                # If the next control is a button, click it instead of just focusing
                if ($next -is [System.Windows.Forms.Button]) {
                    $next.PerformClick()
                } else {
                    $next.Focus()
                }
            }
            $e.SuppressKeyPress = $true
            $e.Handled = $true
        }
    }.GetNewClosure())
}

function Import-SavedCredential {
    # Legacy single credential import (backward compatibility)
    if (Test-Path $credentialPath) {
        try {
            $lines       = Get-Content -Path $credentialPath -Encoding UTF8
            if ($lines.Count -lt 2) { return $null }
            $user        = $lines[0]
            $encryptedPW = $lines[1]
            $aesKey      = Get-Key
            $securePW    = $encryptedPW | ConvertTo-SecureString -Key $aesKey
            return New-Object System.Management.Automation.PSCredential($user, $securePW)
        }
        catch {
            if (-not $UseGUI) {
                Write-Host "Warning: Legacy credential invalid or cannot be decrypted." -ForegroundColor Yellow
            }
            return $null
        }
    }
    return $null
}

function Import-CredentialStore {
    # Prefer JSON store; migrate from legacy file if needed
    if (Test-Path $credentialsStorePath) {
        try {
            $json = Get-Content -Path $credentialsStorePath -Raw -Encoding UTF8
            $obj  = $json | ConvertFrom-Json
            if (-not $obj) { return [PSCustomObject]@{ Entries = @() } }
            if (-not $obj.PSObject.Properties['Entries']) {
                $obj | Add-Member -MemberType NoteProperty -Name Entries -Value @()
            }
            return $obj
        } catch {
            Write-ActionLog -Message "Failed to read creds store: $_" -Level WARN -Category 'Credentials' -Data @{ error = ("$_") }
            return [PSCustomObject]@{ Entries = @() }
        }
    }
    # Migrate single cred if exists
    $legacy = Import-SavedCredential
    if ($legacy) {
        try {
            # Migrate to DPAPI encryption
            $encryptedPW = $legacy.Password | ConvertFrom-SecureString
            $store = [PSCustomObject]@{
                Entries = @(
                    [PSCustomObject]@{
                        Username = $legacy.UserName
                        Encrypted = $encryptedPW
                        EncryptionType = "DPAPI"
                    }
                )
            }
            $store | ConvertTo-Json -Depth 5 | Set-Content -Path $credentialsStorePath -Encoding UTF8 -Force
            Write-ActionLog -Message "Migrated legacy credential to DPAPI store" -Category 'Migration'
            # Clean up old credential file after successful migration
            if (Test-Path $credentialPath) {
                $backupPath = "$credentialPath.v1.backup"
                Copy-Item $credentialPath $backupPath -Force -ErrorAction SilentlyContinue
                Remove-Item $credentialPath -Force -ErrorAction SilentlyContinue
                Write-ActionLog -Message "Legacy cred.txt backed up and removed" -Category 'Migration'
            }
            return $store
        } catch {
            Write-ActionLog -Message "Failed to migrate legacy credential: $_" -Level WARN -Category 'Migration'
            return [PSCustomObject]@{ Entries = @() }
        }
    }
    return [PSCustomObject]@{ Entries = @() }
}

function ConvertTo-DpapiCredentialEntries {
    <# .SYNOPSIS
        Re-encrypts credential entries that are not DPAPI yet (legacy AES with key.bin, or old DPAPI
        entries without a marker). Returns Entries, Converted and Unreadable. Entries that cannot be
        read are kept unchanged.
    #>
    param([object[]]$Entries = @(), [byte[]]$AesKey)
    $converted = 0
    $unreadable = 0
    foreach ($entry in @($Entries)) {
        if (-not $entry) { continue }
        if ($entry.PSObject.Properties['EncryptionType'] -and $entry.EncryptionType -eq 'DPAPI') { continue }
        $secure = $null
        if ($AesKey) {
            try { $secure = $entry.Encrypted | ConvertTo-SecureString -Key $AesKey -ErrorAction Stop } catch { $secure = $null }
        }
        if (-not $secure) {
            # Old DPAPI entries were stored without a marker.
            try { $secure = $entry.Encrypted | ConvertTo-SecureString -ErrorAction Stop } catch { $secure = $null }
        }
        if (-not $secure) { $unreadable++; continue }
        $entry.Encrypted = $secure | ConvertFrom-SecureString
        if ($entry.PSObject.Properties['EncryptionType']) { $entry.EncryptionType = 'DPAPI' }
        else { $entry | Add-Member -MemberType NoteProperty -Name EncryptionType -Value 'DPAPI' }
        $converted++
    }
    return [PSCustomObject]@{ Entries = @($Entries); Converted = $converted; Unreadable = $unreadable }
}

function Convert-CredentialStoreFile {
    <# .SYNOPSIS
        Converts the legacy entries of one credential file (the store or a backup) to DPAPI in place.
        Returns Converted and Unreadable counts.
    #>
    param([Parameter(Mandatory = $true)][string]$Path, [byte[]]$AesKey)
    $result = [PSCustomObject]@{ Converted = 0; Unreadable = 0 }
    if (-not (Test-Path -LiteralPath $Path)) { return $result }
    try {
        $store = (Get-Content -LiteralPath $Path -Raw -Encoding UTF8) | ConvertFrom-Json
    } catch {
        Write-ActionLog -Message "Skipped unreadable credential file $Path - $_" -Level WARN -Category 'Migration'
        return $result
    }
    if (-not $store -or -not $store.PSObject.Properties['Entries']) { return $result }
    $conversion = ConvertTo-DpapiCredentialEntries -Entries @($store.Entries) -AesKey $AesKey
    $result.Converted = $conversion.Converted
    $result.Unreadable = $conversion.Unreadable
    if ($conversion.Converted -gt 0) {
        $store.Entries = @($conversion.Entries)
        $store | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $Path -Encoding UTF8 -Force
    }
    return $result
}

function Invoke-CredentialStorageMigration {
    <# .SYNOPSIS
        Finishes the move from pre-2.0 credential storage. Converts AES entries in creds.json and in
        credential backups in the data folder to DPAPI, recovers the password from cred.txt (or the
        cred.txt.v1.backup left by the 2.0 upgrade), then removes key.bin and those files once nothing
        needs them. Does nothing when no legacy files exist.
    #>
    $legacyCredFiles = @(@($credentialPath, "$credentialPath.v1.backup") | Where-Object { Test-Path -LiteralPath $_ })
    if (-not (Test-Path -LiteralPath $keyPath) -and $legacyCredFiles.Count -eq 0) { return $null }

    $aesKey = Get-Key
    $summary = [PSCustomObject]@{ Converted = 0; Recovered = 0; Unreadable = 0; Removed = @() }

    # 1. A single legacy credential that never reached the store.
    $store = Import-CredentialStore
    if (-not $store) { $store = [PSCustomObject]@{ Entries = @() } }
    $known = @($store.Entries | ForEach-Object { [string]$_.Username })
    $storeChanged = $false
    foreach ($file in $legacyCredFiles) {
        try {
            $lines = @(Get-Content -LiteralPath $file -Encoding UTF8)
            if ($lines.Count -lt 2 -or -not $aesKey) { continue }
            $user = [string]$lines[0]
            if (-not $user -or $known -contains $user) { continue }
            $secure = $lines[1] | ConvertTo-SecureString -Key $aesKey -ErrorAction Stop
            $store.Entries = @($store.Entries) + [PSCustomObject]@{ Username = $user; Encrypted = ($secure | ConvertFrom-SecureString); EncryptionType = 'DPAPI' }
            $known += $user
            $storeChanged = $true
            $summary.Recovered++
        } catch {
            Write-ActionLog -Message "Could not recover legacy credential from $file - $_" -Level WARN -Category 'Migration'
            $summary.Unreadable++
        }
    }
    if ($storeChanged) { $store | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $credentialsStorePath -Encoding UTF8 -Force }

    # 2. AES entries in the store and in backups kept in the data folder.
    $files = @($credentialsStorePath) + @(Get-ChildItem -LiteralPath $baseFolder -Filter 'creds_backup_*.json' -File -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    foreach ($file in $files) {
        $result = Convert-CredentialStoreFile -Path $file -AesKey $aesKey
        $summary.Converted += $result.Converted
        $summary.Unreadable += $result.Unreadable
    }

    # 3. Remove the key and old files only when nothing still depends on them.
    if ($summary.Unreadable -eq 0) {
        foreach ($file in @($legacyCredFiles) + @($keyPath)) {
            if (-not (Test-Path -LiteralPath $file)) { continue }
            try { Remove-Item -LiteralPath $file -Force -ErrorAction Stop; $summary.Removed += (Split-Path -Leaf $file) }
            catch { Write-ActionLog -Message "Could not remove $file - $_" -Level WARN -Category 'Migration' }
        }
    }
    Write-ActionLog -Message "Credential storage migration: converted $($summary.Converted), recovered $($summary.Recovered), unreadable $($summary.Unreadable), removed $($summary.Removed -join ', ')" -Category 'Migration'
    return $summary
}

function Get-AllCredentials {
    <#
    .SYNOPSIS
        Gets all stored credentials (usernames only, no passwords)
    #>
    $store = Import-CredentialStore
    if ($store -and $store.Entries) {
        return @($store.Entries | Select-Object Username)
    }
    return @()
}

function Remove-Credential {
    <#
    .SYNOPSIS
        Removes stored credentials with validation
    .DESCRIPTION
        Safely removes credentials from the store with proper error handling.
        Supports removing single credential by username or all credentials.
    #>
    param([string]$Username)

    $removed = $false

    # Validate credential store exists before attempting removal
    if (-not (Test-Path $credentialsStorePath) -and -not (Test-Path $credentialPath)) {
        if (-not $UseGUI) {
            Write-Host "No credentials stored." -ForegroundColor Yellow
        }
        Write-ActionLog -Message "No credential files found to remove" -Level DEBUG -Category 'Credentials'
        return $false
    }

    # Prefer removing from JSON store
    if (Test-Path $credentialsStorePath) {
        try {
            $store = Import-CredentialStore
            if ($store -and $store.Entries) {
                if ([string]::IsNullOrWhiteSpace($Username)) {
                    # Prompt for username selection in CLI mode
                    if (-not $UseGUI) {
                        $names = ($store.Entries | Select-Object -ExpandProperty Username) | Sort-Object -Unique
                        if ($names.Count -eq 0) { }
                        elseif ($names.Count -eq 1) { $Username = $names[0] }
                        else {
                            Write-Host "Available usernames:" -ForegroundColor Cyan
                            $i = 1; foreach ($n in $names) { Write-Host "  $i. $n"; $i++ }
                            $sel = Read-CliPrompt "Remove which username (number), or 'ALL'"
                            if ($sel -match '^(all|ALL)$') { $Username = '__ALL__' }
                            else {
                                $num = 0
                                if ([int]::TryParse($sel, [ref]$num) -and $num -ge 1 -and $num -le $names.Count) { $Username = $names[$num-1] }
                            }
                        }
                    }
                }
                if ($Username -eq '__ALL__') {
                    $store.Entries = @()
                    $removed = $true
                }
                elseif ($Username) {
                    $before = $store.Entries.Count
                    $store.Entries = @($store.Entries | Where-Object { $_.Username -ne $Username })
                    $removed = ($store.Entries.Count -lt $before)
                }
                else {
                    # If no username specified and no prompt (GUI), remove all
                    $store.Entries = @()
                    $removed = $true
                }
                $store | ConvertTo-Json -Depth 5 | Set-Content -Path $credentialsStorePath -Encoding UTF8 -Force
            }
        } catch { Write-ActionLog "Failed to update creds store during removal: $_" }
    }

    # Cleanup legacy file too
    if (Test-Path $credentialPath) { Remove-Item -Path $credentialPath -Force; $removed = $true }

    if ($removed) {
        # GUI callers (Credentials Manager) handle their own success messaging
        # CLI callers also handle their own success messaging
        Write-ActionLog -Message "Removed stored credentials" -Category 'Credentials'
        Write-ActionLog -Message "Removed stored credentials for: $Username" -Level DEBUG -Category 'Credentials'
        return $true
    }
    else {
        # GUI callers handle their own messaging
        # CLI callers also handle their own messaging
        Write-ActionLog -Message "No credentials found to remove" -Level WARN -Category 'Credentials'
        Write-ActionLog -Message "No credentials found to remove for: $Username" -Level DEBUG -Category 'Credentials'
        return $false
    }
}

function Export-Credentials {
    <#
    .SYNOPSIS
        Export encrypted credentials to a backup file (DPAPI-protected, machine/user-specific).
    .DESCRIPTION
        Creates a timestamped backup of creds.json. The export remains DPAPI-encrypted,
        so it can only be restored on the same machine by the same user account.
    .PARAMETER ExportPath
        Optional custom export path. If not specified, creates backup in the base folder.
    #>
    param([string]$ExportPath)

    if (-not (Test-Path $credentialsStorePath)) {
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("No credentials to export.") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Information')
        } else {
            Write-Host "No credentials to export." -ForegroundColor Yellow
        }
        return
    }

    try {
        if ([string]::IsNullOrWhiteSpace($ExportPath)) {
            $timestamp = (Get-Date).ToString("yyyy-MM-dd_HHmmss")
            $ExportPath = Join-Path $baseFolder "creds_backup_$timestamp.json"
        }

        Copy-Item -Path $credentialsStorePath -Destination $ExportPath -Force
        
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("Credentials exported to:`n$ExportPath`n`nNote: This file is DPAPI-encrypted and can only be restored on this machine by your user account.") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Information')
        } else {
            Write-Host "  [OK] Credentials exported to: $ExportPath" -ForegroundColor Green
            Write-Host "  [i] Note: DPAPI-encrypted, machine/user-specific" -ForegroundColor Gray
        }
        
        Write-ActionLog -Message "Exported credentials backup" -Category 'BackupRestore' -Data @{ path = $ExportPath }
    }
    catch {
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("Failed to export credentials:`n$_") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
        } else {
            Write-Host "Error: Failed to export credentials: $_" -ForegroundColor Red
        }
        Write-ActionLog -Message "Failed to export credentials: $_" -Level ERROR -Category 'BackupRestore' -Data @{ error = ("$_") }
    }
}

function Get-CredentialImportLegacyNote {
    <# .SYNOPSIS
        Converts pre-2.0 entries of a just-imported store to DPAPI. Returns a note for the user when
        some can no longer be read (key.bin is gone), otherwise an empty string.
    #>
    $conversion = Convert-CredentialStoreFile -Path $credentialsStorePath -AesKey (Get-Key)
    if ($conversion.Unreadable -gt 0) {
        return "`n`n$($conversion.Unreadable) password(s) in this backup use the encryption from before version 2.0 and can no longer be read. Enter them again in the Credential Center."
    }
    return ''
}

function Import-Credentials {
    <#
    .SYNOPSIS
        Import encrypted credentials from a backup file (DPAPI-protected).
    .DESCRIPTION
        Restores credentials from a backup. Can only import files created on this machine
        by the same user account (DPAPI restriction).
    .PARAMETER ImportPath
        Path to the backup file to import.
    .PARAMETER Merge
        If specified, merges with existing credentials. Otherwise replaces all credentials.
    #>
    param(
        [Parameter(Mandatory)] [string]$ImportPath,
        [switch]$Merge
    )

    if (-not (Test-Path $ImportPath)) {
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("Import file not found:`n$ImportPath") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
        } else {
            Write-Host "Error: Import file not found: $ImportPath" -ForegroundColor Red
        }
        return
    }

    try {
        $importedStore = (Get-Content -Path $ImportPath -Raw -Encoding UTF8) | ConvertFrom-Json
        
        if (-not $importedStore -or -not $importedStore.Entries) {
            throw "Invalid credentials backup file format"
        }

        if ($Merge -and (Test-Path $credentialsStorePath)) {
            # Merge with existing
            $existingStore = Import-CredentialStore
            $usernames = @()
            if ($existingStore.Entries) {
                $usernames = $existingStore.Entries | Select-Object -ExpandProperty Username
            }
            
            $added = 0
            $skipped = 0
            foreach ($entry in $importedStore.Entries) {
                if ($usernames -contains $entry.Username) {
                    $skipped++
                } else {
                    $existingStore.Entries += $entry
                    $added++
                }
            }
            
            $existingStore | ConvertTo-Json -Depth 5 | Set-Content -Path $credentialsStorePath -Encoding UTF8 -Force
            $legacyNote = Get-CredentialImportLegacyNote
            
            if ($UseGUI) {
                [void](Show-GuiMessage -Message ("Credentials merged:`n- Added: $added`n- Skipped (duplicates): $skipped$legacyNote") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Information')
            } else {
                Write-Host "  [OK] Credentials merged: $added added, $skipped duplicates skipped" -ForegroundColor Green
                if ($legacyNote) { Write-Host ("  [!] " + $legacyNote.Trim()) -ForegroundColor Yellow }
            }
            
            Write-ActionLog -Message "Imported credentials (merge)" -Category 'BackupRestore' -Data @{ path = $ImportPath; added = $added; skipped = $skipped }
        }
        else {
            # Replace all
            Copy-Item -Path $ImportPath -Destination $credentialsStorePath -Force
            $legacyNote = Get-CredentialImportLegacyNote
            
            $count = $importedStore.Entries.Count
            if ($UseGUI) {
                [void](Show-GuiMessage -Message ("Credentials imported: $count entries$legacyNote") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Information')
            } else {
                Write-Host "  [OK] Credentials imported: $count entries" -ForegroundColor Green
                if ($legacyNote) { Write-Host ("  [!] " + $legacyNote.Trim()) -ForegroundColor Yellow }
            }
            
            Write-ActionLog -Message "Imported credentials (replace)" -Category 'BackupRestore' -Data @{ path = $ImportPath; count = $count }
        }
    }
    catch {
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("Failed to import credentials:`n$_`n`nNote: Credentials can only be imported on the same machine/user that created them.") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
        } else {
            Write-Host "Error: Failed to import credentials: $_" -ForegroundColor Red
            Write-Host "  [i] Note: DPAPI-encrypted files can only be restored on the same machine/user" -ForegroundColor Gray
        }
        Write-ActionLog -Message "Failed to import credentials: $_" -Level ERROR -Category 'BackupRestore' -Data @{ path = $ImportPath; error = ("$_") }
    }
}

# --- Read-Password (CLI, masked with asterisks) ---

function Read-Password {
    param (
        [string]$Prompt = "Password: "
    )
    Write-Host -NoNewline $Prompt
    $secureString = New-Object Security.SecureString
    while ($true) {
        $key = Read-CliKey
        if ($key.VirtualKeyCode -eq 13) {
            break
        }
        elseif ($key.VirtualKeyCode -eq 27) {
            Write-Host ''
            $secureString.Dispose()
            throw [System.OperationCanceledException]::new('Password entry cancelled with Escape')
        }
        elseif ($key.VirtualKeyCode -eq 8) {
            if ($secureString.Length -gt 0) {
                $secureString.RemoveAt($secureString.Length - 1)
                $cursorLeft = [System.Console]::CursorLeft
                if ($cursorLeft -gt ($Prompt.Length)) {
                    [System.Console]::SetCursorPosition($cursorLeft - 1, [System.Console]::CursorTop)
                    Write-Host -NoNewline ' '
                    [System.Console]::SetCursorPosition($cursorLeft - 1, [System.Console]::CursorTop)
                }
            }
        }
        elseif (-not [char]::IsControl($key.Character)) {
            $secureString.AppendChar($key.Character)
            Write-Host -NoNewline '*'
        }
    }
    Write-Host ""
    $secureString.MakeReadOnly()
    return $secureString
}

#endregion
