#region Share Configuration

function New-ShareEntry {
    <#
    .SYNOPSIS
        Creates a new share configuration entry
    #>
    param (
        [string]$Name,
        [string]$SharePath,
        [string]$DriveLetter,
        [string]$Username,
        [string]$Description = "",
        [bool]$Enabled = $true
    )
    
    return [PSCustomObject]@{
        Id          = [guid]::NewGuid().ToString()
        Name        = $Name
        SharePath   = $SharePath
        DriveLetter = $DriveLetter
        Username    = $Username
        Description = $Description
        Enabled     = $Enabled
        LastConnected = $null
        CredentialId = $Username  # Links to credential storage
        IsFavorite  = $false  # Quick access flag
        Category    = "General"  # Share grouping
        ConnectionCount = 0  # Track usage
        LastError   = $null  # Last connection error
        Tags        = @()  # Custom tags for organization
    }
}

function Import-AllShares {
    <#
    .SYNOPSIS
        Imports all share configurations from shares.json with comprehensive validation
    .DESCRIPTION
        Loads and validates share configuration, repairing issues and ensuring data integrity.
        Returns valid configuration object or default template on failure.
    .NOTES
        - Validates all required fields per share
        - Removes duplicates and invalid entries
        - Auto-repairs missing optional fields
        - Returns safe defaults if file missing or corrupt
    #>
    if (Test-Path $sharesPath) {
        try {
            # Another program (antivirus, a sync client) can hold the file for a moment.
            $json = $null
            for ($attempt = 1; $attempt -le 3; $attempt++) {
                try { $json = Get-Content -LiteralPath $sharesPath -Raw -ErrorAction Stop; break }
                catch { if ($attempt -eq 3) { throw }; Start-Sleep -Milliseconds 200 }
            }
            $config = ConvertFrom-Json $json -ErrorAction Stop
            if ($null -eq $config) { throw 'The configuration file is empty.' }
            
            # Ensure Shares is an array
            if (-not $config.PSObject.Properties['Shares']) {
                $config | Add-Member -MemberType NoteProperty -Name Shares -Value @()
            }
            
            # Validate and repair shares array
            $validShares = @()
            $duplicateCheck = @{}
            
            # Track if we need to save config due to backfills
            $configModified = $false
            
            foreach ($share in $config.Shares) {
                # Validate required fields
                $isValid = $true
                $missingFields = @()
                
                if (-not $share.PSObject.Properties['Id'] -or [string]::IsNullOrWhiteSpace($share.Id)) { 
                    $missingFields += 'Id'
                    $isValid = $false 
                }
                if (-not $share.PSObject.Properties['Name'] -or [string]::IsNullOrWhiteSpace($share.Name)) { 
                    $missingFields += 'Name'
                    $isValid = $false 
                }
                if (-not $share.PSObject.Properties['SharePath'] -or [string]::IsNullOrWhiteSpace($share.SharePath)) { 
                    $missingFields += 'SharePath'
                    $isValid = $false 
                }
                if (-not $share.PSObject.Properties['DriveLetter'] -or [string]::IsNullOrWhiteSpace($share.DriveLetter)) { 
                    $missingFields += 'DriveLetter'
                    $isValid = $false 
                }
                if (-not $share.PSObject.Properties['Username'] -or [string]::IsNullOrWhiteSpace($share.Username)) { 
                    $missingFields += 'Username'
                    $isValid = $false 
                }
                
                if (-not $isValid) {
                    Write-ActionLog -Message "Skipping invalid share (missing: $($missingFields -join ', ')): $($share.Name)" -Level WARN -Category 'Config'
                    continue
                }
                
                # Check for duplicate IDs
                if ($duplicateCheck.ContainsKey($share.Id)) {
                    Write-ActionLog -Message "Skipping duplicate share ID: $($share.Id) (Name: $($share.Name))" -Level WARN -Category 'Config'
                    continue
                }
                $duplicateCheck[$share.Id] = $true
                
                # Ensure all optional fields exist with defaults
                if (-not $share.PSObject.Properties['Description']) {
                    $share | Add-Member -MemberType NoteProperty -Name Description -Value ""
                }
                if (-not $share.PSObject.Properties['Enabled']) {
                    $share | Add-Member -MemberType NoteProperty -Name Enabled -Value $true
                }
                if (-not $share.PSObject.Properties['LastConnected']) {
                    $share | Add-Member -MemberType NoteProperty -Name LastConnected -Value ""
                }
                
                # Backfill Category with default 'General' if missing
                if (-not $share.PSObject.Properties['Category'] -or [string]::IsNullOrWhiteSpace($share.Category)) {
                    if (-not $share.PSObject.Properties['Category']) {
                        $share | Add-Member -MemberType NoteProperty -Name Category -Value 'General'
                    } else {
                        $share.Category = 'General'
                    }
                    $configModified = $true
                }
                
                # Normalize drive letter to uppercase single char
                $share.DriveLetter = $share.DriveLetter.ToUpper().Substring(0, 1)

                # Paths saved before 2.7.1 may be in a form that is now corrected on
                # input (trailing or doubled backslashes, forward slashes). Store the
                # corrected form, but only when it is valid, so nothing gets worse.
                $normalizedPath = (ConvertTo-UncPathInput -Path $share.SharePath).Path
                if ($normalizedPath -and $normalizedPath -cne $share.SharePath -and (Test-ValidUncPath -Path $normalizedPath)) {
                    $share.SharePath = $normalizedPath
                    $configModified = $true
                }

                $validShares += $share
            }
            
            # Replace shares array with validated version
            $config.Shares = $validShares
            
            # Ensure Preferences exist
            if (-not $config.PSObject.Properties['Preferences']) {
                $config | Add-Member -MemberType NoteProperty -Name Preferences -Value (New-DefaultSharesConfig).Preferences
            } else {
                # Settings from before 2.7 that never had an effect; dropped on the next save.
                foreach ($obsolete in @('AutoReconnect', 'ReconnectInterval')) {
                    if ($config.Preferences.PSObject.Properties[$obsolete]) { $config.Preferences.PSObject.Properties.Remove($obsolete) }
                }
                if (-not $config.Preferences.PSObject.Properties['Theme']) {
                    $config.Preferences | Add-Member -MemberType NoteProperty -Name Theme -Value "Classic"
                }
                if (-not $config.Preferences.PSObject.Properties['SyncShareNameToDriveLabel']) {
                    $config.Preferences | Add-Member -MemberType NoteProperty -Name SyncShareNameToDriveLabel -Value $true
                }
                if (-not $config.Preferences.PSObject.Properties['UncProbeTimeoutSeconds']) {
                    $config.Preferences | Add-Member -MemberType NoteProperty -Name UncProbeTimeoutSeconds -Value 3
                }
                if (-not $config.Preferences.PSObject.Properties['NetUseTimeoutSeconds']) {
                    $config.Preferences | Add-Member -MemberType NoteProperty -Name NetUseTimeoutSeconds -Value 15
                }
            }
            
            # Save config if we backfilled categories or corrected paths
            if ($configModified) {
                Save-AllShares -Config $config | Out-Null
                Write-ActionLog -Message "Backfilled categories or corrected share paths during config import" -Level DEBUG -Category 'Config'
            }
            
            return $config
        }
        catch {
            Write-ActionLog -Message "Failed to import shares config: $_" -Level ERROR -Category 'Config' -Data @{ error = ("$_") }
            Save-UnreadableConfigCopy
            return (New-DefaultSharesConfig)
        }
    }
    
    return (New-DefaultSharesConfig)
}

function Save-UnreadableConfigCopy {
    <# .SYNOPSIS
        Keeps a shares.json that cannot be read, so the next save does not replace it with an empty
        configuration: renames it to shares.json.unreadable-<time>. If that fails too, saving stays
        blocked while the file is there. Show-ConfigRecoveryNotice tells the user.
    #>
    $folder = Split-Path -Parent $sharesPath
    $copyName = 'shares.json.unreadable-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
    for ($n = 2; Test-Path -LiteralPath (Join-Path $folder $copyName); $n++) {
        $copyName = 'shares.json.unreadable-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + "-$n"
    }
    try {
        Move-Item -LiteralPath $sharesPath -Destination (Join-Path $folder $copyName) -ErrorAction Stop
        $script:ConfigRecoveryCopy = $copyName
        $script:ConfigWriteBlocked = $false
        Write-ActionLog -Message "Kept the unreadable configuration as $copyName" -Level ERROR -Category 'Config'
    } catch {
        $script:ConfigWriteBlocked = $true
        Write-ActionLog -Message "Could not set the unreadable configuration aside; saving is blocked: $_" -Level ERROR -Category 'Config'
    }
}

function Show-ConfigRecoveryNotice {
    <# .SYNOPSIS
        Tells the user once that shares.json could not be read and where it was kept.
    #>
    if (-not $script:ConfigRecoveryCopy -and -not $script:ConfigWriteBlocked) { return }
    if ($script:ConfigRecoveryNoticeShown) { return }
    $script:ConfigRecoveryNoticeShown = $true
    $message = if ($script:ConfigRecoveryCopy) {
        "Share Manager could not read its configuration (shares.json), so it starts without shares. Your file is kept as $($script:ConfigRecoveryCopy) in the data folder.`n`nTo get your shares back, restore a backup (Backup & Restore), or repair that file and rename it to shares.json while Share Manager is closed."
    } else {
        "Share Manager could not read its configuration (shares.json). Another program may be using it. Changes are not saved until Share Manager can read it again; close Share Manager and try again."
    }
    Write-Host ''
    Write-Host $message -ForegroundColor Yellow
    if ($UseGUI -or ((Get-Command Test-GuiAvailability -ErrorAction SilentlyContinue) -and (Test-GuiAvailability).Available)) {
        try { [void](Show-GuiMessage -Message $message -Title 'Share Manager' -Buttons 'OK' -Icon 'Warning') } catch { }
    }
}

# ================================================================================
# Configuration Caching System (v2.1.0+)
# ================================================================================
# Reduces disk I/O by 80-95% during bulk operations by caching the configuration
# in memory for 5 seconds. Cache is automatically invalidated on save operations.
#
# Usage:
#   - Use Get-CachedConfig instead of Import-AllShares
#   - Use -Force flag when you need fresh data (e.g., after user edits)
#   - Call Clear-ConfigCache after Save-AllShares
# ================================================================================

# Script-level cache for configuration
$script:CachedConfig = $null
$script:ConfigCacheTime = $null

function Get-CachedConfig {
    <#
    .SYNOPSIS
        Returns cached configuration or reloads if needed
    .DESCRIPTION
        Intelligently caches the configuration to reduce disk reads. Automatically
        expires after 5 seconds (configurable). Use -Force to bypass cache.
        
        Performance: Reduces disk I/O by 80-95% during rapid operations like
        Connect All or Disconnect All which may trigger multiple config reads.
        
    .PARAMETER Force
        Forces a reload from disk, ignoring cache. Use after user makes changes.
    .PARAMETER MaxAge
        Maximum age in seconds before cache is considered stale (default: 5)
    .EXAMPLE
        $config = Get-CachedConfig
        # Uses cache if fresh, otherwise reloads
    .EXAMPLE
        $config = Get-CachedConfig -Force
        # Always loads from disk
    #>
    param (
        [switch]$Force,
        [int]$MaxAge = $script:CONFIG_CACHE_MAX_AGE_SECONDS
    )
    
    $now = Get-Date
    $cacheAge = if ($script:ConfigCacheTime) { 
        ($now - $script:ConfigCacheTime).TotalSeconds 
    } else { 
        999 
    }
    
    # Reload if: forced, cache is empty, or cache is expired
    if ($Force -or $null -eq $script:CachedConfig -or $cacheAge -gt $MaxAge) {
        $reason = if ($Force) { "forced" } elseif ($null -eq $script:CachedConfig) { "empty" } else { "expired (${cacheAge}s)" }
        $script:CachedConfig = Import-AllShares
        $script:ConfigCacheTime = $now
        Write-ActionLog -Message "Config loaded from disk (reason: $reason)" -Level DEBUG -Category 'ConfigCache'
    } else {
        Write-ActionLog -Message "Config served from cache (age: ${cacheAge}s)" -Level DEBUG -Category 'ConfigCache'
    }
    
    return $script:CachedConfig
}

function Clear-ConfigCache {
    <#
    .SYNOPSIS
        Clears the configuration cache, forcing next read to reload from disk
    .DESCRIPTION
        Invalidates the cached configuration. Call this after saving changes
        with Save-AllShares to ensure subsequent reads get fresh data.
        
        This is part of the caching system's write-through pattern:
        1. Modify config in memory
        2. Save-AllShares to disk
        3. Clear-ConfigCache to invalidate
        4. Next Get-CachedConfig will reload fresh data
        
    .EXAMPLE
        Save-AllShares -ConfigData $config
        Clear-ConfigCache
        # Next read will get updated data from disk
    #>
    $script:CachedConfig = $null
    $script:ConfigCacheTime = $null
    Write-ActionLog -Message "Config cache cleared (next access will reload from disk)" -Level DEBUG -Category 'ConfigCache'
}

# ================================================================================
# Preference Helper (v2.1.0+)
# ================================================================================
# Provides safe, null-checked access to user preferences with type conversion.
# Replaces repetitive null-checking patterns throughout the codebase.
#
# Benefits:
#   - Consistent null-handling across all preference reads
#   - Type conversion with validation (-AsBoolean, -AsInteger)
#   - Default values prevent crashes on missing preferences
#   - Single source of truth for preference access logic
# ================================================================================

function ConvertTo-SafeBoolean {
    <#
    .SYNOPSIS
        Converts common boolean representations to true/false with fallback
    #>
    param(
        [AllowNull()]
        [object]$Value,
        [bool]$Default = $false
    )

    if ($Value -is [bool]) { return $Value }
    if ($null -eq $Value) { return $Default }

    if ($Value -is [byte] -or
        $Value -is [sbyte] -or
        $Value -is [int16] -or
        $Value -is [uint16] -or
        $Value -is [int32] -or
        $Value -is [uint32] -or
        $Value -is [int64] -or
        $Value -is [uint64] -or
        $Value -is [decimal] -or
        $Value -is [double] -or
        $Value -is [single]) {
        return ([double]$Value -ne 0)
    }

    $text = [string]$Value
    if ([string]::IsNullOrWhiteSpace($text)) { return $Default }

    switch ($text.Trim().ToLowerInvariant()) {
        'true'  { return $true }
        'false' { return $false }
        'yes'   { return $true }
        'no'    { return $false }
        '1'     { return $true }
        '0'     { return $false }
        default { return $Default }
    }
}

function Get-PreferenceValue {
    <#
    .SYNOPSIS
        Safely retrieves a preference value with null-checking and type conversion
    .DESCRIPTION
        Consolidated helper for accessing user preferences from the configuration.
        Handles null/missing preferences gracefully and provides type conversion.
        
        Uses Get-CachedConfig internally for performance (no redundant disk reads).
        
    .PARAMETER Name
        The preference name to retrieve (e.g., 'AutoConnectAtStartup')
    .PARAMETER Default
        Default value if preference doesn't exist or is null
    .PARAMETER AsBoolean
        Convert to boolean type. Handles: $true/$false, 1/0, "true"/"false", "yes"/"no"
    .PARAMETER AsInteger
        Convert to integer type with validation
    .EXAMPLE
        $autoConnect = Get-PreferenceValue -Name "AutoConnectAtStartup" -Default $false -AsBoolean
        # Returns boolean, defaults to $false if not set
    .EXAMPLE
        $delay = Get-PreferenceValue -Name "ReconnectDelay" -Default 5 -AsInteger
        # Returns integer, defaults to 5 if not set
    #>
    param (
        [Parameter(Mandatory)]
        [string]$Name,
        
        [object]$Default = $null,
        
        [switch]$AsBoolean,
        [switch]$AsInteger
    )
    
    $config = Get-CachedConfig
    
    # Handle null config safely
    if ($null -eq $config) {
        return $Default
    }
    
    if (-not $config.PSObject.Properties['Preferences']) {
        return $Default
    }
    
    if (-not $config.Preferences.PSObject.Properties[$Name]) {
        return $Default
    }
    
    $value = $config.Preferences.$Name
    
    if ($AsBoolean) {
        $defaultBool = ConvertTo-SafeBoolean -Value $Default -Default $false
        return (ConvertTo-SafeBoolean -Value $value -Default $defaultBool)
    } elseif ($AsInteger) {
        $intValue = 0
        if ([int]::TryParse([string]$value, [ref]$intValue)) {
            return $intValue
        }
        $defaultInt = 0
        if ([int]::TryParse([string]$Default, [ref]$defaultInt)) {
            return $defaultInt
        }
        return 0
    } else {
        return $value
    }
}

function Save-AllShares {
    <#
    .SYNOPSIS
        Saves all share configurations to shares.json
    #>
    param (
        [PSCustomObject]$Config
    )
    
    if ($script:ConfigWriteBlocked -and (Test-Path -LiteralPath $sharesPath)) {
        Write-ActionLog -Message 'Save refused: the configuration on disk could not be read and is kept unchanged' -Level WARN -Category 'Config'
        return $false
    }
    try {
        $newJson = $Config | ConvertTo-Json -Depth 10
        $existing = if (Test-Path $sharesPath) { Get-Content -Path $sharesPath -Raw -ErrorAction SilentlyContinue } else { $null }
        if ($existing -eq $newJson) {
            Write-ActionLog -Message "Save skipped: shares configuration unchanged" -Level DEBUG -Category 'Config'
            return $true
        }
        
        # Atomic write: write to temp file, then rename (prevents corruption)
        $tempPath = "$sharesPath.tmp"
        $backupPath = "$sharesPath.backup"
        
        try {
            # Write to temp file
            $newJson | Set-Content -LiteralPath $tempPath -Encoding UTF8 -Force -ErrorAction Stop
            
            # Create backup of existing config if it exists
            if (Test-Path $sharesPath) {
                Copy-Item -LiteralPath $sharesPath -Destination $backupPath -Force -ErrorAction Stop
            }
            
            # Atomic rename (overwrites destination)
            Move-Item -LiteralPath $tempPath -Destination $sharesPath -Force -ErrorAction Stop
            
            # Clean up backup on success
            if (Test-Path $backupPath) {
                Remove-Item -Path $backupPath -Force -ErrorAction SilentlyContinue
            }
            
            Write-ActionLog -Message "Saved all shares configuration (atomic write)" -Level DEBUG -Category 'Config'
            Clear-ConfigCache  # Invalidate cache after save
            return $true
        }
        catch {
            # Restore from backup if write failed
            if (Test-Path $backupPath) {
                Copy-Item -LiteralPath $backupPath -Destination $sharesPath -Force -ErrorAction Stop
                Remove-Item -Path $backupPath -Force -ErrorAction SilentlyContinue
                Write-ActionLog -Message "Restored config from backup after failed write" -Level WARN -Category 'Config'
            }
            throw
        }
        finally {
            # Clean up temp file if it still exists
            if (Test-Path $tempPath) {
                Remove-Item -Path $tempPath -Force -ErrorAction SilentlyContinue
            }
        }
    }
    catch {
        Write-ActionLog -Message "Failed to save shares config: $_" -Level ERROR -Category 'Config' -Data @{ error = ("$_") }
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("Failed to save configuration: $_") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
        }
        return $false
    }
}

function Add-ShareConfiguration {
    <#
    .SYNOPSIS
        Adds a new share to the configuration with validation
    .DESCRIPTION
        Creates a new share entry with duplicate detection and atomic save.
        Returns the created share object on success, null on failure.
    .NOTES
        - Validates drive letter availability across all shares (enabled or disabled)
        - Uses atomic save to prevent configuration corruption
        - Automatically invalidates cache after successful save
    #>
    param (
        [string]$Name,
        [string]$SharePath,
        [string]$DriveLetter,
        [string]$Username,
        [string]$Description = "",
        [bool]$Enabled = $true
    )
    
    $config = Get-CachedConfig -Force
    # Create share entry honoring the Enabled flag from callers (GUI/CLI)
    $newShare = New-ShareEntry -Name $Name -SharePath $SharePath -DriveLetter $DriveLetter -Username $Username -Description $Description -Enabled $Enabled
    
    # Check for duplicate drive letters (any state) to avoid future enablement conflicts
    $existing = $config.Shares | Where-Object { $_.DriveLetter -eq $DriveLetter }
    if ($existing) {
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("Drive letter $DriveLetter is already assigned to share '$($existing.Name)'") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Warning')
        } else {
            Write-Host "Warning: Drive $DriveLetter already assigned to '$($existing.Name)'" -ForegroundColor Yellow
        }
        Write-ActionLog -Message "Rejected duplicate drive letter assignment: $DriveLetter" -Level WARN -Category 'Config'
        return $null  # FIXED: Prevent adding duplicate drive letter
    }
    
    $config.Shares += $newShare
    if (Save-AllShares -Config $config) {
    Write-ActionLog -Message "Added new share: $Name" -Level INFO -Category 'Config'
        return $newShare
    }
    return $null
}

function Update-ShareConfiguration {
    <#
    .SYNOPSIS
        Updates an existing share by ID with validation
    .DESCRIPTION
        Safely updates share properties with conflict detection and auto-unmapping.
        Validates drive letter conflicts before applying changes.
    .NOTES
        - Prevents drive letter conflicts with other enabled shares
        - Auto-unmaps old drive if letter changed (when preference enabled)
        - Uses atomic save for configuration integrity
    #>
    param (
        [Parameter(Mandatory)]
        [string]$ShareId,
        [string]$Name,
        [string]$SharePath,
        [string]$DriveLetter,
        [string]$Username,
        [string]$Description = "",
        [bool]$Enabled
    )
    $config = Get-CachedConfig -Force
    $share = $config.Shares | Where-Object { $_.Id -eq $ShareId }
    if (-not $share) {
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("Share not found.") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Warning')
        } else {
            Write-Host "Share not found." -ForegroundColor Yellow
        }
        return $false
    }

    # If the drive letter is changing, it must not belong to another share, enabled or not: as when
    # adding a share, so enabling that share later cannot put two shares on one letter.
    $oldDriveLetter = $share.DriveLetter
    if ($DriveLetter -and $DriveLetter -ne $share.DriveLetter) {
        $conflict = $config.Shares | Where-Object { $_.Id -ne $ShareId -and $_.DriveLetter -eq $DriveLetter } | Select-Object -First 1
        if ($conflict) {
            if ($UseGUI) {
                [void](Show-GuiMessage -Message ("Drive letter $DriveLetter is already assigned to share '$($conflict.Name)'.") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Warning')
            } else {
                Write-Host "Warning: Drive $DriveLetter already assigned to '$($conflict.Name)'" -ForegroundColor Yellow
            }
            return $false
        }
    }

    # Apply updates
    if ($null -ne $Name)        { $share.Name        = $Name }
    if ($null -ne $SharePath)   { $share.SharePath   = $SharePath }
    if ($null -ne $DriveLetter) { $share.DriveLetter = $DriveLetter }
    if ($null -ne $Username)    { $share.Username    = $Username }
    if ($null -ne $Description) { $share.Description = $Description }
    if ($PSBoundParameters.ContainsKey('Enabled')) { $share.Enabled = [bool]$Enabled }

    if (Save-AllShares -Config $config) {
        try {
            # Auto-unmap old drive if drive letter changed and preference allows
            if ($DriveLetter -and $DriveLetter -ne $oldDriveLetter) {
                $autoUnmap = Get-PreferenceValue -Name "UnmapOldMapping" -Default $false -AsBoolean
                if ($autoUnmap -and (Test-Path "$oldDriveLetter`:")) {
                    Write-ActionLog -Message "Auto-unmapping previous drive $oldDriveLetter due to drive letter change to $DriveLetter" -Level DEBUG -Category 'Mapping'
                    Disconnect-NetworkShare -DriveLetter $oldDriveLetter -Silent
                }
            }
        } catch {
            Write-ActionLog -Message "Failed to auto-unmap previous drive $oldDriveLetter after letter change: $_" -Level WARN -Category 'Mapping'
        }
    Write-ActionLog -Message "Updated share: $($share.Name)" -Level INFO -Category 'Config'
        return $true
    }
    return $false
}

function Set-ShareFavorite {
    <#
    .SYNOPSIS
        Toggles favorite status for a share
    #>
    param(
        [Parameter(Mandatory)]
        [string]$ShareId,
        [Parameter(Mandatory)]
        [bool]$IsFavorite
    )
    
    $config = Get-CachedConfig -Force
    $share = $config.Shares | Where-Object { $_.Id -eq $ShareId }
    
    if ($share) {
        # Add property if missing (for shares created before this feature)
        if (-not $share.PSObject.Properties['IsFavorite']) {
            $share | Add-Member -MemberType NoteProperty -Name IsFavorite -Value $IsFavorite
        } else {
            $share.IsFavorite = $IsFavorite
        }
        
        Save-AllShares -Config $config | Out-Null
        Write-ActionLog -Message "Set favorite status for share: $($share.Name) = $IsFavorite" -Level DEBUG -Category 'Config'
        return $true
    }
    return $false
}

function Set-ShareCategory {
    <#
    .SYNOPSIS
        Sets category for a share
    #>
    param(
        [Parameter(Mandatory)]
        [string]$ShareId,
        [Parameter(Mandatory)]
        [string]$Category
    )
    
    $config = Get-CachedConfig -Force
    $share = $config.Shares | Where-Object { $_.Id -eq $ShareId }
    
    if ($share) {
        if (-not $share.PSObject.Properties['Category']) {
            $share | Add-Member -MemberType NoteProperty -Name Category -Value $Category
        } else {
            $share.Category = $Category
        }
        
        Save-AllShares -Config $config | Out-Null
        Write-ActionLog -Message "Set category for share: $($share.Name) = $Category" -Level DEBUG -Category 'Config'
        return $true
    }
    return $false
}

function Get-ShareCategories {
    <#
    .SYNOPSIS
        Gets list of all unique categories
    #>
    param([switch]$IncludeSuggestions)
    $defaults = @('General', 'Home', 'Work', 'Backups', 'Media', 'Projects')
    $config = Get-CachedConfig
    if ($config -and $config.Shares) {
        $categories = @($config.Shares | Where-Object { $_.PSObject.Properties['Category'] -and -not [string]::IsNullOrWhiteSpace($_.Category) } | Select-Object -ExpandProperty Category -Unique | Sort-Object)
        if ($IncludeSuggestions) { return @($defaults) + @($categories | Where-Object { $_ -notin $defaults }) }
        if ($categories.Count -eq 0) { return @('General') }
        return $categories
    }
    if ($IncludeSuggestions) { return $defaults }
    return @('General')
}

function Remove-ShareConfiguration {
    <#
    .SYNOPSIS
        Removes a share from configuration by ID
    #>
    param (
        [string]$ShareId
    )
    
    $config = Get-CachedConfig
    $share = $config.Shares | Where-Object { $_.Id -eq $ShareId }
    
    if (-not $share) {
        Write-Host "Share not found." -ForegroundColor Yellow
        return $false
    }
    
    $config.Shares = @($config.Shares | Where-Object { $_.Id -ne $ShareId })
    
    if (Save-AllShares -Config $config) {
    Write-ActionLog -Message "Removed share: $($share.Name)" -Level INFO -Category 'Config'
        return $true
    }
    return $false
}

function Get-ShareConfiguration {
    <#
    .SYNOPSIS
        Gets a specific share by ID or all shares
    #>
    param (
        [string]$ShareId = $null
    )
    
    $config = Get-CachedConfig
    
    # Handle null config safely
    if ($null -eq $config) {
        if ($ShareId) { return $null }
        return @()
    }
    
    # Handle null shares array
    if ($null -eq $config.Shares) {
        if ($ShareId) { return $null }
        return @()
    }
    
    if ($ShareId) {
        # When a specific ID is requested, return the single matching object
        return ($config.Shares | Where-Object { $_.Id -eq $ShareId })
    }
    
    # Always return an array when no ShareId is provided to avoid .Count/$index issues
    return @($config.Shares)
}

function Add-ConnectionHistory {
    <#
    .SYNOPSIS
        Records connection event to history
    .DESCRIPTION
        Maintains a rolling history of connection events for analytics and troubleshooting.
    #>
    param(
        [string]$ShareId,
        [string]$ShareName,
        [string]$Action,  # Connect, Disconnect, Failed
        [string]$Result,  # Success, Failed
        [string]$ErrorMessage = ""
    )
    
    try {
        $historyPath = Join-Path $baseFolder "connection_history.jsonl"
        $entry = [PSCustomObject]@{
            Timestamp = (Get-Date).ToString("o")
            ShareId = $ShareId
            ShareName = $ShareName
            Action = $Action
            Result = $Result
            ErrorMessage = $ErrorMessage
            SessionId = $script:SessionId
        }
        
        ($entry | ConvertTo-Json -Compress) | Out-File -FilePath $historyPath -Encoding UTF8 -Append
        
        # Rotate history if too large
        if (Test-Path $historyPath) {
            $lines = @(Get-Content $historyPath)
            if ($lines.Count -gt $script:CONNECTION_HISTORY_MAX) {
                $lines[-$script:CONNECTION_HISTORY_MAX..-1] | Set-Content -Path $historyPath -Encoding UTF8
            }
        }
    }
    catch {
        Write-ActionLog -Message "Failed to record connection history: $_" -Level DEBUG -Category 'History'
    }
}

function Test-ShareConnection {
    <#
    .SYNOPSIS
        Tests if a share is currently connected
    #>
    param (
        [string]$DriveLetter
    )
    
    if (Test-DrivePath -DriveLetter $DriveLetter) {
        try {
            # Verify it's actually our network share
            $drive = Get-PSDrive -Name $DriveLetter -PSProvider FileSystem -ErrorAction Stop
            return ($drive.DisplayRoot -match '^\\\\')
        }
        catch {
            # Fall through to net use below; mapped drives can be invisible to
            # the current PowerShell provider context in some sessions.
        }
    }

    try {
        $netUseOutput = Invoke-NetUseQuery -DriveLetter $DriveLetter
        if ($netUseOutput -match '(?im)^\s*Unavailable\s+') {
            return $false
        }
        if ($netUseOutput -match '(?im)^\s*Remote name\s+\\\\') {
            return $true
        }
    }
    catch {
        Write-ActionLog -Message "Failed to query mapping state for $DriveLetter - $_" -Level DEBUG -Category 'Mapping' -OncePerSeconds 30
    }

    return $false
}

function Get-CredentialForShare {
    <#
    .SYNOPSIS
        Gets credential for a specific username with automatic migration from legacy AES to DPAPI
    #>
    param (
        [string]$Username
    )
    
    if ([string]::IsNullOrWhiteSpace($Username)) { return $null }

    # Prefer JSON multi-credential store
    $store = Import-CredentialStore
    if ($store -and $store.Entries) {
        # A store edited by hand can hold the same username twice; use the first entry.
        $entry = @($store.Entries | Where-Object { $_.Username -eq $Username })[0]
        if ($entry) {
            try {
                $securePW = $null
                
                # Check encryption type and decrypt accordingly
                if ($entry.EncryptionType -eq "DPAPI") {
                    # Modern DPAPI encryption
                    $securePW = $entry.Encrypted | ConvertTo-SecureString
                } else {
                    # Legacy AES encryption - migrate to DPAPI
                    $aesKey = Get-Key
                    if ($aesKey) {
                        $securePW = $entry.Encrypted | ConvertTo-SecureString -Key $aesKey
                        
                        # Migrate to DPAPI and save
                        $entry.Encrypted = $securePW | ConvertFrom-SecureString
                        $entry.EncryptionType = "DPAPI"
                        $store | ConvertTo-Json -Depth 5 | Set-Content -Path $credentialsStorePath -Encoding UTF8 -Force
                        Write-ActionLog -Message "Migrated credential to DPAPI encryption" -Category 'Credentials'
                    } else {
                        # Try DPAPI anyway (might be legacy DPAPI without marker)
                        $securePW = $entry.Encrypted | ConvertTo-SecureString
                    }
                }
                
                if ($securePW) {
                    return New-Object System.Management.Automation.PSCredential($Username, $securePW)
                }
            } catch { 
                Write-ActionLog -Message "Failed to decrypt credential: $_" -Level WARN -Category 'Credentials' -Data @{ error = ("$_") }
            }
        }
    }
    
    # Fallback to legacy single cred file (auto-migrate if found)
    $legacy = Import-SavedCredential
    if ($legacy -and $legacy.UserName -eq $Username) { 
        # Auto-migrate to modern store
        try {
            Save-Credential -Credential $legacy
            Write-ActionLog -Message "Auto-migrated legacy credential to modern store" -Category 'Credentials'
        } catch {
            Write-ActionLog -Message "Failed to auto-migrate legacy credential: $_" -Level ERROR -Category 'Credentials' -Data @{ error = ("$_") }
        }
        return $legacy
    }

    return $null
}

function Export-ShareConfiguration {
    <#
    .SYNOPSIS
        Exports configuration to a backup file
    #>
    param (
        [string]$ExportPath
    )
    
    try {
        $config = Get-CachedConfig
        $exportData = @{
            Version = $version
            ExportDate = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
            Shares = $config.Shares
            Preferences = $config.Preferences
        }
        
        $exportData | ConvertTo-Json -Depth 10 | Set-Content -Path $ExportPath -Encoding UTF8 -Force
        Write-ActionLog -Message "Exported configuration to $ExportPath" -Category 'BackupRestore'
        return $true
    }
    catch {
        Write-ActionLog -Message "Failed to export configuration: $_" -Level ERROR -Category 'BackupRestore' -Data @{ path = $ExportPath; error = ("$_") }
        return $false
    }
}

function Import-ShareConfiguration {
    <#
    .SYNOPSIS
        Imports configuration from a backup file
    .OUTPUTS
        Returns hashtable with Success, Added, Skipped, Updated properties for merge operations
    #>
    param (
        [string]$ImportPath,
        [bool]$Merge = $false
    )
    
    if (-not (Test-Path $ImportPath)) {
        Write-Host "Import file not found: $ImportPath" -ForegroundColor Red
        return @{ Success = $false; Added = 0; Skipped = 0; Updated = 0 }
    }
    
    try {
        $json = Get-Content -Path $ImportPath -Raw
        $importData = ConvertFrom-Json $json
        
        $added = 0
        $skipped = 0
        
        # Auto-backup existing config before destructive operations (non-merge imports)
        if (-not $Merge -and (Test-Path $sharesPath)) {
            $timestamp = (Get-Date).ToString('yyyyMMdd_HHmmss')
            $autoBackupPath = Join-Path $baseFolder "shares_preimport_$timestamp.json"
            try {
                Copy-Item -Path $sharesPath -Destination $autoBackupPath -Force
                Write-ActionLog -Message "Auto-backup created before import: $autoBackupPath" -Category 'BackupRestore'
                if ($UseGUI) {
                    # Inform user about auto-backup (non-intrusive)
                    Write-ActionLog -Message "Config backed up to: $autoBackupPath" -Level INFO -Category 'BackupRestore'
                }
            }
            catch {
                Write-ActionLog -Message "Warning: Could not create auto-backup: $_" -Level WARN -Category 'BackupRestore'
                # Continue with import even if backup fails (user was warned)
            }
        }
        
        if ($Merge) {
            # Merge with existing (update duplicates, add new)
            $config = Get-CachedConfig
            
            foreach ($share in $importData.Shares) {
                # Check if duplicate exists (same SharePath OR same DriveLetter)
                $existingMatches = @($config.Shares | Where-Object {
                    $_.SharePath -eq $share.SharePath -or $_.DriveLetter -eq $share.DriveLetter
                })
                
                if ($existingMatches.Count -eq 0) {
                    # Generate new ID to avoid conflicts
                    $share.Id = [guid]::NewGuid().ToString()
                    $config.Shares += $share
                    $added++
                } else {
                    $existing = $existingMatches | Select-Object -First 1
                    if ($existingMatches.Count -gt 1) {
                        Write-ActionLog -Message "Multiple merge targets found for import share '$($share.Name)'; updating first match only" -Level WARN -Category 'BackupRestore' -Data @{ shareName = $share.Name; matchCount = $existingMatches.Count }
                    }

                    # Update existing share with imported properties (IsFavorite, Category, Description, etc.)
                    if ($share.PSObject.Properties['IsFavorite']) {
                        if (-not $existing.PSObject.Properties['IsFavorite']) {
                            $existing | Add-Member -MemberType NoteProperty -Name IsFavorite -Value $share.IsFavorite
                        } else {
                            $existing.IsFavorite = $share.IsFavorite
                        }
                    }
                    if ($share.PSObject.Properties['Category']) {
                        if (-not $existing.PSObject.Properties['Category']) {
                            $existing | Add-Member -MemberType NoteProperty -Name Category -Value $share.Category
                        } else {
                            $existing.Category = $share.Category
                        }
                    }
                    if ($share.PSObject.Properties['Description']) {
                        if (-not $existing.PSObject.Properties['Description']) {
                            $existing | Add-Member -MemberType NoteProperty -Name Description -Value $share.Description
                        } else {
                            $existing.Description = $share.Description
                        }
                    }
                    if ($share.PSObject.Properties['Enabled']) {
                        if (-not $existing.PSObject.Properties['Enabled']) {
                            $existing | Add-Member -MemberType NoteProperty -Name Enabled -Value ([bool]$share.Enabled)
                        } else {
                            $existing.Enabled = [bool]$share.Enabled
                        }
                    }
                    $skipped++
                }
            }
            
            Write-ActionLog -Message "Merged configuration: $added added, $skipped duplicates skipped" -Category 'BackupRestore' -Data @{ added = $added; skipped = $skipped }
        } else {
            # Replace existing
            $config = [PSCustomObject]@{
                Shares = $importData.Shares
                Preferences = $importData.Preferences
            }
            $added = $importData.Shares.Count
        }
        
        if (Save-AllShares -Config $config) {
            Clear-ConfigCache  # Force refresh so GUI shows imported shares immediately
            Write-ActionLog -Message "Imported configuration from $ImportPath (Merge: $Merge)" -Category 'BackupRestore' -Data @{ path = $ImportPath; merge = $Merge; added = $added }
            return @{ Success = $true; Added = $added; Skipped = $skipped; Updated = $skipped }
        }
    }
    catch {
        Write-ActionLog -Message "Failed to import configuration: $_" -Level ERROR -Category 'BackupRestore' -Data @{ path = $ImportPath; error = ("$_") }
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("Failed to import: $_") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
        }
        return @{ Success = $false; Added = 0; Skipped = 0; Updated = 0 }
    }
    
    return @{ Success = $false; Added = 0; Skipped = 0; Updated = 0 }
}

function Get-DetailedShareStatus {
    <#
    .SYNOPSIS
        Gets detailed status information for a share with diagnostics
    .DESCRIPTION
        Provides comprehensive status including connection state, host availability,
        credentials, and diagnostic information for troubleshooting.
    #>
    param (
        [Parameter(Mandatory)]
        [string]$ShareId
    )
    
    $share = Get-ShareConfiguration -ShareId $ShareId
    if (-not $share) { 
        Write-ActionLog -Message "Get-DetailedShareStatus: Share not found: $ShareId" -Level WARN -Category 'Status'
        return $null 
    }
    
    $hostState = Get-ShareHostState -SharePath $share.SharePath
    $status = [PSCustomObject]@{
        Share = $share
        IsConnected = Test-ShareConnection -DriveLetter $share.DriveLetter
        HostOnline = $hostState.State -eq 'Online'
        HasCredentials = $null -ne (Get-CredentialForShare -Username $share.Username)
        DriveAvailable = -not (Test-Path "$($share.DriveLetter):")
    }
    
    # Determine issue if not connected
    if (-not $status.IsConnected) {
        if (-not $status.HostOnline) {
            $status | Add-Member -NotePropertyName Issue -NotePropertyValue $hostState.Message
        } elseif (-not $status.HasCredentials) {
            $status | Add-Member -NotePropertyName Issue -NotePropertyValue "No credentials available"
        } elseif (-not $status.DriveAvailable) {
            $status | Add-Member -NotePropertyName Issue -NotePropertyValue "Drive letter in use by another resource"
        } else {
            $status | Add-Member -NotePropertyName Issue -NotePropertyValue "Unknown - may need to reconnect"
        }
    } else {
        $status | Add-Member -NotePropertyName Issue -NotePropertyValue "None"
    }
    
    return $status
}

function Get-ShareCredentialDiagnostics {
    <#
    .SYNOPSIS
        Finds likely Windows SMB credential conflict risks in configured shares.
    #>
    $config = Get-CachedConfig -Force
    $shares = @()
    if ($config -and $config.Shares) {
        $shares = @($config.Shares | Where-Object { $_.Enabled })
    }

    $serverMap = @{}
    foreach ($share in @($shares | Where-Object { $_.Enabled })) {
        if (-not $share.SharePath -or $share.SharePath -notmatch '^\\\\([^\\]+)') { continue }
        $server = "\\$($Matches[1])"
        $key = $server.ToLowerInvariant()
        if (-not $serverMap.ContainsKey($key)) {
            $serverMap[$key] = @{
                Server = $server
                Usernames = @{}
                Shares = @()
            }
        }
        $username = if ($share.Username) { [string]$share.Username } else { "" }
        if (-not $serverMap[$key].Usernames.ContainsKey($username)) {
            $serverMap[$key].Usernames[$username] = 0
        }
        $serverMap[$key].Usernames[$username]++
        $serverMap[$key].Shares += $share.Name
    }

    $diagnostics = @()
    foreach ($entry in $serverMap.Values) {
        $usernames = @($entry.Usernames.Keys | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        if ($usernames.Count -gt 1) {
            $diagnostics += [PSCustomObject]@{
                Server = $entry.Server
                Issue = "MultipleConfiguredUsernames"
                Detail = "Windows may reject multiple credentials for the same SMB server."
                Usernames = ($usernames -join ', ')
                Shares = ($entry.Shares -join ', ')
            }
        }
    }

    return @($diagnostics)
}

function Convert-LegacyConfig {
    <#
    .SYNOPSIS
        Migrates old single-share config to new multi-share format
    #>
    $oldConfig = Import-ShareConfig
    if (-not $oldConfig) { return }
    
    # Check if already migrated
    $newConfig = Import-AllShares
    if ($newConfig.Shares.Count -gt 0) { return }
    
    Write-ActionLog -Message "Migrating legacy configuration to v2.0 format" -Category 'Migration'
    
    # Create share entry from old config
    if ($oldConfig.SharePath -and $oldConfig.DriveLetter) {
        $share = New-ShareEntry `
            -Name "Primary Share" `
            -SharePath $oldConfig.SharePath `
            -DriveLetter $oldConfig.DriveLetter `
            -Username $oldConfig.Username `
            -Description "Migrated from v1.x"
        
        $newConfig.Shares += $share
        
        # Migrate preferences
        if ($oldConfig.Preferences) {
            $newConfig.Preferences.UnmapOldMapping = $oldConfig.Preferences.UnmapOldMapping
            $newConfig.Preferences.PreferredMode = $oldConfig.Preferences.PreferredMode
            if ($oldConfig.Preferences.PSObject.Properties['PersistentMapping']) {
                $newConfig.Preferences.PersistentMapping = $oldConfig.Preferences.PersistentMapping
            }
        }
        
        Save-AllShares -Config $newConfig | Out-Null
        
        # Backup and remove old config
        $backupPath = "$configPath.v1.backup"
        Copy-Item $configPath $backupPath -Force
        Remove-Item $configPath -Force -ErrorAction SilentlyContinue
        Write-ActionLog -Message "Legacy config backed up to $backupPath and removed" -Category 'Migration'
        
        # Clean up old single-credential file if it exists
        $oldCredPath = Join-Path $baseFolder "cred.txt"
        if (Test-Path $oldCredPath) {
            $oldCredBackup = "$oldCredPath.v1.backup"
            Copy-Item $oldCredPath $oldCredBackup -Force
            Remove-Item $oldCredPath -Force -ErrorAction SilentlyContinue
            Write-ActionLog -Message "Legacy cred.txt backed up and removed" -Category 'Migration'
        }
        
        # Note: key.bin is kept for legacy credential decryption compatibility
        
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("Your configuration has been upgraded to v2.0 format.`n`nYou can now manage multiple network shares!`n`nOld files backed up to *.v1.backup and removed.") -Title ("Share Manager v$version - Upgraded") -Buttons 'OK' -Icon 'Information')
        } else {
            Write-Host "`nConfiguration upgraded to v2.0 format!" -ForegroundColor Green
            Write-Host "You can now manage multiple shares." -ForegroundColor Cyan
            Write-Host "Old files backed up to *.v1.backup and removed`n" -ForegroundColor Gray
        }
    }
}

function Import-ShareConfig {
    if (Test-Path $configPath) {
        try {
            $json = Get-Content -Path $configPath -Raw
            $cfg  = ConvertFrom-Json $json
            if (-not $cfg.PSObject.Properties['Preferences']) {
                $cfg | Add-Member -MemberType NoteProperty -Name Preferences -Value (New-DefaultConfigTemplate).Preferences
            }
            # Add PersistentMapping if missing
            if (-not $cfg.Preferences.PSObject.Properties['PersistentMapping']) {
                $cfg.Preferences | Add-Member -MemberType NoteProperty -Name PersistentMapping -Value $false
            }
            return $cfg
        }
        catch {
            if ($UseGUI) {
                [void](Show-GuiMessage -Message ("Config is invalid and will be recreated.") -Title ("Config Error") -Buttons 'OK' -Icon 'Warning')
            }
            else {
                Write-Host "Warning: Config invalid; recreating." -ForegroundColor Yellow
            }
            Remove-Item $configPath -Force -ErrorAction SilentlyContinue
        }
    }
    return $null
}

#endregion
