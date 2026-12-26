#region Network Checks and Mapping

function ConvertTo-UncPathInput {
    <# .SYNOPSIS
        Turns what people type or paste into \\server\share form. Repairs only what has one meaning:
        quotes, smb:// and file:// links, forward slashes, missing or extra backslashes and a trailing
        backslash. Path is the result; Suggestion is offered for a stray backtick before the server.
    #>
    param([string]$Path)
    $value = ([string]$Path).Trim()
    if ($value.Length -ge 2 -and (($value[0] -eq '"' -and $value[$value.Length - 1] -eq '"') -or
        ($value[0] -eq "'" -and $value[$value.Length - 1] -eq "'"))) {
        $value = $value.Substring(1, $value.Length - 2).Trim()
    }
    if ($value) {
        # smb://nas/share (macOS, Linux, NAS web pages) and file://nas/share (browsers).
        $value = $value -replace '^(?i)(smb|cifs|file):(?=[\\/])', ''
        $value = $value.Replace('/', '\')
        # Exactly two backslashes before the server, single ones between parts, none at the end.
        $value = '\\' + (($value.TrimStart('\') -replace '\\{2,}', '\').TrimEnd('\'))
        if ($value -eq '\\') { $value = '' }
    }
    $suggestion = $null
    # Only repair the accidental backtick/separator before the server, never path components.
    if ($value.StartsWith('\\`\')) { $suggestion = '\\' + $value.Substring(4) }
    [PSCustomObject]@{ Path = $value; Suggestion = $suggestion }
}

function Resolve-GuiUncPathInput {
    param([string]$Path)
    $inputPath = ConvertTo-UncPathInput -Path $Path
    if ($inputPath.Suggestion) {
        $answer = (Show-GuiMessage -Message ("There is a stray backtick and separator before the server name. Use this path instead?`n`n$($inputPath.Suggestion)") -Title ('Confirm Network Path') -Buttons 'YesNo' -Icon 'Question')
        if ($answer -ne [System.Windows.Forms.DialogResult]::Yes) { return $null }
        $inputPath.Path = $inputPath.Suggestion
    }
    $validation = Get-UncPathValidation -Path $inputPath.Path
    if (-not $validation.Valid -and $validation.Suggestion) {
        $answer = (Show-GuiMessage -Message ("$($validation.Message) Use this path instead?`n`n$($validation.Suggestion)") -Title ('Confirm Network Path') -Buttons 'YesNo' -Icon 'Question')
        if ($answer -eq [System.Windows.Forms.DialogResult]::Yes) { return $validation.Suggestion }
        return $null
    }
    if (-not $validation.Valid) {
        [void](Show-GuiMessage -Message ($validation.Message) -Title ('Invalid Network Path') -Buttons 'OK' -Icon 'Warning')
        return $null
    }
    return $inputPath.Path
}

function Test-ValidUncPath {
    <#
    .SYNOPSIS
        Validates UNC path format
    .DESCRIPTION
        Checks if path is a valid UNC format: \\server\share
        Server name must be at least 2 characters, share name at least 1 character
    #>
    param ([string]$Path)
    
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    
    # Valid UNC: \\servername\sharename with optional subfolders
    # Server: 2+ chars, Share: 1+ chars
    if ($Path -notmatch '^\\\\([^\\]{2,})\\[^\\]+(\\[^\\]+)*\\?$') { return $false }
    $server = $Matches[1]
    if ($server -match '[\s/:*?"<>|]') { return $false }
    if ($server.Contains('..')) { return $false }
    if ($server -match '^[0-9.]+$' -and $server.Contains('.')) {
        if ($server -notmatch '^(\d{1,3}\.){3}\d{1,3}$') { return $false }
        foreach ($octet in $server.Split('.')) {
            if ([int]$octet -gt 255) { return $false }
        }
    }
    return $true
}

function Resolve-ShareHostAddress {
    <# .SYNOPSIS
        The IP addresses of the server in a share path, or the address itself. Empty when the name is
        not found or the lookup takes too long.
    #>
    param([Parameter(Mandatory = $true)][string]$HostName, [int]$TimeoutMs = 5000)
    # Windows writes IPv6 addresses in paths as fe80--1.ipv6-literal.net (s before a scope number).
    $literal = if ($HostName -match '^(.+)\.ipv6-literal\.net$') { $Matches[1] -replace 's(?=\d+$)', '%' -replace '-', ':' } else { $HostName }
    $parsed = $null
    # TryParse also reads a plain number as an address, but a server can be named 123.
    if ($literal -match '^(\d{1,3}\.){3}\d{1,3}$|:' -and [System.Net.IPAddress]::TryParse($literal, [ref]$parsed)) { return $parsed }
    try {
        $lookup = [System.Net.Dns]::GetHostAddressesAsync($HostName)
        if ($lookup.Wait($TimeoutMs)) { return @($lookup.Result) }
        Write-ActionLog -Message "Name lookup took longer than $TimeoutMs ms: $HostName" -Level DEBUG -Category 'Network'
    } catch {
        Write-ActionLog -Message "Name lookup failed for ${HostName}: $($_.Exception.GetBaseException().Message)" -Level DEBUG -Category 'Network'
    }
}

function Test-ShareHostPort {
    <# .SYNOPSIS
        Whether one of the addresses accepts a connection on one of the ports. Tries all of them at
        the same time, so an address that does not answer does not hold up the others.
    #>
    param([Parameter(Mandatory = $true)][System.Net.IPAddress[]]$Address, [int[]]$Port = @(445, 139), [int]$TimeoutMs = 3000)
    $clients = New-Object System.Collections.Generic.List[System.Net.Sockets.TcpClient]
    $pending = New-Object System.Collections.Generic.List[System.Threading.Tasks.Task]
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        foreach ($ip in @($Address | Select-Object -First 8)) {
            foreach ($number in $Port) {
                try {
                    $client = New-Object System.Net.Sockets.TcpClient -ArgumentList $ip.AddressFamily
                    $clients.Add($client)
                    $pending.Add($client.ConnectAsync($ip, $number))
                } catch {
                    Write-ActionLog -Message "Port check could not start: $($_.Exception.Message)" -Level DEBUG -Category 'Network'
                }
            }
        }
        while ($pending.Count -gt 0) {
            $remaining = $TimeoutMs - [int]$timer.ElapsedMilliseconds
            if ($remaining -le 0) { return $false }
            $index = [System.Threading.Tasks.Task]::WaitAny($pending.ToArray(), $remaining)
            if ($index -lt 0) { return $false }
            if ($pending[$index].Status -eq [System.Threading.Tasks.TaskStatus]::RanToCompletion) { return $true }
            $pending.RemoveAt($index)
        }
        return $false
    } finally {
        foreach ($client in $clients) { $client.Close() }
    }
}

function Test-ShareFolder {
    <# .SYNOPSIS
        Whether Windows can open a share path, asked in a separate process that is stopped after the
        timeout. For paths that do not use Windows file sharing, such as WebDAV and Remote Desktop drives.
    #>
    param([Parameter(Mandatory = $true)][string]$SharePath, [int]$TimeoutSeconds = 3)
    $job = $null
    try {
        $job = Start-Job -ScriptBlock { param($Path) Test-Path -LiteralPath $Path } -ArgumentList $SharePath
        if (Wait-Job -Job $job -Timeout $TimeoutSeconds) { return [bool](Receive-Job -Job $job -ErrorAction SilentlyContinue) }
    } catch {
        Write-ActionLog -Message "Share folder check failed: $_" -Level DEBUG -Category 'Network'
    } finally {
        if ($job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
    }
    return $false
}

function Get-ShareHostState {
    <#
    .SYNOPSIS
        Whether the server of a share can be reached, and if not, why. Returns State, Reachable (a
        connection attempt makes sense) and Message (for the user; $null when online).
    .DESCRIPTION
        Online: the server accepts file sharing connections (TCP port 445, or 139 on old devices).
        NoFileSharing: the server answers a ping but not those ports. Windows can still have another
        way in, such as SMB over QUIC, so one attempt is worthwhile.
        Unreachable: nothing answers. NameNotFound: the server name has no address.
    #>
    param([string]$SharePath)
    $newState = { param($State, $Reachable, $Message) [PSCustomObject]@{ State = $State; Reachable = $Reachable; Message = $Message } }
    if (-not (Test-ValidUncPath -Path $SharePath) -or $SharePath -notmatch '^\\\\([^\\]+)\\') {
        return (& $newState 'InvalidPath' $false 'The share path is not valid. Use \\server\share.')
    }
    $shareHost = $Matches[1]
    $timeout = [Math]::Min(30, [Math]::Max(1, (Get-PreferenceValue -Name 'UncProbeTimeoutSeconds' -Default 3 -AsInteger)))

    # \\server@SSL\share is WebDAV, which uses web ports.
    $addresses = @(if (-not $shareHost.Contains('@')) { Resolve-ShareHostAddress -HostName $shareHost -TimeoutMs ([Math]::Max(5, $timeout) * 1000) })
    if ($addresses.Count -eq 0) {
        # Names such as \\tsclient (Remote Desktop) belong to Windows itself and have no address.
        if (Test-ShareFolder -SharePath $SharePath -TimeoutSeconds $timeout) { return (& $newState 'Online' $true $null) }
        if ($shareHost.Contains('@')) { return (& $newState 'Unreachable' $false 'The server does not answer. Check that it is on, and that you are on the right network or VPN.') }
        return (& $newState 'NameNotFound' $false 'The server name was not found. Check the spelling, and that you are on the right network or VPN.')
    }

    # The ping runs at the same time as the port check, and only explains a failure.
    $ping = New-Object System.Net.NetworkInformation.Ping
    try {
        $reply = $null
        # Windows PowerShell hands the reply to the window of this thread, if there is one, which cannot
        # take it while this function waits. Without a context the reply comes in on its own.
        $context = [System.Threading.SynchronizationContext]::Current
        [System.Threading.SynchronizationContext]::SetSynchronizationContext($null)
        try { $reply = $ping.SendPingAsync($addresses[0], $timeout * 1000) }
        catch { Write-ActionLog -Message "Ping could not start: $($_.Exception.Message)" -Level DEBUG -Category 'Network' }
        finally { [System.Threading.SynchronizationContext]::SetSynchronizationContext($context) }
        if (Test-ShareHostPort -Address $addresses -TimeoutMs ($timeout * 1000)) { return (& $newState 'Online' $true $null) }
        $answers = $false
        try { $answers = $reply -and $reply.Wait($timeout * 1000) -and $reply.Result.Status -eq [System.Net.NetworkInformation.IPStatus]::Success }
        catch { Write-ActionLog -Message "Ping failed: $($_.Exception.GetBaseException().Message)" -Level DEBUG -Category 'Network' }
    } finally { $ping.Dispose() }
    if ($answers) {
        return (& $newState 'NoFileSharing' $true 'The server is on, but does not accept file sharing connections (port 445). Check that file sharing is on and that no firewall blocks it.')
    }
    return (& $newState 'Unreachable' $false 'The server does not answer. Check that it is on, and that you are on the right network or VPN.')
}

function Test-DrivePath {
    param([string]$DriveLetter)

    return (Test-Path "$DriveLetter`:")
}

function Invoke-NetUseDelete {
    param([string]$DriveLetter)

    $output = cmd /c "net use `"${DriveLetter}:`" /delete /y" 2>&1
    return [PSCustomObject]@{
        Output = ($output | Out-String)
        ExitCode = $LASTEXITCODE
    }
}

function Invoke-NetUseQuery {
    param([string]$DriveLetter)

    return (net use "$DriveLetter`:" 2>&1 | Out-String)
}

function Get-NativeNetworkSource {
    <# .SYNOPSIS
        C# for mapping drives and saving Windows credentials through the Windows API. Programs such as
        net use and cmdkey take the password as a command-line argument, which other programs of the
        same user (and process auditing) can read; these calls keep it in memory. The AutoMap logon
        script embeds the same source.
    #>
    return @"
using System;
using System.Runtime.InteropServices;
public static class ShareManagerNetwork {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private class NetResource {
        public int Scope; public int Type; public int DisplayType; public int Usage;
        public string LocalName; public string RemoteName; public string Comment; public string Provider;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct Credential {
        public int Flags; public int Type; public string TargetName; public string Comment;
        public int LastWrittenLow; public int LastWrittenHigh; public int CredentialBlobSize; public IntPtr CredentialBlob;
        public int Persist; public int AttributeCount; public IntPtr Attributes;
        public string TargetAlias; public string UserName;
    }
    [DllImport("mpr.dll", CharSet = CharSet.Unicode)]
    private static extern int WNetAddConnection2W(NetResource resource, string password, string userName, int flags);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CredWriteW(ref Credential credential, int flags);

    // Maps a disk resource. Empty user name and password use the signed-in identity.
    // remember: CONNECT_UPDATE_PROFILE, so Windows restores the drive at logon.
    public static int AddConnection(string localName, string remoteName, string userName, string password, bool remember) {
        NetResource resource = new NetResource();
        resource.Type = 1;
        resource.LocalName = localName;
        resource.RemoteName = remoteName;
        return WNetAddConnection2W(resource,
            String.IsNullOrEmpty(password) ? null : password,
            String.IsNullOrEmpty(userName) ? null : userName,
            remember ? 1 : 0);
    }

    // Saves a domain password credential with enterprise persistence, as cmdkey /add does.
    public static int WriteDomainCredential(string target, string userName, string password) {
        IntPtr blob = Marshal.StringToCoTaskMemUni(password);
        try {
            Credential credential = new Credential();
            credential.Type = 2;
            credential.TargetName = target;
            credential.UserName = userName;
            credential.CredentialBlob = blob;
            credential.CredentialBlobSize = password.Length * 2;
            credential.Persist = 3;
            return CredWriteW(ref credential, 0) ? 0 : Marshal.GetLastWin32Error();
        } finally {
            Marshal.ZeroFreeCoTaskMemUnicode(blob);
        }
    }
}
"@
}

function Invoke-NativeDriveMapping {
    <# .SYNOPSIS
        Maps a drive through the Windows API, so the password is not on a command line. Mapping jobs
        run it in their own process, so it loads the API itself from -Source.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingUsernameAndPasswordParams', '',
        Justification='Internal mapping boundary; the password goes to the Windows API in memory.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '',
        Justification='Internal mapping boundary; the password goes to the Windows API in memory.')]
    param([string]$Drive, [string]$Share, [string]$Username, [string]$Password, [bool]$Remember, [string]$Source)
    try {
        if (-not ('ShareManagerNetwork' -as [type])) { Add-Type -TypeDefinition $Source -ErrorAction Stop }
    } catch {
        # Locked-down PowerShell (Constrained Language Mode, application control) cannot load the API.
        # Map with net use as before, so drives still connect there.
        $arguments = @($Drive, $Share)
        if ($Password) { $arguments += @("/USER:$Username", $Password) }
        $arguments += $(if ($Remember) { '/PERSISTENT:YES' } else { '/PERSISTENT:NO' })
        $netOutput = & net.exe use @arguments 2>&1
        return [PSCustomObject]@{ Output = ($netOutput | Out-String); ExitCode = $LASTEXITCODE; Fallback = $true }
    }
    $code = [ShareManagerNetwork]::AddConnection($Drive, $Share, $Username, $Password, $Remember)
    # The same wording as net use, so error classification keeps working.
    $output = if ($code -eq 0) { 'The command completed successfully.' } else { "System error $code has occurred. $((New-Object System.ComponentModel.Win32Exception($code)).Message)" }
    return [PSCustomObject]@{ Output = $output; ExitCode = $code }
}

function Invoke-NetUseWithCredential {
    <# .SYNOPSIS
        Maps a drive with explicit credentials in a separate process, so a hanging server cannot block
        Share Manager past the timeout.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingUsernameAndPasswordParams', '',
        Justification='Internal mapping boundary requires separate string arguments for explicit native credentials.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '',
        Justification='The password crosses into the mapping process as a job argument, not a command line.')]
    param(
        [string]$DriveLetter,
        [string]$SharePath,
        [string]$Username,
        [string]$Password,
        [string]$PersistentFlag,
        [int]$TimeoutSeconds
    )

    $job = $null
    try {
        # The job receives the mapping function as text: it runs in another process.
        $job = Start-Job -ScriptBlock {
            param($mapText, $source, $drive, $share, $username, $password, $remember)
            $map = [scriptblock]::Create($mapText)
            & $map -Drive "$drive`:" -Share $share -Username $username -Password $password -Remember $remember -Source $source
        } -ArgumentList (Get-Command Invoke-NativeDriveMapping).ScriptBlock.ToString(), (Get-NativeNetworkSource), $DriveLetter, $SharePath, $Username, $Password, ($PersistentFlag -eq '/PERSISTENT:YES')

        $completed = Wait-Job -Job $job -Timeout $TimeoutSeconds
        if ($completed) {
            $jobResult = Receive-Job -Job $job -ErrorAction SilentlyContinue
            if ($jobResult) {
                return [PSCustomObject]@{
                    Output = $jobResult.Output
                    ExitCode = [int]$jobResult.ExitCode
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

function Invoke-CmdKeyDelete {
    param([string]$Target)

    cmdkey /delete:$Target 2>&1 | Out-Null
    return $LASTEXITCODE
}

function Save-WindowsCredential {
    <# .SYNOPSIS
        Saves a server password in Windows Credential Manager, as cmdkey /add does, without putting
        the password on a command line. Returns ExitCode (0 or the Windows error) and Output.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingUsernameAndPasswordParams', '',
        Justification='Internal credential boundary; the password goes to the Windows API in memory.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '',
        Justification='Internal credential boundary; the password goes to the Windows API in memory.')]
    param(
        [string]$Target,
        [string]$Username,
        [string]$Password
    )

    try {
        if (-not ('ShareManagerNetwork' -as [type])) { Add-Type -TypeDefinition (Get-NativeNetworkSource) }
        $code = [ShareManagerNetwork]::WriteDomainCredential($Target, $Username, $Password)
        $output = if ($code -eq 0) { 'Credential saved.' } else { (New-Object System.ComponentModel.Win32Exception($code)).Message }
        return [PSCustomObject]@{ Output = $output; ExitCode = $code }
    } catch {
        return [PSCustomObject]@{ Output = "Credential could not be saved: $($_.Exception.Message)"; ExitCode = 1 }
    }
}

function Get-CredentialTargetsForSharePath {
    <# .SYNOPSIS
        The Credential Manager target for a share: the bare server name, which Windows uses when it
        reconnects the drive. Windows rejects "\\server" as a target (error 87).
    #>
    param([string]$SharePath)

    if ($SharePath -match '^\\\\([^\\]+)') {
        return @($Matches[1])
    }
    return @($SharePath)
}

function Get-MappingFailure {
    <# .SYNOPSIS
        What a failed mapping means, from the Windows error code (or the code in net use output):
        ErrorType, a message for the user, and whether another attempt can help. A wrong password is
        not tried again: repeated failed sign-ins can lock the account.
    #>
    param([int]$ExitCode, [string]$Output)
    $code = $ExitCode
    if ($Output -match '(?:System error|error)\s+(\d+)') { $code = [int]$Matches[1] }
    switch ($code) {
        { $_ -in @(86, 1326) } { return [PSCustomObject]@{ ErrorType = 'Authentication'; Retry = $false; Message = 'Authentication failed. Verify username and password are correct.' } }
        { $_ -in @(1330, 1331, 1793, 1907, 1909) } {
            $reason = switch ($code) {
                1330 { 'its password has expired' }
                1331 { 'the account is disabled' }
                1793 { 'the account has expired' }
                1907 { 'its password must be changed first' }
                1909 { 'the account is locked out' }
            }
            return [PSCustomObject]@{ ErrorType = 'AccountProblem'; Retry = $false; Message = "The server refused this account: $reason. Check the account on the server, then try again." }
        }
        5 { return [PSCustomObject]@{ ErrorType = 'AccessDenied'; Retry = $false; Message = 'Access denied. This account has no permission for the share.' } }
        53 { return [PSCustomObject]@{ ErrorType = 'PathNotFound'; Retry = $true; Message = 'Network path not found. Verify the share path is correct and accessible.' } }
        67 { return [PSCustomObject]@{ ErrorType = 'InvalidPath'; Retry = $false; Message = 'The share was not found on the server. Check the share name in the path.' } }
        1219 { return [PSCustomObject]@{ ErrorType = 'MultipleConnections'; Retry = $false; Message = 'Multiple connections to server not allowed with different credentials. Disconnect other shares from this server first.' } }
        { $_ -in @(85, 1202) } { return [PSCustomObject]@{ ErrorType = 'DriveInUse'; Retry = $false; Message = 'Drive letter already in use by another resource.' } }
        { $_ -in @(121, 1203, 1231, 1460) } { return [PSCustomObject]@{ ErrorType = 'NetworkTimeout'; Retry = $true; Message = 'Network timeout or server busy. Verify server is online and try again.' } }
    }
    if ($Output -match 'Logon failure|password is not correct') { return [PSCustomObject]@{ ErrorType = 'Authentication'; Retry = $false; Message = 'Authentication failed. Verify username and password are correct.' } }
    if ($Output -match 'timed out') { return [PSCustomObject]@{ ErrorType = 'NetworkTimeout'; Retry = $true; Message = 'Network timeout or server busy. Verify server is online and try again.' } }
    return [PSCustomObject]@{ ErrorType = 'Unknown'; Retry = $true; Message = $null }
}

function Connect-NetworkShare {
    param (
        [string]$SharePath,
        [string]$DriveLetter,
        [System.Management.Automation.PSCredential]$Credential,
        [switch]$Silent,
        [switch]$ReturnStatus
    )

    # Get preferences using helper functions
    $persistent = Get-PreferenceValue -Name "PersistentMapping" -Default $false -AsBoolean
    $autoUnmap = Get-PreferenceValue -Name "UnmapOldMapping" -Default $false -AsBoolean
    $persistentFlag = if ($persistent) { "/PERSISTENT:YES" } else { "/PERSISTENT:NO" }

    if (Test-DrivePath -DriveLetter $DriveLetter) {
        # Auto-unmap if preference is set
        if ($autoUnmap) {
            try {
                Invoke-NetUseDelete -DriveLetter $DriveLetter | Out-Null
                if (-not $Silent -and -not $UseGUI) {
                    Write-Host "  Unmapped existing drive $DriveLetter" -ForegroundColor Gray
                }
            } catch {
                Write-ActionLog -Message "Auto-unmap failed for drive ${DriveLetter}: $($_)" -Level 'WARN' -Category 'Mapping' -OncePerSeconds 60
            }
        } else {
            if ($UseGUI -and -not $Silent) {
                [void](Show-GuiMessage -Message ("Drive $DriveLetter is already in use.") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Warning')
            }
            elseif (-not $UseGUI) {
                Write-Host "Drive $DriveLetter is already mapped. Unmap it first." -ForegroundColor Yellow
            }
            if ($ReturnStatus) {
                return @{ Success = $false; ErrorType = "DriveInUse"; ErrorMessage = "Drive already mapped" }
            }
            return
        }
    }

    $hostState = Get-ShareHostState -SharePath $SharePath
    if (-not $hostState.Reachable) {
        if ($UseGUI -and -not $Silent) {
            [void](Show-GuiMessage -Message $hostState.Message -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Warning')
        }
        elseif (-not $UseGUI) {
            Write-Host $hostState.Message -ForegroundColor Yellow
        }
        Write-ActionLog -Message "Skipped mapping $DriveLetter -> $SharePath ($($hostState.State))" -Level DEBUG
        if ($ReturnStatus) {
            return @{ Success = $false; ErrorType = $hostState.State; ErrorMessage = $hostState.Message }
        }
        return
    }

    $target = $null
    $plainPassword = $null
    try {
        $user = $Credential.UserName
        $bstrPtr = [IntPtr]::Zero

        try {
            # Securely extract password for mapping command.
            $bstrPtr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Credential.Password)
            $plainPassword = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstrPtr)
        }
        finally {
            # CRITICAL: Always zero and free the BSTR to prevent password leaks.
            if ($bstrPtr -ne [IntPtr]::Zero) {
                [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstrPtr)
            }
        }

        if ($persistent) {
            $credentialTargets = @(Get-CredentialTargetsForSharePath -SharePath $SharePath)

            foreach ($target in $credentialTargets) {
                # Matching usernames do not establish that the stored password is current.
                $cmdkeyResult = Save-WindowsCredential -Target $target -Username $user -Password $plainPassword
                if ($cmdkeyResult.ExitCode -ne 0) {
                    Write-ActionLog -Message "Credential Manager update failed (exit code: $($cmdkeyResult.ExitCode)); continuing with supplied mapping credentials" -Level WARN -Category 'Credentials'
                }
            }
        }
        
        $netUseTimeout = Get-PreferenceValue -Name "NetUseTimeoutSeconds" -Default 15 -AsInteger
        if ($netUseTimeout -lt 5) { $netUseTimeout = 5 }
        if ($netUseTimeout -gt 120) { $netUseTimeout = 120 }

        # Enhanced retry logic with exponential backoff
        # A server without file sharing gets one attempt: Windows may know another way in.
        $maxAttempts = if ($hostState.State -eq 'NoFileSharing') { 1 } else { $script:MAX_CONNECTION_RETRIES }
        $mapped = $false
        $lastError = $null
        
        for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
            if ($attempt -gt 1) {
                $backoff = [math]::Pow($script:CONNECTION_RETRY_BACKOFF_BASE, $attempt - 1)  # 2s, 4s, 8s
                Write-ActionLog -Message "Retry attempt $attempt/$maxAttempts after ${backoff}s delay" -Level DEBUG -Category 'Mapping'
                Start-Sleep -Seconds $backoff
            }
            
            $netResult = $null
            $netExitCode = 1

            $netUseResult = Invoke-NetUseWithCredential `
                -DriveLetter $DriveLetter `
                -SharePath $SharePath `
                -Username $user `
                -Password $plainPassword `
                -PersistentFlag $persistentFlag `
                -TimeoutSeconds $netUseTimeout
            $netResult = $netUseResult.Output
            $netExitCode = [int]$netUseResult.ExitCode

            if ($netExitCode -eq 0) {
                $mapped = $true
                break
            } else {
                $lastError = $netResult | Out-String
                $failure = Get-MappingFailure -ExitCode $netExitCode -Output $lastError
                $errorType = $failure.ErrorType

                Write-ActionLog -Message "Mapping attempt $attempt failed: $errorType" -Level WARN -Category 'Mapping' -Data @{ 
                    attempt = $attempt
                    errorType = $errorType
                    exitCode = $netExitCode
                }
                # Another attempt cannot fix these, and failed sign-ins can lock the account.
                if (-not $failure.Retry) { break }
            }
        }

        if ($mapped) {
            # Verify connection by checking net use output matches expected share path
            $verified = $false
            try {
                $netUseOutput = Invoke-NetUseQuery -DriveLetter $DriveLetter
                if ($netUseOutput -match "Remote name\s+(.+)") {
                    $remotePath = $Matches[1].Trim()
                    if ($remotePath -eq $SharePath) {
                        $verified = $true
                        Write-ActionLog -Message "Connection verified: $DriveLetter -> $SharePath" -Level DEBUG -Category 'Mapping'
                    } else {
                        Write-ActionLog -Message "Connection mismatch: Expected $SharePath, got $remotePath" -Level WARN -Category 'Mapping'
                    }
                }
            } catch {
                Write-ActionLog -Message "Connection verification failed: $_" -Level WARN -Category 'Mapping'
            }
            
            # Update connection statistics
            try {
                $config = Get-CachedConfig -Force
                $shareObj = $config.Shares | Where-Object { $_.DriveLetter -eq $DriveLetter }
                if ($shareObj) {
                    # Increment connection count
                    if (-not $shareObj.PSObject.Properties['ConnectionCount']) {
                        $shareObj | Add-Member -MemberType NoteProperty -Name ConnectionCount -Value 1
                    } else {
                        $shareObj.ConnectionCount++
                    }
                    
                    # Clear last error
                    if ($shareObj.PSObject.Properties['LastError']) {
                        $shareObj.LastError = $null
                    }
                    
                    Save-AllShares -Config $config | Out-Null
                    
                    # Record to history
                    Add-ConnectionHistory -ShareId $shareObj.Id -ShareName $shareObj.Name -Action "Connect" -Result "Success"
                }
            } catch {
                Write-ActionLog -Message "Failed to update connection stats: $_" -Level DEBUG -Category 'Mapping'
            }
            
            # Sync drive label
            try {
                $syncLabel = Get-PreferenceValue -Name "SyncShareNameToDriveLabel" -Default $true -AsBoolean
                if ($syncLabel) {
                    $cfg = Get-CachedConfig
                    $shareObj = $null
                    if ($cfg -and $cfg.Shares) {
                        $shareObj = $cfg.Shares | Where-Object { $_.DriveLetter -eq $DriveLetter }
                    }
                    $label = if ($shareObj -and $shareObj.Name) { $shareObj.Name } else { $null }
                    if ($label) {
                        Set-MappedDriveLabel -DriveLetter $DriveLetter -SharePath $SharePath -Label $label
                    }
                }
            } catch {
                Write-ActionLog -Message "Failed to sync drive label for $DriveLetter - $_" -Level WARN -Category 'Mapping'
            }

            Write-ActionLog -Message "Mapped $DriveLetter to $SharePath" -Level INFO -Category 'Mapping'
            
            if ($ReturnStatus) {
                return @{ Success = $true; ErrorType = $null; Verified = $verified }
            }
        }
        else {
            # Classify final error for user message
            if ($hostState.State -eq 'NoFileSharing' -and $failure.Retry) {
                # Windows only reports a missing path or a timeout; the server check knows why.
                $failure = [PSCustomObject]@{ ErrorType = $hostState.State; Retry = $true; Message = $hostState.Message }
            }
            $errorType = $failure.ErrorType
            $errorMsg = if ($failure.Message) { $failure.Message } else { "Connection failed after $([Math]::Min($attempt, $maxAttempts)) attempts. Check path and credentials." }

            if ($UseGUI -and -not $Silent) {
                [void](Show-GuiMessage -Message ($errorMsg) -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
            }
            elseif (-not $UseGUI -and -not $Silent) {
                Write-Host "Failed to map drive: $errorMsg" -ForegroundColor Red
            }
            Write-ActionLog -Message "Failed mapping $DriveLetter -> $SharePath after $([Math]::Min($attempt, $maxAttempts)) attempt(s)" -Level ERROR -Category 'Mapping' -Data @{ 
                drive = $DriveLetter
                share = $SharePath
                attempts = [Math]::Min($attempt, $maxAttempts)
                lastError = $lastError
                netUseOutput = $lastError
            }
            
            # Record failure in share metadata
            try {
                $config = Get-CachedConfig -Force
                $shareObj = $config.Shares | Where-Object { $_.DriveLetter -eq $DriveLetter }
                if ($shareObj) {
                    if (-not $shareObj.PSObject.Properties['LastError']) {
                        $shareObj | Add-Member -MemberType NoteProperty -Name LastError -Value $errorMsg
                    } else {
                        $shareObj.LastError = $errorMsg
                    }
                    Save-AllShares -Config $config | Out-Null
                    
                    # Record to history
                    Add-ConnectionHistory -ShareId $shareObj.Id -ShareName $shareObj.Name -Action "Connect" -Result "Failed" -ErrorMessage $errorMsg
                }
            } catch {
                Write-ActionLog -Message "Failed to update error status: $_" -Level DEBUG -Category 'Mapping'
            }
            
            if ($ReturnStatus) {
                return @{ Success = $false; ErrorType = $errorType; ErrorMessage = $errorMsg }
            }
        }
    }
    catch {
        if ($UseGUI -and -not $Silent) {
            [void](Show-GuiMessage -Message ("Error during mapping:`n$_") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
        }
        elseif (-not $UseGUI -and -not $Silent) {
            Write-Host "Error during mapping: $_" -ForegroundColor Red
        }
        Write-ActionLog -Message "Error during mapping: $_" -Level ERROR -Category 'Mapping' -Data @{ error = ("$_") }
        
        if ($ReturnStatus) {
            return @{ Success = $false; ErrorType = "Exception"; ErrorMessage = "$_" }
        }
    }
    finally {
        $plainPassword = $null
    }
}

function Disconnect-NetworkShare {
    param (
        [string]$DriveLetter,
        [switch]$Silent,
        [switch]$ReturnStatus
    )
    try {
        # Get preferences using helper function
        $persistent = Get-PreferenceValue -Name "PersistentMapping" -Default $false -AsBoolean
        $sharePath = $null
        
        # Try to get sharePath from multi-config
        $multiCfg = Get-CachedConfig
        if ($multiCfg) {
            $share = $multiCfg.Shares | Where-Object { $_.DriveLetter -eq $DriveLetter }
            if ($share) {
                $sharePath = $share.SharePath
            }
        } else {
            # Fallback to legacy config
            $cfg = Import-ShareConfig
            if ($cfg) {
                $persistent = [bool]$cfg.Preferences.PersistentMapping
                $sharePath = $cfg.SharePath
            }
        }
        $netUseResult = Invoke-NetUseDelete -DriveLetter $DriveLetter
        $netUseExitCode = if ($netUseResult.PSObject.Properties['ExitCode']) { [int]$netUseResult.ExitCode } else { [int]$netUseResult }
        $netUseOutput = if ($netUseResult.PSObject.Properties['Output']) { [string]$netUseResult.Output } else { "" }

        if ($netUseExitCode -eq 0) {
            # If persistent, remove the server's credential from Credential Manager, unless another
            # share on the same server still needs it to reconnect at logon.
            if ($persistent -and $sharePath) {
                foreach ($target in @(Get-CredentialTargetsForSharePath -SharePath $sharePath)) {
                    $sharedWith = @($multiCfg.Shares | Where-Object {
                        $_.DriveLetter -ne $DriveLetter -and $_.SharePath -and
                        @(Get-CredentialTargetsForSharePath -SharePath $_.SharePath) -contains $target
                    })
                    if ($sharedWith.Count -gt 0) {
                        Write-ActionLog -Message "Kept the server credential: $($sharedWith.Count) other share(s) use the same server" -Level DEBUG -Category 'Credentials'
                        continue
                    }
                    Invoke-CmdKeyDelete -Target $target | Out-Null
                }
            }
            # Regenerate or remove logon script based on current preference
            if ($persistent) { Install-LogonScript -Silent:$Silent } else { Remove-LogonScript -Silent:$Silent }
            if ($UseGUI -and -not $Silent) {
                [void](Show-GuiMessage -Message ("Drive $DriveLetter unmapped.") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Information')
            }
            elseif (-not $UseGUI -and -not $Silent) {
                Write-Host "Drive $DriveLetter unmapped." -ForegroundColor Green
            }
            Write-ActionLog -Message "Unmapped $DriveLetter" -Category 'Mapping'
            if ($ReturnStatus) {
                return @{ Success = $true; ErrorType = $null; ErrorMessage = $null }
            }
        }
        elseif (-not (Test-ShareConnection -DriveLetter $DriveLetter)) {
            if ($UseGUI -and -not $Silent) {
                [void](Show-GuiMessage -Message ("Drive $DriveLetter not mapped.") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Information')
            }
            elseif (-not $UseGUI -and -not $Silent) {
                Write-Host "Drive $DriveLetter not mapped." -ForegroundColor Yellow
            }
            if ($ReturnStatus) {
                return @{ Success = $false; ErrorType = "NotMapped"; ErrorMessage = "Drive not mapped" }
            }
        }
        else {
            if ($UseGUI -and -not $Silent) {
                [void](Show-GuiMessage -Message ("Failed to unmap drive.") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
            }
            elseif (-not $UseGUI -and -not $Silent) {
                Write-Host "Failed to unmap drive." -ForegroundColor Red
            }
            Write-ActionLog -Message "Failed unmapping $DriveLetter" -Level ERROR -Category 'Mapping' -Data @{ exitCode = $netUseExitCode; output = $netUseOutput }
            if ($ReturnStatus) {
                return @{ Success = $false; ErrorType = "NetUseFailed"; ErrorMessage = "net use delete failed with exit code $netUseExitCode"; Output = $netUseOutput }
            }
        }
    }
    catch {
        if ($UseGUI -and -not $Silent) {
            [void](Show-GuiMessage -Message ("Error during unmapping:`n$_") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
        }
        elseif (-not $UseGUI -and -not $Silent) {
            Write-Host "Error during unmapping: $_" -ForegroundColor Red
        }
        Write-ActionLog -Message "Error during unmapping: $_" -Level ERROR -Category 'Mapping' -Data @{ error = ("$_") }
        if ($ReturnStatus) {
            return @{ Success = $false; ErrorType = "Exception"; ErrorMessage = "$_" }
        }
    }
}

function Set-MappedDriveLabel {
    <#
    .SYNOPSIS
        Sets the Explorer display label for a mapped network drive.
    .DESCRIPTION
        Updates HKCU MountPoints2 registry keys so that the mapped drive (and its
        underlying UNC path) display a friendly name matching the Share Name.
        Safe, user-scope only. Errors are logged as WARN and do not interrupt flow.
    .PARAMETER DriveLetter
        The drive letter (single character) without colon, e.g., 'Z'
    .PARAMETER SharePath
        The UNC path, e.g., \\server\share
    .PARAMETER Label
        The desired display label (typically the Share Name)
    #>
    param(
        [Parameter(Mandatory)][ValidatePattern('^[A-Za-z]$')][string]$DriveLetter,
        [Parameter()][string]$SharePath,
        [Parameter(Mandatory)][string]$Label
    )
    try {
        if ([string]::IsNullOrWhiteSpace($Label)) { return }
        $baseKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2'

        # Set label on UNC mount key if possible
        $uncKeyName = $null
        if ($SharePath -and $SharePath -match '^\\\\([^\\]+)\\([^\\]+)') {
            $server = $Matches[1]; $share = $Matches[2]
            $uncKeyName = "##$server#$share"
        }
        if ($uncKeyName) {
            $uncKey = Join-Path $baseKey $uncKeyName
            if (-not (Test-Path $uncKey)) { New-Item -Path $uncKey -Force | Out-Null }
            New-ItemProperty -Path $uncKey -Name '_LabelFromReg' -Value $Label -PropertyType String -Force | Out-Null
        }

        # Also set per-letter key to improve reliability
        $dl = $DriveLetter.ToUpper()
        $driveKey = Join-Path $baseKey $dl
        if (-not (Test-Path $driveKey)) { New-Item -Path $driveKey -Force | Out-Null }
        New-ItemProperty -Path $driveKey -Name '_LabelFromReg' -Value $Label -PropertyType String -Force | Out-Null

        Write-ActionLog -Message "Set Explorer label for drive $dl to '$Label'" -Level DEBUG -Category 'Mapping'
    } catch {
        Write-ActionLog -Message "Failed to set Explorer label for drive $DriveLetter - $_" -Level WARN -Category 'Mapping'
    }
}

function Invoke-LogFileOpen {
    param(
        [ValidateSet('text','events','folder')] [string]$Target = 'text',
        [switch]$Prompt
    )

    # If CLI and no explicit target, offer a quick choice
    if (-not $UseGUI -and ($Prompt -or -not $PSBoundParameters.ContainsKey('Target'))) {
        Write-Host "Open which log?" -ForegroundColor Cyan
        Write-Host "  1) Human-readable log (Share_Manager.log)" -ForegroundColor Gray
        Write-Host "  2) Structured events (Share_Manager.events.jsonl)" -ForegroundColor Gray
        Write-Host "  3) Logs folder" -ForegroundColor Gray
        $sel = Read-CliPrompt "Choose (1-3) [1]"
        if ([string]::IsNullOrWhiteSpace($sel)) { $Target = 'text' }
        elseif ($sel -eq '2') { $Target = 'events' }
        elseif ($sel -eq '3') { $Target = 'folder' }
        else { $Target = 'text' }
    }

    if ($Target -eq 'folder') {
        try {
            if (-not (Test-Path $baseFolder)) { New-Item -Path $baseFolder -ItemType Directory -Force | Out-Null }
            Start-Process -FilePath $baseFolder -ErrorAction Stop
            Write-ActionLog -Message "Opened logs folder" -Level DEBUG -Category 'Log'
        } catch {
            if ($UseGUI) {
                [void](Show-GuiMessage -Message ("Unable to open logs folder:`n$_") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
            } else {
                Write-Host "Unable to open logs folder: $_" -ForegroundColor Red
            }
            Write-ActionLog -Message "Failed to open logs folder: $_" -Level ERROR -Category 'Log' -Data @{ error = ("$_") }
        }
        return
    }

    $pathToOpen = if ($Target -eq 'events') { $eventsPath } else { $logPath }

    if (-not (Test-Path $pathToOpen)) {
        try {
            New-Item -Path $pathToOpen -ItemType File -Force | Out-Null
        }
        catch {
            if ($UseGUI) {
                [void](Show-GuiMessage -Message ("Failed to create log file:`n$_") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
            }
            else {
                Write-Host "Failed to create log file: $_" -ForegroundColor Red
            }
            return
        }
    }
    try {
        Start-Process -FilePath $pathToOpen -ErrorAction Stop
        $what = (Split-Path $pathToOpen -Leaf)
        Write-ActionLog -Message "Opened log file: $what" -Level DEBUG -Category 'Log'
    }
    catch {
        if ($UseGUI) {
            [void](Show-GuiMessage -Message ("Unable to open log file:`n$_") -Title ("Share Manager v$version") -Buttons 'OK' -Icon 'Error')
        }
        else {
            Write-Host "Unable to open log file: $_" -ForegroundColor Red
        }
        Write-ActionLog -Message "Failed to open log file: $_" -Level ERROR -Category 'Log' -Data @{ error = ("$_") }
    }
}

function Get-LogEvents {
    <#
    .SYNOPSIS
        Query and filter JSONL structured log events.
    .DESCRIPTION
        Reads Share_Manager.events.jsonl and filters events by category, level, time range, or session.
        Returns PowerShell objects for further processing or formatted display.
    .PARAMETER Category
        Filter by category (Config, Credentials, BackupRestore, Migration, Mapping, Log, Startup, AutoMap).
    .PARAMETER Level
        Filter by severity level (DEBUG, INFO, WARN, ERROR).
    .PARAMETER Last
        Return only the last N events (after other filters applied).
    .PARAMETER Since
        Return events since this DateTime.
    .PARAMETER SessionId
        Filter by specific session ID (GUID).
    .PARAMETER Format
        Display format: 'Table' (default), 'List', or 'Raw' (JSON objects).
    .EXAMPLE
        Get-LogEvents -Category Mapping -Level ERROR -Last 10
        Get-LogEvents -Since (Get-Date).AddHours(-1) -Format List
    #>
    param(
        [string]$Category,
        [ValidateSet('DEBUG','INFO','WARN','ERROR')] [string]$Level,
        [int]$Last,
        [DateTime]$Since,
        [string]$SessionId,
        [ValidateSet('Table','List','Raw')] [string]$Format = 'Table'
    )

    if (-not (Test-Path $eventsPath)) {
        Write-Host "No events log found at: $eventsPath" -ForegroundColor Yellow
        return
    }

    try {
        $events = Get-Content -Path $eventsPath -Encoding UTF8 | ForEach-Object {
            try { $_ | ConvertFrom-Json } catch { $null }
        } | Where-Object { $_ -ne $null }

        if ($Category) {
            $events = $events | Where-Object { $_.category -eq $Category }
        }
        if ($Level) {
            $events = $events | Where-Object { $_.level -eq $Level }
        }
        if ($SessionId) {
            $events = $events | Where-Object { $_.sessionId -eq $SessionId }
        }
        if ($Since) {
            $events = $events | Where-Object { 
                try { [DateTime]::Parse($_.ts) -ge $Since } catch { $false }
            }
        }
        if ($Last -gt 0) {
            $events = $events | Select-Object -Last $Last
        }

        if ($events.Count -eq 0) {
            Write-Host "No events matched the filters." -ForegroundColor Yellow
            return
        }

        switch ($Format) {
            'Raw' { 
                return $events 
            }
            'List' {
                $events | Format-List ts, level, category, msg, sessionId, data
            }
            'Table' {
                $events | Select-Object @{N='Time';E={$_.ts}}, level, category, @{N='Message';E={$_.msg}} | Format-Table -AutoSize
            }
        }
    }
    catch {
        Write-Host "Error reading events log: $_" -ForegroundColor Red
        Write-ActionLog -Message "Failed to query log events: $_" -Level ERROR -Category 'Log' -Data @{ error = ("$_") }
    }
}

#endregion
