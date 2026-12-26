#Requires -Version 5.1
<#
.SYNOPSIS
    Regression tests for Share Manager core behavior.

.DESCRIPTION
    Focused tests for logic that is easy to regress:
    - Boolean preference conversion
    - UNC path validation
    - Merge import contract and multi-match handling

    These tests run without launching the interactive entry point by setting
    SM_SKIP_ENTRYPOINT before dot-sourcing Share_Manager.ps1.
#>

$script:ScriptPath = Join-Path $PSScriptRoot '..\Share_Manager.ps1'
$script:OriginalSkipEntryPoint = $env:SM_SKIP_ENTRYPOINT
$env:SM_SKIP_ENTRYPOINT = '1'

Describe "Share Manager core regressions" {
$script:OriginalAppData = $env:APPDATA
try {
    $env:APPDATA = $TestDrive
    . $script:ScriptPath
}
finally {
    $env:APPDATA = $script:OriginalAppData
}

    BeforeAll {
        $script:TestRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("ShareManagerTests_" + [Guid]::NewGuid().ToString('N'))
        New-Item -Path $script:TestRoot -ItemType Directory -Force | Out-Null

        $script:OriginalState = @{
            baseFolder = $baseFolder
            sharesPath = $sharesPath
            configPath = $configPath
            credentialPath = $credentialPath
            credentialsStorePath = $credentialsStorePath
            keyPath = $keyPath
            logPath = $logPath
            eventsPath = $eventsPath
            cachedConfig = $script:CachedConfig
            configCacheTime = $script:ConfigCacheTime
            logThrottle = $script:LogThrottle
        }

        $baseFolder = $script:TestRoot
        $sharesPath = Join-Path $baseFolder 'shares.json'
        $configPath = Join-Path $baseFolder 'config.json'
        $credentialPath = Join-Path $baseFolder 'cred.txt'
        $credentialsStorePath = Join-Path $baseFolder 'creds.json'
        $keyPath = Join-Path $baseFolder 'key.bin'
        $logPath = Join-Path $baseFolder 'Share_Manager.log'
        $eventsPath = Join-Path $baseFolder 'Share_Manager.events.jsonl'

        $script:CachedConfig = $null
        $script:ConfigCacheTime = $null
        $script:LogThrottle = @{}

        function New-TestPreferences {
            return [PSCustomObject]@{
                UnmapOldMapping = $true
                PreferredMode = 'Prompt'
                PersistentMapping = $false
                AutoReconnect = $true
                ReconnectInterval = 300
                Theme = 'Classic'
                SyncShareNameToDriveLabel = $true
            }
        }
    }

    AfterEach {
        if (Test-Path $sharesPath) { Remove-Item -Path $sharesPath -Force -ErrorAction SilentlyContinue }
        if (Test-Path $configPath) { Remove-Item -Path $configPath -Force -ErrorAction SilentlyContinue }
        if (Test-Path $logPath) { Remove-Item -Path $logPath -Force -ErrorAction SilentlyContinue }
        if (Test-Path $eventsPath) { Remove-Item -Path $eventsPath -Force -ErrorAction SilentlyContinue }
        $script:CachedConfig = $null
        $script:ConfigCacheTime = $null
        $script:ConfigRecoveryCopy = $null
        $script:ConfigWriteBlocked = $false
    }

    AfterAll {
        Set-Variable -Name baseFolder -Value $script:OriginalState.baseFolder -Scope Script
        Set-Variable -Name sharesPath -Value $script:OriginalState.sharesPath -Scope Script
        Set-Variable -Name configPath -Value $script:OriginalState.configPath -Scope Script
        Set-Variable -Name credentialPath -Value $script:OriginalState.credentialPath -Scope Script
        Set-Variable -Name credentialsStorePath -Value $script:OriginalState.credentialsStorePath -Scope Script
        Set-Variable -Name keyPath -Value $script:OriginalState.keyPath -Scope Script
        Set-Variable -Name logPath -Value $script:OriginalState.logPath -Scope Script
        Set-Variable -Name eventsPath -Value $script:OriginalState.eventsPath -Scope Script
        $script:CachedConfig = $script:OriginalState.cachedConfig
        $script:ConfigCacheTime = $script:OriginalState.configCacheTime
        $script:LogThrottle = $script:OriginalState.logThrottle

        if (Test-Path $script:TestRoot) {
            Remove-Item -Path $script:TestRoot -Recurse -Force -ErrorAction SilentlyContinue
        }

        if ($null -eq $script:OriginalSkipEntryPoint) {
            Remove-Item Env:SM_SKIP_ENTRYPOINT -ErrorAction SilentlyContinue
        } else {
            $env:SM_SKIP_ENTRYPOINT = $script:OriginalSkipEntryPoint
        }
    }

    # A real message box would wait for a click. A test that causes one fails instead, unless it has
    # its own stand-in.
    Mock Show-GuiMessage { throw "A test opened a real message box: $Message" }

    Context "ConvertTo-SafeBoolean" {
        It "parses common true values" {
            (ConvertTo-SafeBoolean -Value 'true' -Default $false) | Should Be $true
            (ConvertTo-SafeBoolean -Value 'yes' -Default $false) | Should Be $true
            (ConvertTo-SafeBoolean -Value '1' -Default $false) | Should Be $true
            (ConvertTo-SafeBoolean -Value 1 -Default $false) | Should Be $true
        }

        It "parses common false values" {
            (ConvertTo-SafeBoolean -Value 'false' -Default $true) | Should Be $false
            (ConvertTo-SafeBoolean -Value 'no' -Default $true) | Should Be $false
            (ConvertTo-SafeBoolean -Value '0' -Default $true) | Should Be $false
            (ConvertTo-SafeBoolean -Value 0 -Default $true) | Should Be $false
        }

        It "falls back to default for unsupported values" {
            (ConvertTo-SafeBoolean -Value 'maybe' -Default $false) | Should Be $false
            (ConvertTo-SafeBoolean -Value 'maybe' -Default $true) | Should Be $true
            (ConvertTo-SafeBoolean -Value $null -Default $true) | Should Be $true
        }
    }

    Context "Test-ValidUncPath" {
        It "accepts valid UNC paths" {
            (Test-ValidUncPath -Path '\\server\share') | Should Be $true
            (Test-ValidUncPath -Path '\\server\share\folder') | Should Be $true
            (Test-ValidUncPath -Path '\\server\share\folder\') | Should Be $true
            (Test-ValidUncPath -Path '\\192.168.1.100\share') | Should Be $true
        }

        It "rejects invalid UNC paths" {
            (Test-ValidUncPath -Path 'server\share') | Should Be $false
            (Test-ValidUncPath -Path '\\s\share') | Should Be $false
            (Test-ValidUncPath -Path '\\server\') | Should Be $false
            (Test-ValidUncPath -Path '') | Should Be $false
            (Test-ValidUncPath -Path '\\192..168.1.2\backup') | Should Be $false
            (Test-ValidUncPath -Path '\\999.168.1.2\backup') | Should Be $false
        }

        It "suggests a single-dot IPv4 correction without silently applying it" {
            $check = Get-UncPathValidation -Path '\\192.168..1.100\share'
            $check.Valid | Should Be $false
            $check.Message | Should Match 'consecutive dots'
            $check.Suggestion | Should Be '\\192.168.1.100\share'
            (Get-UncPathValidation -Path '\\999.168.1.2\backup').Suggestion | Should BeNullOrEmpty
        }

        It "uses a malformed-server suggestion only after CLI confirmation" {
            $script:UncAnswers = @('\\192.168..1.100\share', 'y')
            $script:UncAnswerIndex = 0
            Mock Read-CliPrompt { $answer = $script:UncAnswers[$script:UncAnswerIndex]; $script:UncAnswerIndex++; return $answer }
            Mock Write-Host { }
            (Read-CliUncPath) | Should Be '\\192.168.1.100\share'
            $script:UncAnswerIndex | Should Be 2
        }

        It "accepts the suggested correction when Enter selects the default" {
            $script:UncAnswers = @('\\192.168..1.100\share', '')
            $script:UncAnswerIndex = 0
            Mock Read-CliPrompt { $answer = $script:UncAnswers[$script:UncAnswerIndex]; $script:UncAnswerIndex++; return $answer }
            Mock Write-Host { }
            (Read-CliUncPath) | Should Be '\\192.168.1.100\share'
            $script:UncAnswerIndex | Should Be 2
        }
    }

    Context "WinForms helper compatibility" {
        It "accepts ComboBox controls for Ctrl+A support" {
            Add-Type -AssemblyName System.Windows.Forms
            $combo = New-Object System.Windows.Forms.ComboBox
            $passwordBox = New-Object System.Windows.Forms.TextBox

            { Add-CtrlASupport -TextBox $combo -NextControl $passwordBox } | Should Not Throw
        }
    }

    Context "Default configuration isolation" {
        It "returns a fresh default shares config when shares.json is missing" {
            $first = Import-AllShares
            $first.Shares += (New-ShareEntry -Name 'Temp' -SharePath '\\srv\temp' -DriveLetter 'T' -Username 'DOMAIN\user')
            $first.Preferences.PreferredMode = 'GUI'

            $second = Import-AllShares
            $second.Shares.Count | Should Be 0
            $second.Preferences.PreferredMode | Should Be 'Prompt'
        }

        It "returns a fresh default shares config after corrupt JSON" {
            Set-Content -Path $sharesPath -Value '{ invalid json' -Encoding UTF8

            $first = Import-AllShares
            $first.Shares += (New-ShareEntry -Name 'Temp' -SharePath '\\srv\temp' -DriveLetter 'T' -Username 'DOMAIN\user')

            $second = Import-AllShares
            $second.Shares.Count | Should Be 0
        }

        It "keeps an unreadable configuration instead of letting the next save replace it" {
            $script:ConfigRecoveryCopy = $null; $script:ConfigWriteBlocked = $false
            $broken = '{ "Shares": [ { "Name": "Photos" "SharePath": "\\\\nas\\photos" } ] }'
            Set-Content -Path $sharesPath -Value $broken -Encoding UTF8

            $config = Import-AllShares
            $config.Shares.Count | Should Be 0
            $script:ConfigRecoveryCopy | Should Match '^shares\.json\.unreadable-\d{8}-\d{6}(-\d+)?$'
            $copy = Join-Path (Split-Path -Parent $sharesPath) $script:ConfigRecoveryCopy
            (Get-Content -LiteralPath $copy -Raw).Trim() | Should Be $broken

            (Save-AllShares -Config $config) | Should Be $true
            (Get-Content -LiteralPath $copy -Raw).Trim() | Should Be $broken
            Remove-Item -LiteralPath $copy -Force
            $script:ConfigRecoveryCopy = $null
        }

        It "refuses to save over an unreadable configuration it could not set aside" {
            $script:ConfigRecoveryCopy = $null; $script:ConfigWriteBlocked = $false
            Set-Content -Path $sharesPath -Value '{ invalid json' -Encoding UTF8
            # Another program holds the file open: it can be read, not moved or replaced.
            $holder = [System.IO.File]::Open($sharesPath, 'Open', 'Read', 'Read')
            try {
                $config = Import-AllShares
                $script:ConfigWriteBlocked | Should Be $true
                (Save-AllShares -Config $config) | Should Be $false
            } finally {
                $holder.Dispose()
            }
            (Get-Content -LiteralPath $sharesPath -Raw).Trim() | Should Be '{ invalid json'
            $script:ConfigWriteBlocked = $false
        }

        It "backfills missing preferences without sharing the default object" {
            $rawConfig = [PSCustomObject]@{
                Shares = @()
            }
            $rawConfig | ConvertTo-Json -Depth 10 | Set-Content -Path $sharesPath -Encoding UTF8

            $first = Import-AllShares
            $first.Preferences.PreferredMode = 'CLI'

            Remove-Item -Path $sharesPath -Force
            $second = Import-AllShares
            $second.Preferences.PreferredMode | Should Be 'Prompt'
        }

        It "corrects saved share paths that are now repaired on input, and leaves the rest alone" {
            $rawConfig = [PSCustomObject]@{
                Shares = @(
                    (New-ShareEntry -Name 'Trailing' -SharePath '\\nas\photos\' -DriveLetter 'P' -Username 'user'),
                    (New-ShareEntry -Name 'Slashes' -SharePath '//nas/music' -DriveLetter 'M' -Username 'user'),
                    (New-ShareEntry -Name 'Fine' -SharePath '\\nas\video' -DriveLetter 'V' -Username 'user'),
                    (New-ShareEntry -Name 'NoShare' -SharePath '\\nas' -DriveLetter 'N' -Username 'user')
                )
            }
            $rawConfig | ConvertTo-Json -Depth 10 | Set-Content -Path $sharesPath -Encoding UTF8

            $paths = @((Import-AllShares).Shares | ForEach-Object { $_.SharePath })
            ($paths -join '|') | Should Be '\\nas\photos|\\nas\music|\\nas\video|\\nas'

            $saved = Get-Content -Path $sharesPath -Raw | ConvertFrom-Json
            (@($saved.Shares | ForEach-Object { $_.SharePath }) -join '|') | Should Be '\\nas\photos|\\nas\music|\\nas\video|\\nas'
        }

        It "backfills legacy preferences without sharing the default object" {
            $legacyConfig = [PSCustomObject]@{
                SharePath = '\\srv\legacy'
                DriveLetter = 'L'
                Username = 'DOMAIN\legacy'
            }
            $legacyConfig | ConvertTo-Json -Depth 10 | Set-Content -Path $configPath -Encoding UTF8

            $first = Import-ShareConfig
            $first.Preferences.PreferredMode = 'GUI'

            Remove-Item -Path $configPath -Force
            $legacyConfig | ConvertTo-Json -Depth 10 | Set-Content -Path $configPath -Encoding UTF8

            $second = Import-ShareConfig
            $second.Preferences.PreferredMode | Should Be 'Prompt'
        }
    }

    Context "Credential argument boundaries" {
        It "decrypts the first entry when a username is stored twice" {
            $first = ConvertTo-SecureString 'first password' -AsPlainText -Force | ConvertFrom-SecureString
            $second = ConvertTo-SecureString 'second password' -AsPlainText -Force | ConvertFrom-SecureString
            Mock Import-CredentialStore { [PSCustomObject]@{ Entries = @(
                [PSCustomObject]@{ Username = 'dup'; Encrypted = $first; EncryptionType = 'DPAPI' }
                [PSCustomObject]@{ Username = 'dup'; Encrypted = $second; EncryptionType = 'DPAPI' }
            ) } }.GetNewClosure()
            $cred = Get-CredentialForShare -Username 'dup'
            $cred.GetNetworkCredential().Password | Should Be 'first password'
        }

        It "saves manual and AutoMap credentials through the Windows API, as cmdkey would" {
            $sourceAst = [System.Management.Automation.Language.Parser]::ParseFile($script:ScriptPath, [ref]$null, [ref]$null)
            $autoMapSource = $sourceAst.Find({
                param($node)
                $node -is [System.Management.Automation.Language.StringConstantExpressionAst] -and
                $node.Value -like '*function Set-AutoMapCredentialTarget*'
            }, $true).Value
            $autoMapAst = [System.Management.Automation.Language.Parser]::ParseInput($autoMapSource, [ref]$null, [ref]$null)
            $definition = $autoMapAst.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Set-AutoMapCredentialTarget' }, $true)
            . ([scriptblock]::Create($definition.Extent.Text))
            $nativeNetworkSource = Get-NativeNetworkSource
            # Unique targets that resolve nowhere; removed again below.
            $id = [guid]::NewGuid().ToString('N').Substring(0, 12)
            $manualTarget = "sm-test-$id.invalid"
            $autoTarget = "sm-auto-$id.invalid"
            $password = 'synthetic password & $value "quoted"'
            try {
                (Save-WindowsCredential -Target $manualTarget -Username 'domain\test' -Password $password).ExitCode | Should Be 0
                (Set-AutoMapCredentialTarget -ServerTarget $autoTarget -Username 'domain\test' -Password $password).Updated | Should Be $true
                $list = cmdkey /list | Out-String
                $list | Should Match ([regex]::Escape($manualTarget))
                $list | Should Match ([regex]::Escape($autoTarget))
                $list | Should Match 'domain\\test'
            } finally {
                Invoke-CmdKeyDelete -Target $manualTarget | Out-Null
                Invoke-CmdKeyDelete -Target $autoTarget | Out-Null
            }
        }

        It "maps through the Windows API and reports Windows errors like net use" {
            # An invalid local name fails at once, without any network traffic.
            $result = Invoke-NativeDriveMapping -Drive '1:' -Share '\\sm-test.invalid\share' -Username 'test' -Password 'synthetic' -Remember $false -Source (Get-NativeNetworkSource)
            $result.ExitCode | Should Not Be 0
            $result.Output | Should Match ('^System error ' + $result.ExitCode + ' has occurred\.')
        }

        It "falls back to net use where PowerShell cannot load the Windows API" {
            # A fresh process, because this one has the API loaded already; invalid C# stands in for a blocked Add-Type.
            $command = "`$env:SM_SKIP_ENTRYPOINT='1'; . '$($script:ScriptPath)'; `$r = Invoke-NativeDriveMapping -Drive '1:' -Share '\\sm-test.invalid\share' -Username 'test' -Password 'synthetic' -Remember `$false -Source 'not C#'; '' + `$r.Fallback + '|' + (`$r.ExitCode -ne 0)"
            $output = & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -Command $command 2>&1
            ($output | Select-Object -Last 1) | Should Be 'True|True'
        }

        It "keeps passwords off command lines" {
            $scriptText = Get-Content -Path $script:ScriptPath -Raw
            $scriptText | Should Not Match '/pass:'
            $scriptText | Should Not Match '/USER:\$username \$password'
        }

        It "stops and removes a timed-out mapping job" {
            $script:StoppedJob = $null
            $script:RemovedJob = $null
            function Start-Job { param($ScriptBlock, $ArgumentList) return 'test-job' }
            function Wait-Job { param($Job, $Timeout) return $null }
            function Stop-Job { [CmdletBinding()] param($Job) $script:StoppedJob = $Job }
            function Remove-Job { param($Job, [switch]$Force) $script:RemovedJob = $Job }
            $result = Invoke-NetUseWithCredential -DriveLetter Z -SharePath '\\server\share' -Username test -Password synthetic -PersistentFlag '/PERSISTENT:NO' -TimeoutSeconds 1
            $result.ExitCode | Should Be 1460
            $script:StoppedJob | Should Be 'test-job'
            $script:RemovedJob | Should Be 'test-job'
        }
    }

    Context "Server check" {
        BeforeEach {
            Mock Get-PreferenceValue { return $Default }
            Mock Write-ActionLog { }
        }

        It "finds an open port among closed ones, and reports closed ports" {
            $loopback = [System.Net.IPAddress]::Loopback
            $listener = New-Object System.Net.Sockets.TcpListener($loopback, 0)
            $listener.Start()
            $open = $listener.LocalEndpoint.Port
            try {
                Test-ShareHostPort -Address $loopback -Port 1, $open -TimeoutMs 5000 | Should Be $true
            } finally { $listener.Stop() }
            Test-ShareHostPort -Address $loopback -Port $open -TimeoutMs 5000 | Should Be $false
        }

        It "stops waiting for a server that does not answer" {
            $timer = [System.Diagnostics.Stopwatch]::StartNew()
            Test-ShareHostPort -Address ([System.Net.IPAddress]'192.0.2.1') -TimeoutMs 500 | Should Be $false
            $timer.ElapsedMilliseconds | Should BeLessThan 4000
        }

        It "reads addresses without a name lookup, also IPv6 addresses written for a path" {
            [string](Resolve-ShareHostAddress -HostName '192.168.1.10') | Should Be '192.168.1.10'
            [string](Resolve-ShareHostAddress -HostName 'fd00--1.ipv6-literal.net') | Should Be 'fd00::1'
        }

        It "is online when a file sharing port answers" {
            Mock Resolve-ShareHostAddress { return [System.Net.IPAddress]::Loopback }
            Mock Test-ShareHostPort { return $true }
            Mock Test-ShareFolder { return $false }
            $state = Get-ShareHostState -SharePath '\\nas\backup'
            $state.State | Should Be 'Online'
            $state.Message | Should BeNullOrEmpty
            Assert-MockCalled Test-ShareFolder -Times 0 -Exactly -Scope It
        }

        It "tells a server without file sharing from one that is off" {
            Mock Test-ShareHostPort { return $false }
            Mock Resolve-ShareHostAddress { return [System.Net.IPAddress]::Loopback }
            $answers = Get-ShareHostState -SharePath '\\nas\backup'
            $answers.State | Should Be 'NoFileSharing'
            $answers.Reachable | Should Be $true
            Mock Get-PreferenceValue { return 1 }
            Mock Resolve-ShareHostAddress { return [System.Net.IPAddress]'192.0.2.1' }
            $off = Get-ShareHostState -SharePath '\\nas\backup'
            $off.State | Should Be 'Unreachable'
            $off.Reachable | Should Be $false
        }

        It "gets the ping reply on a thread that has a window" {
            Mock Test-ShareHostPort { return $false }
            Mock Resolve-ShareHostAddress { return [System.Net.IPAddress]::Loopback }
            Add-Type -AssemblyName System.Windows.Forms
            $before = [System.Threading.SynchronizationContext]::Current
            $window = New-Object System.Windows.Forms.WindowsFormsSynchronizationContext
            try {
                [System.Threading.SynchronizationContext]::SetSynchronizationContext($window)
                (Get-ShareHostState -SharePath '\\nas\backup').State | Should Be 'NoFileSharing'
                [object]::ReferenceEquals([System.Threading.SynchronizationContext]::Current, $window) | Should Be $true
            } finally {
                [System.Threading.SynchronizationContext]::SetSynchronizationContext($before)
                $window.Dispose()
            }
        }

        It "says when the server name is not found, unless Windows can open the path itself" {
            Mock Resolve-ShareHostAddress { }
            Mock Test-ShareFolder { return $false }
            (Get-ShareHostState -SharePath '\\nsa\backup').State | Should Be 'NameNotFound'
            Mock Test-ShareFolder { return $true }
            (Get-ShareHostState -SharePath '\\tsclient\C').State | Should Be 'Online'
        }

        It "does not check file sharing ports for WebDAV paths" {
            Mock Resolve-ShareHostAddress { throw 'must not be called' }
            Mock Test-ShareFolder { return $true }
            (Get-ShareHostState -SharePath '\\cloud.example@SSL\dav').State | Should Be 'Online'
        }

        It "rejects an invalid path without checking anything" {
            Mock Resolve-ShareHostAddress { throw 'must not be called' }
            (Get-ShareHostState -SharePath 'nas').State | Should Be 'InvalidPath'
        }
    }

    Context "Mapping reliability contract" {
        It "refreshes persistent credentials without deleting them or blocking explicit mapping" {
            Mock Get-PreferenceValue { if ($Name -eq 'PersistentMapping') { return $true }; return $Default }
            Mock Test-DrivePath { return $false }
            Mock Get-ShareHostState { return [PSCustomObject]@{ State = 'Online'; Reachable = $true; Message = $null } }
            Mock Save-WindowsCredential { return [PSCustomObject]@{ ExitCode = 1; Output = 'synthetic failure' } }
            Mock Invoke-CmdKeyDelete { throw 'Must not delete credentials during connect' }
            Mock Invoke-NetUseWithCredential { return [PSCustomObject]@{ ExitCode = 0; Output = '' } }
            Mock Set-MappedDriveLabel { }
            Mock Install-LogonScript { }
            Mock Write-ActionLog { }
            $credential = New-Object System.Management.Automation.PSCredential('test-user', (ConvertTo-SecureString 'synthetic-new-password' -AsPlainText -Force))
            $result = Connect-NetworkShare -DriveLetter Z -SharePath '\\srv\docs' -Credential $credential -Silent -ReturnStatus
            $result.Success | Should Be $true
            Assert-MockCalled Save-WindowsCredential -Times 1 -Exactly -Scope It -ParameterFilter { $Password -eq 'synthetic-new-password' }
            Assert-MockCalled Invoke-NetUseWithCredential -Times 1 -Exactly -Scope It -ParameterFilter { $Username -eq 'test-user' -and $Password -eq 'synthetic-new-password' }
            Assert-MockCalled Invoke-CmdKeyDelete -Times 0 -Exactly -Scope It
        }

        It "does not retry a failure another attempt cannot fix, such as a wrong password (error <Code>)" -TestCases @(
            @{ Code = 86; Text = 'System error 86 has occurred. The specified network password is not correct.'; Type = 'Authentication' }
            @{ Code = 1326; Text = 'System error 1326 has occurred. The user name or password is incorrect.'; Type = 'Authentication' }
            @{ Code = 1909; Text = 'System error 1909 has occurred. The referenced account is currently locked out.'; Type = 'AccountProblem' }
            @{ Code = 1219; Text = 'System error 1219 has occurred. Multiple connections to a server are not allowed.'; Type = 'MultipleConnections' }
        ) {
            param($Code, $Text, $Type)
            Mock Get-PreferenceValue { return $Default }
            Mock Test-DrivePath { return $false }
            Mock Get-ShareHostState { return [PSCustomObject]@{ State = 'Online'; Reachable = $true; Message = $null } }
            Mock Start-Sleep { }
            Mock Write-ActionLog { }
            $script:MappingFailure = [PSCustomObject]@{ ExitCode = $Code; Output = $Text }
            Mock Invoke-NetUseWithCredential { return $script:MappingFailure }
            $credential = New-Object System.Management.Automation.PSCredential('test-user', (ConvertTo-SecureString 'synthetic-wrong' -AsPlainText -Force))

            $result = Connect-NetworkShare -DriveLetter Z -SharePath '\\srv\docs' -Credential $credential -Silent -ReturnStatus

            $result.Success | Should Be $false
            $result.ErrorType | Should Be $Type
            Assert-MockCalled Invoke-NetUseWithCredential -Times 1 -Exactly -Scope It
        }

        It "retries a network timeout" {
            Mock Get-PreferenceValue { return $Default }
            Mock Test-DrivePath { return $false }
            Mock Get-ShareHostState { return [PSCustomObject]@{ State = 'Online'; Reachable = $true; Message = $null } }
            Mock Start-Sleep { }
            Mock Write-ActionLog { }
            Mock Invoke-NetUseWithCredential { return [PSCustomObject]@{ ExitCode = 1460; Output = 'net use timed out after 15s' } }
            $credential = New-Object System.Management.Automation.PSCredential('test-user', (ConvertTo-SecureString 'synthetic' -AsPlainText -Force))

            $result = Connect-NetworkShare -DriveLetter Z -SharePath '\\srv\docs' -Credential $credential -Silent -ReturnStatus

            $result.ErrorType | Should Be 'NetworkTimeout'
            Assert-MockCalled Invoke-NetUseWithCredential -Times $script:MAX_CONNECTION_RETRIES -Exactly -Scope It
        }

        It "does not try to connect to a server that is not there, and says why" {
            Mock Get-PreferenceValue { return $Default }
            Mock Test-DrivePath { return $false }
            Mock Get-ShareHostState { return [PSCustomObject]@{ State = 'NameNotFound'; Reachable = $false; Message = 'The server name was not found.' } }
            Mock Invoke-NetUseWithCredential { }
            Mock Write-ActionLog { }
            $credential = New-Object System.Management.Automation.PSCredential('test-user', (ConvertTo-SecureString 'synthetic' -AsPlainText -Force))

            $result = Connect-NetworkShare -DriveLetter Z -SharePath '\\srv\docs' -Credential $credential -Silent -ReturnStatus

            $result.Success | Should Be $false
            $result.ErrorType | Should Be 'NameNotFound'
            $result.ErrorMessage | Should Be 'The server name was not found.'
            Assert-MockCalled Invoke-NetUseWithCredential -Times 0 -Exactly -Scope It
        }

        It "lets Windows try once when the server is on without file sharing, and explains a failure" {
            Mock Get-PreferenceValue { return $Default }
            Mock Test-DrivePath { return $false }
            Mock Start-Sleep { }
            Mock Write-ActionLog { }
            Mock Get-ShareHostState { return [PSCustomObject]@{ State = 'NoFileSharing'; Reachable = $true; Message = 'No file sharing.' } }
            $script:MappingFailure = [PSCustomObject]@{ ExitCode = 53; Output = 'System error 53 has occurred.' }
            Mock Invoke-NetUseWithCredential { return $script:MappingFailure }
            $credential = New-Object System.Management.Automation.PSCredential('test-user', (ConvertTo-SecureString 'synthetic' -AsPlainText -Force))

            $result = Connect-NetworkShare -DriveLetter Z -SharePath '\\srv\docs' -Credential $credential -Silent -ReturnStatus
            $result.ErrorType | Should Be 'NoFileSharing'
            $result.ErrorMessage | Should Be 'No file sharing.'
            Assert-MockCalled Invoke-NetUseWithCredential -Times 1 -Exactly -Scope It

            # An answer about the account means Windows did reach the server: keep that message.
            $script:MappingFailure = [PSCustomObject]@{ ExitCode = 1326; Output = 'System error 1326 has occurred.' }
            (Connect-NetworkShare -DriveLetter Z -SharePath '\\srv\docs' -Credential $credential -Silent -ReturnStatus).ErrorType | Should Be 'Authentication'
        }

        It "keeps the server credential on disconnect while another share uses the same server" {
            Mock Get-PreferenceValue { if ($Name -eq 'PersistentMapping') { return $true }; return $Default }
            Mock Get-CachedConfig { [PSCustomObject]@{ Shares = @(
                [PSCustomObject]@{ DriveLetter = 'Z'; SharePath = '\\srv\docs' }
                [PSCustomObject]@{ DriveLetter = 'Y'; SharePath = '\\SRV\media' }
            ) } }
            Mock Invoke-NetUseDelete { return [PSCustomObject]@{ ExitCode = 0; Output = '' } }
            Mock Invoke-CmdKeyDelete { }
            Mock Install-LogonScript { }
            Mock Write-ActionLog { }

            (Disconnect-NetworkShare -DriveLetter 'Z' -Silent -ReturnStatus).Success | Should Be $true
            Assert-MockCalled Invoke-CmdKeyDelete -Times 0 -Exactly -Scope It
        }

        It "removes the server credential on disconnect when no other share uses the server" {
            Mock Get-PreferenceValue { if ($Name -eq 'PersistentMapping') { return $true }; return $Default }
            Mock Get-CachedConfig { [PSCustomObject]@{ Shares = @(
                [PSCustomObject]@{ DriveLetter = 'Z'; SharePath = '\\srv\docs' }
                [PSCustomObject]@{ DriveLetter = 'Y'; SharePath = '\\nas\media' }
            ) } }
            Mock Invoke-NetUseDelete { return [PSCustomObject]@{ ExitCode = 0; Output = '' } }
            Mock Invoke-CmdKeyDelete { }
            Mock Install-LogonScript { }
            Mock Write-ActionLog { }

            (Disconnect-NetworkShare -DriveLetter 'Z' -Silent -ReturnStatus).Success | Should Be $true
            Assert-MockCalled Invoke-CmdKeyDelete -Times 1 -Exactly -Scope It -ParameterFilter { $Target -eq 'srv' }
        }

        It "saves the credential for the bare server name, which Windows accepts" {
            $targets = @(Get-CredentialTargetsForSharePath -SharePath '\\srv\docs')

            $targets.Count | Should Be 1
            $targets[0] | Should Be 'srv'
        }

        It "always passes supplied credentials to the mapping" {
            $connectText = (Get-Command Connect-NetworkShare).ScriptBlock.ToString()
            $sourceAst = [System.Management.Automation.Language.Parser]::ParseFile($script:ScriptPath, [ref]$null, [ref]$null)
            $wrapperText = $sourceAst.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-NetUseWithCredential' }, $true).Extent.Text

            $connectText | Should Match 'Invoke-NetUseWithCredential'
            $connectText | Should Match '-Username \$user'
            $connectText | Should Match '-Password \$plainPassword'
            $wrapperText | Should Match 'Invoke-NativeDriveMapping'
            $wrapperText | Should Match '-Username \$username -Password \$password'
        }

        It "saves Windows credentials only for persistent mappings" {
            $functionText = (Get-Command Connect-NetworkShare).ScriptBlock.ToString()
            $persistentBlock = [regex]::Match($functionText, 'if \(\$persistent\) \{(?s).*?\n        \}\r?\n        \r?\n        \$netUseTimeout')

            $persistentBlock.Success | Should Be $true
            $persistentBlock.Value | Should Match 'Save-WindowsCredential'

            $outsidePersistentBlock = $functionText.Remove($persistentBlock.Index, $persistentBlock.Length)
            $outsidePersistentBlock | Should Not Match 'Save-WindowsCredential'
            $outsidePersistentBlock | Should Not Match 'cmdkey'
        }
    }

    Context "CLI disconnect reliability" {
        It "dispatches Disconnect All even when no share appears connected" {
            $cliAst = (Get-Command Start-CliMode).ScriptBlock.Ast
            $switchAst = $cliAst.Find({ param($node) $node -is [System.Management.Automation.Language.SwitchStatementAst] }, $true)
            $disconnectClause = @($switchAst.Clauses | Where-Object { $_.Item1.Value -eq 'D' })[0].Item2
            Mock Disconnect-AllSharesCli { }
            function Test-ShareConnection { return $false }
            & ([scriptblock]::Create($disconnectClause.Extent.Text.TrimStart('{').TrimEnd('}')))
            Assert-MockCalled Disconnect-AllSharesCli -Times 1 -Exactly -Scope It
        }

        It "detects mappings visible to net use when Test-Path cannot see the drive" {
            Mock Test-DrivePath { return $false }
            Mock Invoke-NetUseQuery { return "Status       OK`r`nRemote name  \\srv\docs`r`n" }

            (Test-ShareConnection -DriveLetter 'Z') | Should Be $true
        }

        It "treats unavailable red-X mappings as disconnected" {
            Mock Test-DrivePath { return $false }
            Mock Invoke-NetUseQuery { return "Unavailable  Z:  \\srv\docs  Microsoft Windows Network`r`nRemote name  \\srv\docs`r`n" }

            (Test-ShareConnection -DriveLetter 'Z') | Should Be $false
        }

        It "returns success when disconnecting a mapping visible only to net use" {
            Mock Test-ShareConnection { return $true }
            Mock Invoke-NetUseDelete { return 0 }
            Mock Remove-LogonScript { }

            $result = Disconnect-NetworkShare -DriveLetter 'Z' -Silent -ReturnStatus

            $result.Success | Should Be $true
        }

        It "attempts disconnect even when connection detection misses the mapping" {
            Mock Test-ShareConnection { return $false }
            Mock Invoke-NetUseDelete { return [PSCustomObject]@{ ExitCode = 0; Output = "" } }
            Mock Remove-LogonScript { }

            $result = Disconnect-NetworkShare -DriveLetter 'Z' -Silent -ReturnStatus

            $result.Success | Should Be $true
        }

        It "reports not mapped when delete fails and no mapping remains detectable" {
            Mock Test-ShareConnection { return $false }
            Mock Invoke-NetUseDelete { return [PSCustomObject]@{ ExitCode = 2; Output = "The network connection could not be found." } }

            $result = Disconnect-NetworkShare -DriveLetter 'Z' -Silent -ReturnStatus

            $result.Success | Should Be $false
            $result.ErrorType | Should Be "NotMapped"
        }
    }

    Context "GUI actions on selected shares" {
        BeforeEach {
            $script:StatusLog = New-Object System.Collections.Generic.List[string]
            $script:OnStatus = { param([string]$Message, [int]$DurationMs) $null = $DurationMs; $script:StatusLog.Add($Message) }
            $script:OnBusy = { param([bool]$InProgress, [string]$Message) $null = $InProgress, $Message }
            $script:SelShares = @(
                [PSCustomObject]@{ Id = '1'; Name = 'Alpha'; DriveLetter = 'G'; SharePath = '\\nas\alpha'; Username = 'user'; Enabled = $true },
                [PSCustomObject]@{ Id = '2'; Name = 'Beta'; DriveLetter = 'H'; SharePath = '\\nas\beta'; Username = 'user'; Enabled = $true },
                [PSCustomObject]@{ Id = '3'; Name = 'Gamma'; DriveLetter = 'I'; SharePath = '\\nas\gamma'; Username = 'user'; Enabled = $true },
                [PSCustomObject]@{ Id = '4'; Name = 'Delta'; DriveLetter = 'J'; SharePath = '\\nas\delta'; Username = 'user'; Enabled = $false })
            Mock Get-ShareConfiguration { return $script:SelShares }
            Mock Invoke-GuiPump { }
            Mock Get-CredentialForShare { return (New-Object System.Management.Automation.PSCredential('user', (ConvertTo-SecureString 'x' -AsPlainText -Force))) }
            Mock Get-CachedConfig { return [PSCustomObject]@{ Shares = @() } }
            Mock Show-GuiMessage { return 'OK' }
        }

        It "connects every selected share, not only the first, and skips disabled ones" {
            Mock Test-ShareConnection { return $false }
            Mock Connect-NetworkShare { return [PSCustomObject]@{ Success = $true } }
            Invoke-GuiConnectSelectedShares -ShareIds @('2', '3', '4') -OnStatus $script:OnStatus -OnBusy $script:OnBusy
            Assert-MockCalled Connect-NetworkShare -Times 2 -Exactly -Scope It
            Assert-MockCalled Connect-NetworkShare -Times 0 -Exactly -Scope It -ParameterFilter { $DriveLetter -in @('G', 'J') }
            Assert-MockCalled Show-GuiMessage -Times 1 -Exactly -Scope It -ParameterFilter { $Title -eq 'Connect selected' -and $Message -match 'Connected: 2' -and $Message -match '\(disabled\)\s+Delta' }
        }

        It "disconnects every selected share and leaves the others" {
            Mock Disconnect-NetworkShare { return [PSCustomObject]@{ Success = $true } }
            Invoke-GuiDisconnectSelectedShares -ShareIds @('1', '2') -OnStatus $script:OnStatus -OnBusy $script:OnBusy
            Assert-MockCalled Disconnect-NetworkShare -Times 2 -Exactly -Scope It
            Assert-MockCalled Disconnect-NetworkShare -Times 0 -Exactly -Scope It -ParameterFilter { $DriveLetter -eq 'I' }
        }

        It "makes Enter connect a selection unless all of it is connected" {
            Mock Invoke-GuiConnectSelectedShares { }
            Mock Invoke-GuiDisconnectSelectedShares { }
            Mock Test-ShareConnection { return ($DriveLetter -eq 'G') }
            Invoke-GuiToggleSelectedConnections -ShareIds @('1', '2') -OnStatus $script:OnStatus -OnBusy $script:OnBusy
            Assert-MockCalled Invoke-GuiConnectSelectedShares -Times 1 -Exactly -Scope It
            Mock Test-ShareConnection { return $true }
            Invoke-GuiToggleSelectedConnections -ShareIds @('1', '2', '4') -OnStatus $script:OnStatus -OnBusy $script:OnBusy
            Assert-MockCalled Invoke-GuiDisconnectSelectedShares -Times 1 -Exactly -Scope It
        }

        It "opens a connected share in Explorer, and only a connected one" {
            Mock Start-Process { }
            Mock Get-ShareConfiguration { return ($script:SelShares | Where-Object { $_.Id -eq $ShareId }) }
            Mock Test-ShareConnection { return ($DriveLetter -eq 'G') }
            Invoke-GuiOpenShare -ShareId '1' -OnStatus $script:OnStatus
            Assert-MockCalled Start-Process -Times 1 -Exactly -Scope It -ParameterFilter { $FilePath -like '*\explorer.exe' -and "$ArgumentList" -eq 'G:\' }
            Invoke-GuiOpenShare -ShareId '2' -OnStatus $script:OnStatus
            Assert-MockCalled Start-Process -Times 1 -Exactly -Scope It
            $script:StatusLog[-1] | Should Match 'Connect Beta first'
        }

        It "copies the paths of the selected shares, one per line" {
            $script:Copied = $null
            Mock Set-GuiClipboardText { $script:Copied = $Text; return $true }
            Copy-GuiSharePath -ShareIds @('1', '3') -OnStatus $script:OnStatus
            $script:Copied | Should Be "\\nas\alpha`r`n\\nas\gamma"
            $script:StatusLog[-1] | Should Be '2 paths copied'
            Mock Set-GuiClipboardText { return $false }
            Copy-GuiSharePath -ShareIds @('1') -OnStatus $script:OnStatus
            $script:StatusLog[-1] | Should Match 'clipboard is in use'
        }

        It "offers the actions that apply to a selection" {
            $rows = @(
                [PSCustomObject]@{ Id = '1'; Enabled = $true; IsConnected = $true; IsFavorite = $true },
                [PSCustomObject]@{ Id = '2'; Enabled = $false; IsConnected = $false; IsFavorite = $true })
            $actions = Get-GuiSelectionActions -Rows $rows
            $actions.Count | Should Be 2
            $actions.CanConnect | Should Be $false
            $actions.CanDisconnect | Should Be $true
            $actions.Enable | Should Be $true
            $actions.Favorite | Should Be $false
            $actions.CanOpen | Should Be $false
            (Get-GuiSelectionActions -Rows $rows[0]).CanOpen | Should Be $true
            (Get-GuiSelectionActions -Rows $rows[1]).CanOpen | Should Be $false
            $none = Get-GuiSelectionActions -Rows @()
            ($none.CanConnect -or $none.CanDisconnect -or $none.Enable) | Should Be $false
        }
    }

    Context "GUI commands that are available" {
        It "Offers Connect all and Disconnect all only when they would do something" {
            $on = [PSCustomObject]@{ Enabled = $true; IsConnected = $true }
            $off = [PSCustomObject]@{ Enabled = $true; IsConnected = $false }
            $disabled = [PSCustomObject]@{ Enabled = $false; IsConnected = $false }
            $mixed = Get-GuiCommandState -Rows @($on, $off, $disabled)
            ($mixed.ConnectAll -and $mixed.DisconnectAll -and $mixed.Change) | Should Be $true
            $connected = Get-GuiCommandState -Rows @($on, $disabled)
            $connected.ConnectAll | Should Be $false
            $connected.DisconnectAll | Should Be $true
            $none = Get-GuiCommandState -Rows @()
            ($none.ConnectAll -or $none.DisconnectAll) | Should Be $false
            $none.Change | Should Be $true
        }

        It "Offers nothing that changes shares while work runs, and no bulk action while states are unknown" {
            $rows = @([PSCustomObject]@{ Enabled = $true; IsConnected = $true; State = 'Connected' },
                [PSCustomObject]@{ Enabled = $true; IsConnected = $false; State = 'Checking' })
            $checking = Get-GuiCommandState -Rows $rows -HasCredentials $true
            ($checking.ConnectAll -or $checking.DisconnectAll) | Should Be $false
            ($checking.Change -and $checking.ExportCredentials) | Should Be $true
            $rows[1].State = 'Disconnected'
            $busy = Get-GuiCommandState -Rows $rows -Busy $true -HasCredentials $true
            ($busy.Change -or $busy.ConnectAll -or $busy.DisconnectAll -or $busy.ExportCredentials) | Should Be $false
        }

        It "Offers the credential export only when a credential is saved" {
            Mock Import-CredentialStore { return [PSCustomObject]@{ Entries = @() } }
            Test-GuiCredentialSaved | Should Be $false
            (Get-GuiCommandState -HasCredentials $false).ExportCredentials | Should Be $false
            Mock Import-CredentialStore { return [PSCustomObject]@{ Entries = @([PSCustomObject]@{ Username = 'user' }) } }
            Test-GuiCredentialSaved | Should Be $true
        }
    }

    Context "GUI enable and favorite for several shares" {
        BeforeEach {
            $config = New-DefaultSharesConfig
            $config.SetupCompleted = $true
            $script:BulkA = New-ShareEntry -Name 'Alpha' -SharePath '\\srv\alpha' -DriveLetter 'P' -Username 'user'
            $script:BulkB = New-ShareEntry -Name 'Beta' -SharePath '\\srv\beta' -DriveLetter 'Q' -Username 'user' -Enabled $false
            $script:BulkC = New-ShareEntry -Name 'Gamma' -SharePath '\\srv\gamma' -DriveLetter 'R' -Username 'user'
            $config.Shares = @($script:BulkA, $script:BulkB, $script:BulkC)
            Save-AllShares -Config $config | Out-Null
            Clear-ConfigCache
            Mock Write-ActionLog { }
        }
        It "enables or disables all selected shares with one save" {
            (Set-GuiSharesEnabled -ShareIds @($script:BulkA.Id, $script:BulkB.Id) -Enabled $true) | Should Be 1
            (Get-ShareConfiguration -ShareId $script:BulkB.Id).Enabled | Should Be $true
            (Set-GuiSharesEnabled -ShareIds @($script:BulkA.Id, $script:BulkB.Id) -Enabled $false) | Should Be 2
            @(Get-ShareConfiguration | Where-Object { -not $_.Enabled }).Count | Should Be 2
            (Get-ShareConfiguration -ShareId $script:BulkC.Id).Enabled | Should Be $true
        }
        It "adds all selected shares to the favorites" {
            (Set-GuiSharesFavorite -ShareIds @($script:BulkA.Id, $script:BulkC.Id) -IsFavorite $true) | Should Be 2
            @(Get-ShareConfiguration | Where-Object { $_.IsFavorite } | ForEach-Object { $_.Name }) -join ',' | Should Be 'Alpha,Gamma'
        }
    }

    Context "GUI bulk operation feedback" {
        BeforeEach {
            $script:StatusLog = New-Object System.Collections.Generic.List[string]
            $script:BusyLog = New-Object System.Collections.Generic.List[string]
            $script:OnStatus = { param([string]$Message, [int]$DurationMs) $null = $DurationMs; $script:StatusLog.Add($Message) }
            $script:OnBusy = { param([bool]$InProgress, [string]$Message) $null = $Message; $script:BusyLog.Add([string]$InProgress) }
            $script:GuiShare = [PSCustomObject]@{ Id = '1'; Name = 'NAS'; DriveLetter = 'G'; SharePath = '\\nas\share'; Username = 'user'; Enabled = $true }
            Mock Invoke-GuiPump { }
            Mock Get-CredentialForShare { return (New-Object System.Management.Automation.PSCredential('user', (ConvertTo-SecureString 'x' -AsPlainText -Force))) }
            Mock Get-CachedConfig { return [PSCustomObject]@{ Shares = @() } }
        }

        It "updates progress and locks the UI while connecting all shares" {
            Mock Get-ShareConfiguration { return @($script:GuiShare) }
            Mock Test-ShareConnection { return $false }
            Mock Connect-NetworkShare { return [PSCustomObject]@{ Success = $true } }
            Mock Show-GuiMessage { return 'OK' }
            Invoke-GuiConnectAllShares -OnStatus $script:OnStatus -OnBusy $script:OnBusy
            Assert-MockCalled Connect-NetworkShare -Times 1 -Exactly -Scope It -ParameterFilter { $ReturnStatus -and $Silent -and $DriveLetter -eq 'G' }
            ($script:StatusLog -join "`n") | Should Match 'Connect All \(1/1\): mapping NAS to G:'
            ($script:BusyLog -join ',') | Should Be 'True,False'
            Assert-MockCalled Show-GuiMessage -Times 1 -Exactly -Scope It -ParameterFilter { $Message -match 'Connected: 1' }
        }

        It "reports not-mapped disconnect results separately" {
            $script:SecondShare = [PSCustomObject]@{ Id = '2'; Name = 'Media'; DriveLetter = 'M'; SharePath = '\\nas\media'; Username = 'user'; Enabled = $true }
            Mock Get-ShareConfiguration { return @($script:GuiShare, $script:SecondShare) }
            Mock Disconnect-NetworkShare { if ($DriveLetter -eq 'G') { return [PSCustomObject]@{ Success = $true } } return [PSCustomObject]@{ Success = $false; ErrorType = 'NotMapped' } }
            Mock Show-GuiMessage { return 'Yes' }
            Invoke-GuiDisconnectAllShares -OnStatus $script:OnStatus -OnBusy $script:OnBusy
            ($script:StatusLog -join "`n") | Should Match 'Disconnect All \(1/2\): disconnecting NAS'
            $script:StatusLog[$script:StatusLog.Count - 1] | Should Be 'Disconnect All: 1 disconnected, 1 not mapped, 0 failed'
        }

        It "does not disconnect anything when Disconnect All is not confirmed" {
            Mock Get-ShareConfiguration { return @($script:GuiShare) }
            Mock Disconnect-NetworkShare { return [PSCustomObject]@{ Success = $true } }
            Mock Show-GuiMessage { return 'No' }
            Invoke-GuiDisconnectAllShares -OnStatus $script:OnStatus -OnBusy $script:OnBusy
            Assert-MockCalled Disconnect-NetworkShare -Times 0 -Exactly -Scope It
            $script:BusyLog.Count | Should Be 0
        }

        It "updates progress for manual GUI connect and disconnect" {
            Mock Get-ShareConfiguration { return $script:GuiShare }
            Mock Test-ShareConnection { return $false }
            Mock Connect-NetworkShare { return [PSCustomObject]@{ Success = $true } }
            Mock Disconnect-NetworkShare { return [PSCustomObject]@{ Success = $true } }
            Invoke-GuiConnectShare -ShareId '1' -OnStatus $script:OnStatus
            Invoke-GuiDisconnectShare -ShareId '1' -OnStatus $script:OnStatus
            $log = $script:StatusLog -join "`n"
            $log | Should Match 'Checking connection state for: NAS'
            $log | Should Match 'Mapping NAS to G:'
            $log | Should Match 'Connected: NAS'
            $log | Should Match 'Disconnecting NAS from G:'
        }

        It "does not connect a disabled share" {
            $script:GuiShare.Enabled = $false
            Mock Get-ShareConfiguration { return $script:GuiShare }
            Mock Connect-NetworkShare { return [PSCustomObject]@{ Success = $true } }
            Invoke-GuiToggleShareConnection -ShareId '1' -OnStatus $script:OnStatus
            Assert-MockCalled Connect-NetworkShare -Times 0 -Exactly -Scope It
            $script:StatusLog[0] | Should Be 'Share is disabled: NAS'
        }
    }

    Context "GUI console handoff" {
        It "hides a dedicated console instead of leaving a minimized taskbar button" {
            $sourceAst = [System.Management.Automation.Language.Parser]::ParseFile($script:ScriptPath, [ref]$null, [ref]$null)
            $handoff = $sourceAst.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Hide-ConsoleWindow' }, $true)
            $handoff.Extent.Text | Should Match 'Get-ConsoleWindowInfo'
            $handoff.Extent.Text | Should Match 'ProcessCount -ne 1'
            $handoff.Extent.Text | Should Match 'ShowWindow\(\$console\.Handle, 0\)'
        }

        It "reads the console of the test host without failing" {
            $info = Get-ConsoleWindowInfo
            $info.PSObject.Properties.Name -contains 'ClassName' | Should Be $true
            $info.ProcessCount -ge 0 | Should Be $true
        }

        It "recognizes a console shown by Windows Terminal only when Share Manager owns it alone" {
            Mock Get-ConsoleWindowInfo { [PSCustomObject]@{ Handle = [IntPtr]42; ClassName = 'PseudoConsoleWindow'; ProcessCount = 1 } }
            Test-TerminalHostedConsole | Should Be $true
            Mock Get-ConsoleWindowInfo { [PSCustomObject]@{ Handle = [IntPtr]42; ClassName = 'PseudoConsoleWindow'; ProcessCount = 2 } }
            Test-TerminalHostedConsole | Should Be $false
            Mock Get-ConsoleWindowInfo { [PSCustomObject]@{ Handle = [IntPtr]42; ClassName = 'ConsoleWindowClass'; ProcessCount = 1 } }
            Test-TerminalHostedConsole | Should Be $false
            Mock Get-ConsoleWindowInfo { [PSCustomObject]@{ Handle = [IntPtr]::Zero; ClassName = ''; ProcessCount = 0 } }
            Test-TerminalHostedConsole | Should Be $false
            Mock Get-ConsoleWindowInfo { throw 'no console' }
            Test-TerminalHostedConsole | Should Be $false
        }

        It "opens the GUI in a hidden process when Windows Terminal shows the console" {
            Mock Test-GuiAvailability { [PSCustomObject]@{ Available = $true; Reason = $null } }
            Mock Test-TerminalHostedConsole { $true }
            Mock Start-ShareManagerProcess { }
            Mock Resolve-GuiHost { 'Standard' }
            Mock Show-GUI { }
            Mock Start-GuiRunner { }
            Start-GuiMode -NeedsSetup $false
            Assert-MockCalled Start-ShareManagerProcess -Times 1 -Exactly -Scope It -ParameterFilter { $Mode -eq 'GUI' -and -not $HostPath -and -not $NoHostSwitch }
            Assert-MockCalled Show-GUI -Times 0 -Exactly -Scope It
            Assert-MockCalled Resolve-GuiHost -Times 0 -Exactly -Scope It
        }

        It "keeps the current PowerShell for the hidden GUI process when asked not to switch" {
            Mock Test-GuiAvailability { [PSCustomObject]@{ Available = $true; Reason = $null } }
            Mock Test-TerminalHostedConsole { $true }
            Mock Start-ShareManagerProcess { }
            Start-GuiMode -NeedsSetup $false -NoHostSwitch
            Assert-MockCalled Start-ShareManagerProcess -Times 1 -Exactly -Scope It -ParameterFilter { $Mode -eq 'GUI' -and $HostPath -eq (Get-PowerShellHostPath) -and $NoHostSwitch }
        }
    }

    Context "CLI feedback improvements" {
        It "uses return status and timeout details for CLI Connect All" {
            $scriptText = Get-Content -Path $script:ScriptPath -Raw

            $scriptText | Should Match '\(\$index/\$\(\$shares\.Count\)\) \$shareName'
            $scriptText | Should Match 'timeout \$\{netUseTimeout\}s'
            $scriptText | Should Match 'Connect-NetworkShare[\s\S]+-ReturnStatus[\s\S]+-Silent'
        }

        It "lets CLI disconnect attempt configured drive letters without a connection check" {
            $body = (Get-Command Invoke-CliManageAction).Definition
            $disconnect = $body.Substring($body.IndexOf('Disconnecting $($share.Name)'))

            $disconnect | Should Match 'Disconnect-NetworkShare -DriveLetter \$share\.DriveLetter -ReturnStatus'
            $disconnect | Should Match "ErrorType -eq 'NotMapped'"
            $disconnect | Should Not Match 'Test-ShareConnection'
        }
    }

    Context "Persistent AutoMap script" {
        It "uses the configured net use timeout and structured wrapper" {
            $scriptText = Get-Content -Path $script:ScriptPath -Raw

            $scriptText | Should Match 'function Invoke-AutoMapNetUseMap'
            $scriptText | Should Match '\$cfg\.Preferences\.PSObject\.Properties\[''NetUseTimeoutSeconds''\]'
            $scriptText | Should Match 'Wait-Job -Job \$job -Timeout \$TimeoutSeconds'
            $scriptText | Should Match 'Mapping attempt \$\{i\}: \$drive \(\$name, timeout \$\{netUseTimeoutSeconds\}s\)'
        }

        It "does not map through cmd.exe with interpolated passwords" {
            $scriptText = Get-Content -Path $script:ScriptPath -Raw

            $scriptText | Should Not Match 'cmd /c "net use `"\$drive`" `"\$share`" /user:\$user \$plainPW'
            $scriptText | Should Not Match 'net use \$drive \$share /USER:'
            $scriptText | Should Match '& \$map -Drive \$drive -Share \$share -Username \$username -Password \$password -Remember \$true'
        }

        It "frees SecureString BSTR memory after plaintext extraction" {
            $scriptText = Get-Content -Path $script:ScriptPath -Raw

            $scriptText | Should Match 'function Convert-SecureStringToPlainText'
            $scriptText | Should Match 'ZeroFreeBSTR\(\$bstrPtr\)'
        }

        It "prepares Windows credential targets before persistent mapping" {
            $scriptText = Get-Content -Path $script:ScriptPath -Raw

            $scriptText | Should Match 'function Get-AutoMapCredentialTargets'
            $scriptText | Should Match 'function Set-AutoMapCredentialTarget'
            $scriptText | Should Not Match 'cmdkey /delete:\$ServerTarget'
            $scriptText | Should Match 'WriteDomainCredential\(\$ServerTarget, \$Username, \$Password\)'
            $scriptText | Should Match 'foreach \(\$credentialTarget in @\(Get-AutoMapCredentialTargets -SharePath \$share\)\)'
            $scriptText | Should Match 'Set-AutoMapCredentialTarget -ServerTarget \$credentialTarget -Username \$user -Password \$plainPW'
        }

        It "logs active SMB sessions when Windows reports credential conflicts" {
            $scriptText = Get-Content -Path $script:ScriptPath -Raw

            $scriptText | Should Match 'function Get-AutoMapServerConnections'
            $scriptText | Should Match '\$errorType -eq "MultipleConnections"'
            $scriptText | Should Match 'Existing SMB sessions may need to be disconnected'
        }

        It "repairs red-X unavailable SMB mappings before remapping" {
            $scriptText = Get-Content -Path $script:ScriptPath -Raw

            $scriptText | Should Match 'function Get-AutoMapSmbMapping'
            $scriptText | Should Match 'New-SmbMapping -LocalPath \$Drive -RemotePath \$Share'
            $scriptText | Should Match 'Reconnect in place first'
        }
    }

    Context "Friendly GUI network path entry" {
        It "trims pasted whitespace and matching surrounding quotes" {
            (ConvertTo-UncPathInput -Path '  "\\server\share"  ').Path | Should Be '\\server\share'
            (ConvertTo-UncPathInput -Path "  '\\server\share'  ").Path | Should Be '\\server\share'
        }
        It "suggests the malformed server prefix without silently changing it" {
            $result = ConvertTo-UncPathInput -Path '\\`\192.168.1.100\share'
            $result.Path | Should Be '\\`\192.168.1.100\share'
            $result.Suggestion | Should Be '\\192.168.1.100\share'
        }
        It "preserves backticks inside share and folder names" {
            $result = ConvertTo-UncPathInput -Path '\\server\back`up\folder`name'
            $result.Path | Should Be '\\server\back`up\folder`name'
            $result.Suggestion | Should BeNullOrEmpty
        }
        It "supports omitted UNC prefixes and leaves empty input invalid" {
            (ConvertTo-UncPathInput -Path 'server\share').Path | Should Be '\\server\share'
        }

        It "repairs paths typed or pasted in other forms" {
            foreach ($typed in @('\192.168.1.100\share', '\\\192.168.1.100\share', '\\192.168.1.100\\share', '//192.168.1.100/share',
                '192.168.1.100/share', 'smb://192.168.1.100/share', 'SMB://192.168.1.100/share/', 'file://192.168.1.100/share', '\\192.168.1.100\share\')) {
                (ConvertTo-UncPathInput -Path $typed).Path | Should Be '\\192.168.1.100\share'
            }
            (ConvertTo-UncPathInput -Path '\\nas\backup\photos 2024\').Path | Should Be '\\nas\backup\photos 2024'
            (ConvertTo-UncPathInput -Path '\\').Path | Should Be ''
        }

        It "explains paths that cannot be repaired" {
            (Get-UncPathValidation -Path (ConvertTo-UncPathInput -Path '\\192.168.1.100').Path).Message | Should Match 'Add the share name after the server, such as \\\\192\.168\.1\.100\\share'
            (Get-UncPathValidation -Path (ConvertTo-UncPathInput -Path 'C:\Backup').Path).Message | Should Match 'folder on this PC'
            (Test-ValidUncPath -Path (ConvertTo-UncPathInput -Path ' ').Path) | Should Be $false
        }
    }

    Context "Shared share credential workflow" {
        BeforeEach {
            function Get-ShareConfiguration { return @([PSCustomObject]@{ Name = 'Other share'; Username = 'test' }) }
            function Write-Host { param($Object, $ForegroundColor) }
            function Get-CredentialForShare { param($Username) return (New-Object System.Management.Automation.PSCredential('test', (ConvertTo-SecureString synthetic -AsPlainText -Force))) }
            function Save-Credential { param($Credential, [switch]$PassThru) $script:CredentialWrites++; return $true }
            $script:CredentialWrites = 0
        }
        It "reuses a saved credential without writing or prompting for a password" {
            function Read-Host { param($Prompt) return '' }
            function Read-Password { param($Prompt) throw 'Unexpected password prompt' }
            (Confirm-ShareCredential -Username test) | Should Be $true
            $script:CredentialWrites | Should Be 0
        }
        It "cancels without writing credentials" {
            function Read-Host { param($Prompt) return 'C' }
            (Confirm-ShareCredential -Username test) | Should Be $false
            $script:CredentialWrites | Should Be 0
        }

        It "keeps unchanged credentials without asking any questions" {
            function Read-Host { param($Prompt) throw 'Unexpected prompt' }
            (Confirm-ShareCredential -Username test -KeepExisting) | Should Be $true
            $script:CredentialWrites | Should Be 0
        }

        It "requires confirmation for an explicit password replacement" {
            function Read-Host { param($Prompt) return 'N' }
            function Read-Password { param($Prompt) throw 'Unexpected password capture' }
            (Confirm-ShareCredential -Username test -KeepExisting -ReplaceExisting) | Should Be $false
            $script:CredentialWrites | Should Be 0
        }

        It "goes directly to password entry when only the edited share uses it" {
            function Get-ShareConfiguration { return @([PSCustomObject]@{ Id = 'current'; Name = 'Test'; Username = 'test' }) }
            function Read-Host { param($Prompt) throw 'Unnecessary confirmation' }
            function Read-Password { param($Prompt) return (ConvertTo-SecureString replacement -AsPlainText -Force) }
            (Confirm-ShareCredential -Username test -ReplaceExisting -ShareId current) | Should Be $true
            $script:CredentialWrites | Should Be 1
        }

        It "continues editing with the existing password after empty replacement input" {
            function Get-ShareConfiguration { return @() }
            function Read-Password { param($Prompt) return (New-Object System.Security.SecureString) }
            (Confirm-ShareCredential -Username test -ReplaceExisting -ShareId current) | Should Be $true
            $script:CredentialWrites | Should Be 0
        }

        It "does not accept empty input when no saved credential exists" {
            function Get-CredentialForShare { param($Username) return $null }
            function Get-ShareConfiguration { return @() }
            function Read-Password { param($Prompt) return (New-Object System.Security.SecureString) }
            (Confirm-ShareCredential -Username test -ReplaceExisting -ShareId current) | Should Be $false
            $script:CredentialWrites | Should Be 0
        }

        It "still captures missing credentials when keeping the username" {
            function Get-CredentialForShare { param($Username) return $null }
            function Get-ShareConfiguration { return @() }
            function Read-Password { param($Prompt) return (ConvertTo-SecureString synthetic -AsPlainText -Force) }
            (Confirm-ShareCredential -Username test -KeepExisting) | Should Be $true
            $script:CredentialWrites | Should Be 1
        }
        It "replaces a credential only after the explicit update choice" {
            function Read-Host { param($Prompt) return 'U' }
            function Read-Password { param($Prompt) return (ConvertTo-SecureString replacement -AsPlainText -Force) }
            (Confirm-ShareCredential -Username test) | Should Be $true
            $script:CredentialWrites | Should Be 1
        }
        It "propagates a credential save failure" {
            function Read-Host { param($Prompt) return 'U' }
            function Read-Password { param($Prompt) return (ConvertTo-SecureString replacement -AsPlainText -Force) }
            function Save-Credential { param($Credential, [switch]$PassThru) return $false }
            (Confirm-ShareCredential -Username test) | Should Be $false
        }
    }

    Context "Conservative data cleanup" {
        BeforeEach {
            $cleanupFolder = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $cleanupFolder | Out-Null
            foreach ($name in @('Share_Manager_2020-01-01_000000.log', 'Share_Manager_2020-02-01_000000.log', 'Share_Manager_2020-03-01_000000.log', 'shares_preimport_20200101_000000.json', 'creds.json', 'Share_Manager.log', 'unknown.log')) {
                $path = Join-Path $cleanupFolder $name
                Set-Content -LiteralPath $path -Value 'fixture'
                (Get-Item -LiteralPath $path).LastWriteTime = [datetime]'2020-01-01'
            }
        }
        It "previews only old recognized archives while retaining the newest two" {
            $result = @(Invoke-DataCleanup -Folder $cleanupFolder)
            $result.Count | Should Be 1
            $result[0].Name | Should Be 'Share_Manager_2020-01-01_000000.log'
            $result[0].Status | Should Be 'Preview'
            @(Get-ChildItem -LiteralPath $cleanupFolder).Count | Should Be 7
        }
        It "deletes only eligible archives on explicit apply" {
            $result = @(Invoke-DataCleanup -Folder $cleanupFolder -Apply -Confirm:$false)
            $result[0].Status | Should Be 'Removed'
            @(Get-ChildItem -LiteralPath $cleanupFolder).Count | Should Be 6
            (Test-Path -LiteralPath (Join-Path $cleanupFolder 'creds.json')) | Should Be $true
            (Test-Path -LiteralPath (Join-Path $cleanupFolder 'shares_preimport_20200101_000000.json')) | Should Be $true
        }
        It "honors WhatIf and preserves recently modified archives" {
            Invoke-DataCleanup -Folder $cleanupFolder -Apply -WhatIf | Out-Null
            @(Get-ChildItem -LiteralPath $cleanupFolder).Count | Should Be 7
            (Get-Item -LiteralPath (Join-Path $cleanupFolder 'Share_Manager_2020-01-01_000000.log')).LastWriteTime = Get-Date
            @(Get-DataCleanupCandidates -Folder $cleanupFolder).Count | Should Be 0
        }
    }

    Context "Automatic startup cleanup" {
        It "applies cleanup without prompting and logs the result" {
            function Invoke-DataCleanup {
                [CmdletBinding(SupportsShouldProcess)] param([switch]$Apply, $CurrentScriptPath)
                $Apply.IsPresent | Should Be $true
                $PSBoundParameters['Confirm'] | Should Be $false
                return [PSCustomObject]@{ Status = 'Removed' }
            }
            function Write-ActionLog { param($Message, $Level, $Category) $script:CleanupMessage = $Message }
            Invoke-StartupDataCleanup
            $script:CleanupMessage | Should Match '1 removed, 0 failed'
        }
        It "does not stop startup when cleanup or logging fails" {
            function Invoke-DataCleanup { [CmdletBinding(SupportsShouldProcess)] param([switch]$Apply, $CurrentScriptPath) throw 'Synthetic access denied' }
            function Write-ActionLog { param($Message, $Level, $Category) throw 'Synthetic log failure' }
            { Invoke-StartupDataCleanup } | Should Not Throw
        }
    }

    Context "Updater backup retention" {
        BeforeEach {
            $backupFolder = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $backupFolder | Out-Null
            $targetScript = Join-Path $backupFolder 'Custom Manager.ps1'
            Set-Content -LiteralPath $targetScript -Value '# fixture'
            $oldBackup = $null
            foreach ($stamp in @('20200101-000000', '20200201-000000', '20200301-000000')) {
                $path = $targetScript + '.' + $stamp + '.' + [guid]::NewGuid().ToString('N') + '.bak'
                Set-Content -LiteralPath $path -Value 'backup'
                (Get-Item -LiteralPath $path).LastWriteTime = [datetime]'2020-01-01'
                if (-not $oldBackup) { $oldBackup = $path }
            }
            Set-Content -LiteralPath ($targetScript + '.bak') -Value 'manual backup'
            Set-Content -LiteralPath (Join-Path $backupFolder 'Other.ps1.20200101-000000.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.bak') -Value 'other script'
        }
        It "previews exact updater backups without touching manual or other-script backups" {
            $result = @(Invoke-DataCleanup -Folder $backupFolder -CurrentScriptPath $targetScript)
            $result.Count | Should Be 1
            $result[0].Status | Should Be 'Preview'
            (Test-Path -LiteralPath $oldBackup) | Should Be $true
        }
        It "keeps two rollback backups on apply and honors WhatIf" {
            Invoke-DataCleanup -Folder $backupFolder -CurrentScriptPath $targetScript -Apply -WhatIf | Out-Null
            (Test-Path -LiteralPath $oldBackup) | Should Be $true
            Invoke-DataCleanup -Folder $backupFolder -CurrentScriptPath $targetScript -Apply -Confirm:$false | Out-Null
            (Test-Path -LiteralPath $oldBackup) | Should Be $false
            @(Get-ChildItem -LiteralPath $backupFolder).Count | Should Be 5
        }
        It "preserves recently modified backups despite old filename timestamps" {
            (Get-Item -LiteralPath $oldBackup).LastWriteTime = Get-Date
            @(Get-UpdateBackupCleanupCandidates -CurrentScriptPath $targetScript).Count | Should Be 0
        }
    }

    Context "Category suggestions" {
        It "offers starter categories without creating empty filters" {
            function Get-CachedConfig { return [PSCustomObject]@{ Shares = @() } }
            @(Get-ShareCategories -IncludeSuggestions).Count | Should Be 6
            @(Get-ShareCategories).Count | Should Be 1
        }
        It "preserves custom categories without duplicating defaults" {
            function Get-CachedConfig { return [PSCustomObject]@{ Shares = @([PSCustomObject]@{ Category = 'home' }, [PSCustomObject]@{ Category = 'Archive' }) } }
            $categories = @(Get-ShareCategories -IncludeSuggestions)
            $categories.Count | Should Be 7
            ($categories -contains 'Archive') | Should Be $true
            @($categories | Where-Object { $_ -eq 'Home' }).Count | Should Be 1
        }
    }

    Context "First-time setup save failures" {
        It "stops CLI setup when its initial state cannot be saved" {
            function Set-TerminalBlackBackground { param([switch]$Refresh) }
            function Read-Host { param($Prompt) return '' }
            function Write-Host { param($Object, $ForegroundColor) }
            function Import-AllShares { return (New-DefaultSharesConfig) }
            function Get-CachedConfig { return (New-DefaultSharesConfig) }
            function Save-AllShares { param($Config) return $false }
            function Clear-ConfigCache { $script:SetupCacheCleared = $true }
            $script:SetupCacheCleared = $false
            $result = Initialize-Config-CLI
            $result | Should Be $false
            $script:SetupCacheCleared | Should Be $true
        }

        It "reports failed replacement and preserves the previous configuration" {
            $sharesPath = Join-Path $TestDrive 'failed-save.json'
            $UseGUI = $false
            $original = '{"Shares":[],"marker":"original"}'
            Set-Content -LiteralPath $sharesPath -Value $original
            function Move-Item {
                [CmdletBinding()] param($LiteralPath, $Destination, [switch]$Force)
                Write-Error 'Synthetic replacement failure'
            }
            function Write-ActionLog { param($Message, $Level, $Category, $Data) }
            (Save-AllShares -Config (New-DefaultSharesConfig)) | Should Be $false
            (Get-Content -LiteralPath $sharesPath -Raw).Trim() | Should Be $original
            (Test-Path -LiteralPath "$sharesPath.tmp") | Should Be $false
        }
    }

    Context "First-time setup choices" {
        It "requires setup for new and explicitly unfinished configs, but accepts legacy shares" {
            (Test-FirstRunNeeded -Config (New-DefaultSharesConfig)) | Should Be $true
            (Test-FirstRunNeeded -Config ([PSCustomObject]@{ Shares = @([PSCustomObject]@{ Name = 'Legacy' }) })) | Should Be $false
            (Test-FirstRunNeeded -Config ([PSCustomObject]@{ Shares = @(); SetupCompleted = $true })) | Should Be $false
            (Test-FirstRunNeeded -Config ([PSCustomObject]@{ Shares = @([PSCustomObject]@{ Name = 'Partial' }); SetupCompleted = $false })) | Should Be $true
            (Test-FirstRunNeeded -Config ([PSCustomObject]@{ Shares = @(); SetupCompleted = 'false' })) | Should Be $true
            (Test-FirstRunNeeded -Config ([PSCustomObject]@{ Shares = $null })) | Should Be $true
        }

        It "marks setup unfinished before the share action and complete only at the end" {
            $script:SetupConfig = New-DefaultSharesConfig
            Mock Get-CachedConfig { return $script:SetupConfig }
            Mock Save-AllShares { return $true }
            (Start-FirstRunSetup) | Should Be $true
            $script:SetupConfig.SetupCompleted | Should Be $false
            $prefs = (New-DefaultSharesConfig).Preferences
            $prefs.PreferredMode = 'CLI'
            (Complete-FirstRunSetup -Preferences $prefs) | Should Be $true
            $script:SetupConfig.SetupCompleted | Should Be $true
            $script:SetupConfig.Preferences.PreferredMode | Should Be 'CLI'
        }

        It "lets CLI users start empty without launching the add-share dialog" {
            $script:SetupAnswers = @('', '3')
            $script:SetupAnswerIndex = 0
            Mock Read-CliPrompt { $answer = $script:SetupAnswers[$script:SetupAnswerIndex]; $script:SetupAnswerIndex++; return $answer }
            Mock Start-FirstRunSetup { return $true }
            Mock Complete-FirstRunSetup { return $true }
            Mock Get-ShareConfiguration { return @() }
            Mock Add-NewShareCli { }
            Mock Set-TerminalBlackBackground { }
            Mock Write-Host { }
            Mock Write-CliMenuOption { }
            (Initialize-Config-CLI) | Should Be $true
            Assert-MockCalled Add-NewShareCli -Times 0 -Exactly -Scope It
            Assert-MockCalled Complete-FirstRunSetup -Times 1 -Exactly -Scope It -ParameterFilter { $Preferences.PreferredMode -eq 'CLI' }
        }

        It "returns to CLI setup choices after a cancelled add" {
            $script:SetupAnswers = @('', '1', '3')
            $script:SetupAnswerIndex = 0
            Mock Read-CliPrompt { $answer = $script:SetupAnswers[$script:SetupAnswerIndex]; $script:SetupAnswerIndex++; return $answer }
            Mock Start-FirstRunSetup { return $true }
            Mock Complete-FirstRunSetup { return $true }
            Mock Get-ShareConfiguration { return @() }
            Mock Add-NewShareCli { }
            Mock Set-TerminalBlackBackground { }
            Mock Write-Host { }
            Mock Write-CliMenuOption { }
            (Initialize-Config-CLI) | Should Be $true
            Assert-MockCalled Add-NewShareCli -Times 1 -Exactly -Scope It
            $script:SetupAnswerIndex | Should Be 3
        }

        It "completes CLI setup after a share is actually saved" {
            $script:SetupAnswers = @('', '1')
            $script:SetupAnswerIndex = 0
            $script:SavedShareCount = 0
            Mock Read-CliPrompt { $answer = $script:SetupAnswers[$script:SetupAnswerIndex]; $script:SetupAnswerIndex++; return $answer }
            Mock Start-FirstRunSetup { return $true }
            Mock Complete-FirstRunSetup { return $true }
            Mock Get-ShareConfiguration { if ($script:SavedShareCount -gt 0) { return [PSCustomObject]@{ Name = 'Saved' } }; return @() }
            Mock Add-NewShareCli { $script:SavedShareCount++ }
            Mock Set-TerminalBlackBackground { }
            Mock Write-Host { }
            Mock Write-CliMenuOption { }
            (Initialize-Config-CLI) | Should Be $true
            Assert-MockCalled Add-NewShareCli -Times 1 -Exactly -Scope It
            Assert-MockCalled Complete-FirstRunSetup -Times 1 -Exactly -Scope It
        }

        It "keeps all advanced CLI setup preferences available and bounded" {
            $script:SetupAnswers = @('y', '2', 'y', 'n', 'y', '2', '7', '30', '3')
            $script:SetupAnswerIndex = 0
            $script:SavedSetupPreferences = $null
            Mock Read-CliPrompt { $answer = $script:SetupAnswers[$script:SetupAnswerIndex]; $script:SetupAnswerIndex++; return $answer }
            Mock Start-FirstRunSetup { return $true }
            Mock Complete-FirstRunSetup { $script:SavedSetupPreferences = $Preferences; return $true }
            Mock Get-ShareConfiguration { return @() }
            Mock Set-TerminalBlackBackground { }
            Mock Write-Host { }
            Mock Write-CliMenuOption { }
            (Initialize-Config-CLI) | Should Be $true
            $script:SavedSetupPreferences.PreferredMode | Should Be 'GUI'
            $script:SavedSetupPreferences.PersistentMapping | Should Be $true
            $script:SavedSetupPreferences.UnmapOldMapping | Should Be $false
            $script:SavedSetupPreferences.SyncShareNameToDriveLabel | Should Be $true
            $script:SavedSetupPreferences.Theme | Should Be 'Modern'
            $script:SavedSetupPreferences.UncProbeTimeoutSeconds | Should Be 7
            $script:SavedSetupPreferences.NetUseTimeoutSeconds | Should Be 30
        }

        It "lets CLI users retry after a failed restore" {
            $script:SetupAnswers = @('', '2', 'missing.json', '3')
            $script:SetupAnswerIndex = 0
            Mock Read-CliPrompt { $answer = $script:SetupAnswers[$script:SetupAnswerIndex]; $script:SetupAnswerIndex++; return $answer }
            Mock Start-FirstRunSetup { return $true }
            Mock Complete-FirstRunSetup { return $true }
            Mock Get-ShareConfiguration { return @() }
            Mock Import-ShareConfiguration { return @{ Success = $false; Added = 0 } }
            Mock Set-TerminalBlackBackground { }
            Mock Write-Host { }
            Mock Write-CliMenuOption { }
            (Initialize-Config-CLI) | Should Be $true
            Assert-MockCalled Import-ShareConfiguration -Times 1 -Exactly -Scope It
            $script:SetupAnswerIndex | Should Be 4
        }

        It "lets GUI users start empty with GUI as the default startup mode" {
            Mock Start-FirstRunSetup { return $true }
            Mock Complete-FirstRunSetup { return $true }
            Mock Show-FirstRunChoiceGUI { return [PSCustomObject]@{ Action = 'Finish' } }
            Mock Show-FirstRunMessageGUI { }
            Mock Get-ShareConfiguration { return @() }
            Mock Show-AddShareDialog { }
            (Initialize-Config-GUI) | Should Be $true
            Assert-MockCalled Show-AddShareDialog -Times 0 -Exactly -Scope It
            Assert-MockCalled Complete-FirstRunSetup -Times 1 -Exactly -Scope It -ParameterFilter { $Preferences.PreferredMode -eq 'GUI' -and $Preferences.Theme -eq 'Modern' -and -not $Preferences.PersistentMapping }
        }

        It "opens preferences during GUI setup and saves the selected values" {
            $script:GuiSetupChoices = @('Preferences', 'Finish')
            $script:GuiSetupChoiceIndex = 0
            Mock Start-FirstRunSetup { return $true }
            Mock Complete-FirstRunSetup { return $true }
            Mock Show-FirstRunChoiceGUI {
                $action = $script:GuiSetupChoices[$script:GuiSetupChoiceIndex]
                $script:GuiSetupChoiceIndex++
                return [PSCustomObject]@{ Action = $action }
            }
            Mock Show-PreferencesForm {
                $CurrentPrefs.PersistentMapping = $true
                $CurrentPrefs.Theme = 'Classic'
                return $CurrentPrefs
            }
            Mock Show-FirstRunMessageGUI { }
            Mock Get-ShareConfiguration { return @() }
            Mock Set-GuiVisualStyle { }
            (Initialize-Config-GUI) | Should Be $true
            Assert-MockCalled Show-PreferencesForm -Times 1 -Exactly -Scope It
            Assert-MockCalled Set-GuiVisualStyle -Times 1 -Exactly -Scope It -ParameterFilter { $Theme -eq 'Modern' }
            Assert-MockCalled Set-GuiVisualStyle -Times 1 -Exactly -Scope It -ParameterFilter { $Theme -eq 'Classic' }
            Assert-MockCalled Complete-FirstRunSetup -Times 1 -Exactly -Scope It -ParameterFilter { $Preferences.PersistentMapping -and $Preferences.Theme -eq 'Classic' }
        }

        It "does not complete GUI setup after a cancelled add" {
            $script:GuiSetupChoices = @('Add', 'Cancel')
            $script:GuiSetupChoiceIndex = 0
            Mock Start-FirstRunSetup { return $true }
            Mock Complete-FirstRunSetup { return $true }
            Mock Show-FirstRunChoiceGUI {
                $action = $script:GuiSetupChoices[$script:GuiSetupChoiceIndex]
                $script:GuiSetupChoiceIndex++
                return [PSCustomObject]@{ Action = $action; Advanced = $false }
            }
            Mock Show-FirstRunMessageGUI { }
            Mock Get-ShareConfiguration { return @() }
            Mock Show-AddShareDialog { }
            (Initialize-Config-GUI) | Should Be $false
            Assert-MockCalled Complete-FirstRunSetup -Times 0 -Exactly -Scope It
            $script:GuiSetupChoiceIndex | Should Be 2
        }

        It "returns to GUI setup after each added share until Finish is chosen" {
            $script:SavedShareCount = 0
            $script:GuiSetupChoices = @('Add', 'Add', 'Finish')
            $script:GuiSetupChoiceIndex = 0
            Mock Start-FirstRunSetup { return $true }
            Mock Complete-FirstRunSetup { return $true }
            Mock Show-FirstRunChoiceGUI {
                $action = $script:GuiSetupChoices[$script:GuiSetupChoiceIndex]
                $script:GuiSetupChoiceIndex++
                return [PSCustomObject]@{ Action = $action }
            }
            Mock Show-FirstRunMessageGUI { }
            Mock Get-ShareConfiguration {
                for ($i = 1; $i -le $script:SavedShareCount; $i++) { [PSCustomObject]@{ Name = "Saved $i" } }
            }
            Mock Show-AddShareDialog { $script:SavedShareCount++ }
            (Initialize-Config-GUI) | Should Be $true
            Assert-MockCalled Show-AddShareDialog -Times 2 -Exactly -Scope It
            Assert-MockCalled Complete-FirstRunSetup -Times 1 -Exactly -Scope It
            $script:GuiSetupChoiceIndex | Should Be 3
        }

        It "lets GUI setup edit a saved share before finishing" {
            $script:GuiSetupChoices = @('Edit', 'Finish')
            $script:GuiSetupChoiceIndex = 0
            Mock Start-FirstRunSetup { return $true }
            Mock Complete-FirstRunSetup { return $true }
            Mock Show-FirstRunChoiceGUI {
                $action = $script:GuiSetupChoices[$script:GuiSetupChoiceIndex]
                $script:GuiSetupChoiceIndex++
                return [PSCustomObject]@{ Action = $action; ShareId = 'share-1' }
            }
            Mock Get-ShareConfiguration { return [PSCustomObject]@{ Id = 'share-1'; Name = 'Saved' } }
            Mock Show-ManageShareDialog { }
            Mock Show-FirstRunMessageGUI { }
            (Initialize-Config-GUI) | Should Be $true
            Assert-MockCalled Show-ManageShareDialog -Times 1 -Exactly -Scope It -ParameterFilter { $ShareId -eq 'share-1' -and $FromSetup }
            Assert-MockCalled Complete-FirstRunSetup -Times 1 -Exactly -Scope It
        }

        It "lets GUI setup remove an accidental share before finishing" {
            $script:GuiSetupChoices = @('Remove', 'Finish')
            $script:GuiSetupChoiceIndex = 0
            Mock Start-FirstRunSetup { return $true }
            Mock Complete-FirstRunSetup { return $true }
            Mock Show-FirstRunChoiceGUI {
                $action = $script:GuiSetupChoices[$script:GuiSetupChoiceIndex]
                $script:GuiSetupChoiceIndex++
                return [PSCustomObject]@{ Action = $action; ShareId = 'share-1' }
            }
            Mock Get-ShareConfiguration { return @() }
            Mock Remove-FirstRunShareGUI { return $true }
            Mock Show-FirstRunMessageGUI { }
            (Initialize-Config-GUI) | Should Be $true
            Assert-MockCalled Remove-FirstRunShareGUI -Times 1 -Exactly -Scope It -ParameterFilter { $ShareId -eq 'share-1' }
            Assert-MockCalled Complete-FirstRunSetup -Times 1 -Exactly -Scope It
        }

        It "returns to GUI choices after a failed restore" {
            $script:GuiSetupChoices = @('Restore', 'Finish')
            $script:GuiSetupChoiceIndex = 0
            Mock Start-FirstRunSetup { return $true }
            Mock Complete-FirstRunSetup { return $true }
            Mock Show-FirstRunChoiceGUI {
                $action = $script:GuiSetupChoices[$script:GuiSetupChoiceIndex]
                $script:GuiSetupChoiceIndex++
                return [PSCustomObject]@{ Action = $action; Advanced = $false }
            }
            Mock Select-FirstRunBackupGUI { return 'missing.json' }
            Mock Import-ShareConfiguration { return @{ Success = $false; Added = 0 } }
            Mock Show-FirstRunMessageGUI { }
            Mock Get-ShareConfiguration { return @() }
            (Initialize-Config-GUI) | Should Be $true
            Assert-MockCalled Import-ShareConfiguration -Times 1 -Exactly -Scope It
            $script:GuiSetupChoiceIndex | Should Be 2
        }

        It "returns to GUI choices after a successful restore" {
            $script:GuiSetupChoices = @('Restore', 'Finish')
            $script:GuiSetupChoiceIndex = 0
            Mock Start-FirstRunSetup { return $true }
            Mock Complete-FirstRunSetup { return $true }
            Mock Show-FirstRunChoiceGUI {
                $action = $script:GuiSetupChoices[$script:GuiSetupChoiceIndex]
                $script:GuiSetupChoiceIndex++
                return [PSCustomObject]@{ Action = $action }
            }
            Mock Select-FirstRunBackupGUI { return 'backup.json' }
            Mock Import-ShareConfiguration { return @{ Success = $true; Added = 1 } }
            Mock Show-FirstRunMessageGUI { }
            Mock Get-ShareConfiguration { return [PSCustomObject]@{ Name = 'Restored' } }
            (Initialize-Config-GUI) | Should Be $true
            Assert-MockCalled Import-ShareConfiguration -Times 1 -Exactly -Scope It
            Assert-MockCalled Complete-FirstRunSetup -Times 1 -Exactly -Scope It
            $script:GuiSetupChoiceIndex | Should Be 2
        }
    }

    Context "First-time setup persistence" {
        It "persists an intentionally empty setup across configuration reloads" {
            $sharesPath = Join-Path $TestDrive 'first-run.json'
            Mock Write-ActionLog { }
            Clear-ConfigCache
            (Start-FirstRunSetup) | Should Be $true
            Clear-ConfigCache
            (Test-FirstRunNeeded -Config (Import-AllShares)) | Should Be $true
            $prefs = (New-DefaultSharesConfig).Preferences
            $prefs.PreferredMode = 'CLI'
            (Complete-FirstRunSetup -Preferences $prefs) | Should Be $true
            Clear-ConfigCache
            $saved = Import-AllShares
            (Test-FirstRunNeeded -Config $saved) | Should Be $false
            $saved.Shares.Count | Should Be 0
            $saved.Preferences.PreferredMode | Should Be 'CLI'
        }
    }

    Context "CLI add-share review" {
        BeforeEach {
            $script:AddFields = @('Test', 'Z', 'user')
            $script:AddFieldIndex = 0
            $script:AddPrompts = @('notes', '2')
            $script:AddPromptIndex = 0
            $script:AddOutput = ''
            Mock Clear-Host { }
            Mock Write-Host { $script:AddOutput += [string]$Object + "`n" }
            Mock Write-CliMenuOption { }
            Mock Read-ValidatedInput { $value = $script:AddFields[$script:AddFieldIndex]; $script:AddFieldIndex++; return $value }
            Mock Read-CliUncPath { return '\\server\share' }
            Mock Read-CliPrompt { $value = $script:AddPrompts[$script:AddPromptIndex]; $script:AddPromptIndex++; return $value }
            Mock Get-ShareConfiguration { return @() }
            Mock Get-RecentUsernames { return @() }
            Mock Get-CachedConfig { return [PSCustomObject]@{ Shares = @() } }
            Mock Get-CredentialForShare { return (New-Object System.Management.Automation.PSCredential('user', (ConvertTo-SecureString 'synthetic' -AsPlainText -Force))) }
            Mock Confirm-ShareCredential { return $true }
            Mock Add-ShareConfiguration { return [PSCustomObject]@{ Id = 'saved-id' } }
            Mock Connect-NetworkShare { return @{ Success = $true; Verified = $true } }
        }

        It "saves without a second credential or connect prompt when Save only is chosen" {
            Add-NewShareCli
            Assert-MockCalled Confirm-ShareCredential -Times 1 -Exactly -Scope It
            Assert-MockCalled Add-ShareConfiguration -Times 1 -Exactly -Scope It
            Assert-MockCalled Connect-NetworkShare -Times 0 -Exactly -Scope It
            $script:AddPromptIndex | Should Be 2
            $script:AddOutput | Should Match 'saved as Z:'
        }

        It "shows that a password prompt follows the review action" {
            $script:CredentialLookups = 0
            Mock Get-CredentialForShare {
                $script:CredentialLookups++
                if ($script:CredentialLookups -eq 1) { return $null }
                return (New-Object System.Management.Automation.PSCredential('user', (ConvertTo-SecureString 'synthetic' -AsPlainText -Force)))
            }
            $script:AddPrompts = @('notes', '2')
            Add-NewShareCli
            Assert-MockCalled Write-CliMenuOption -Times 1 -Exactly -Scope It -ParameterFilter { $Label -eq 'Enter password, save and connect' }
            Assert-MockCalled Write-CliMenuOption -Times 1 -Exactly -Scope It -ParameterFilter { $Label -eq 'Enter password and save only' }
        }

        It "does not call an unverified mapping a verified connection" {
            $script:AddPrompts = @('notes', '1')
            Mock Connect-NetworkShare { return @{ Success = $true; Verified = $false } }
            Add-NewShareCli
            Assert-MockCalled Connect-NetworkShare -Times 1 -Exactly -Scope It -ParameterFilter { $ReturnStatus -and $Silent }
            $script:AddOutput | Should Match 'could not be verified'
            $script:AddOutput | Should Not Match 'connected and verified'
        }

        It "keeps a saved share when its immediate connection fails" {
            $script:AddPrompts = @('notes', '1')
            Mock Connect-NetworkShare { return @{ Success = $false; ErrorMessage = 'Server unavailable' } }
            Add-NewShareCli
            Assert-MockCalled Add-ShareConfiguration -Times 1 -Exactly -Scope It
            $script:AddOutput | Should Match 'Share saved, but connection failed: Server unavailable'
            $script:AddOutput | Should Not Match 'connected and verified'
        }

        It "returns from a cancelled password step to review with fields intact" {
            $script:AddPrompts = @('notes', '1', '2')
            $script:CredentialAttempts = 0
            Mock Confirm-ShareCredential {
                $script:CredentialAttempts++
                return $script:CredentialAttempts -gt 1
            }
            Add-NewShareCli
            $script:CredentialAttempts | Should Be 2
            Assert-MockCalled Add-ShareConfiguration -Times 1 -Exactly -Scope It -ParameterFilter { $Name -eq 'Test' -and $SharePath -eq '\\server\share' }
            $script:AddOutput | Should Match 'entries are still here for review'
        }
    }

    Context "AutoMap authentication and access" {
        BeforeEach {
            $sourceAst = [System.Management.Automation.Language.Parser]::ParseFile($script:ScriptPath, [ref]$null, [ref]$null)
            $autoSource = $sourceAst.Find({ param($node) $node -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $node.Value -like '*function Set-AutoMapCredentialTarget*' }, $true).Value
            $autoErrors = $null
            $autoAst = [System.Management.Automation.Language.Parser]::ParseInput($autoSource, [ref]$null, [ref]$autoErrors)
            $autoErrors.Count | Should Be 0
            foreach ($definition in @($autoAst.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] })) {
                . ([scriptblock]::Create($definition.Extent.Text))
            }
            $loop = $autoAst.Find({ param($node) $node -is [System.Management.Automation.Language.ForEachStatementAst] -and $node.Extent.Text -like 'foreach ($s in $cfg.Shares)*' }, $true)
            $script:AutoLoop = [scriptblock]::Create($loop.Extent.Text)
            $script:NativeCalls = 0
            $script:DeletedMappings = 0
            $script:MapCalls = 0
            $script:WorkerResult = $null
            function Start-Job { param($ScriptBlock, $ArgumentList) $workerArguments = @($ArgumentList); $script:WorkerResult = & $ScriptBlock @workerArguments; return 'synthetic-job' }
            function Wait-Job { param($Job, $Timeout) return $Job }
            function Receive-Job { [CmdletBinding()] param($Job) return $script:WorkerResult }
            function Stop-Job { [CmdletBinding()] param($Job) }
            function Remove-Job { [CmdletBinding()] param($Job, [switch]$Force) }
            # Stands in for the Windows API mapping; the job receives it as text.
            function Invoke-NativeDriveMapping { param($Drive, $Share, $Username, $Password, $Remember, $Source) [PSCustomObject]@{ ExitCode = 0; Output = "drive=$Drive user=$Username password=$Password remember=$Remember" } }
            function New-SmbMapping {
                [CmdletBinding()] param($LocalPath, $RemotePath, $UserName, $Password, $Persistent, [switch]$SaveCredentials)
                $script:NativeCalls++
                $script:NativePassword = $Password
                $script:NativeSaved = $SaveCredentials.IsPresent
            }
            function Write-Log { param($Message, $Level, $Category, $Data) }
            function Get-AutoMapLocalDrive { param($Drive) return $null }
            function Get-AutoMapSmbMapping { param($Drive) return $null }
            function Invoke-AutoMapNetUseQuery { param($Drive, $TimeoutSeconds) return '' }
        }

        It "saves explicitly supplied credentials through the SMB API" {
            $result = Invoke-AutoMapNetUseMap -Drive 'Z:' -Share '\\srv\docs' -Username 'test' -Password 'synthetic "& password' -TimeoutSeconds 5
            $result.ExitCode | Should Be 0
            $script:NativeCalls | Should Be 1
            $script:NativeSaved | Should Be $true
            $script:NativePassword | Should Be 'synthetic "& password'
            $result.Backend | Should Be 'New-SmbMapping'
        }

        It "maps through the Windows API directly when the server credential was prepared" {
            $result = Invoke-AutoMapNetUseMap -Drive 'Z:' -Share '\\\\srv\docs' -Username test -Password synthetic -TimeoutSeconds 5 -CredentialPrepared $true
            $result.ExitCode | Should Be 0
            $result.Backend | Should Be 'WNetAddConnection2'
            $result.SaveErrorCode | Should BeNullOrEmpty
            $script:NativeCalls | Should Be 0
            $result.Output | Should Be 'drive=Z: user=test password=synthetic remember=True'
        }

        It "retains the explicit Windows API fallback if saving SMB credentials fails" {
            function New-SmbMapping { [CmdletBinding()] param($LocalPath, $RemotePath, $UserName, $Password, $Persistent, [switch]$SaveCredentials) throw 'Synthetic policy restriction' }
            $result = Invoke-AutoMapNetUseMap -Drive 'Z:' -Share '\\srv\docs' -Username test -Password synthetic -TimeoutSeconds 5
            $result.ExitCode | Should Be 0
            $result.Backend | Should Be 'WNetAddConnection2'
            $result.Output | Should Match 'user=test password=synthetic'
        }

        It "does not retry rejected SMB credentials through the Windows API" {
            function New-SmbMapping {
                [CmdletBinding()] param($LocalPath, $RemotePath, $UserName, $Password, $Persistent, [switch]$SaveCredentials)
                throw (New-Object System.Runtime.InteropServices.COMException('Synthetic logon failure', -2147023570))
            }
            $result = Invoke-AutoMapNetUseMap -Drive 'Z:' -Share '\\srv\docs' -Username test -Password synthetic -TimeoutSeconds 5
            $result.ExitCode | Should Be 1326
            $result.Backend | Should Be 'New-SmbMapping'
        }

        It "refuses to switch identities when the configured password is missing" {
            $result = Invoke-AutoMapNetUseMap -Drive 'Z:' -Share '\\srv\docs' -Username test -TimeoutSeconds 5
            $result.ExitCode | Should Be 1326
            $script:NativeCalls | Should Be 0
            $result.Backend | Should BeNullOrEmpty
        }

        It "records the SMB fallback reason without exposing the password" {
            function New-SmbMapping {
                [CmdletBinding()] param($LocalPath, $RemotePath, $UserName, $Password, $Persistent, [switch]$SaveCredentials)
                throw "Synthetic rejection of $Password"
            }
            $result = Invoke-AutoMapNetUseMap -Drive 'Z:' -Share '\\\\srv\docs' -Username test -Password secret123 -TimeoutSeconds 5
            $result.ExitCode | Should Be 0
            $result.SaveErrorType | Should Not BeNullOrEmpty
            $result.SaveErrorMessage | Should Match '\[REDACTED\]'
            $result.SaveErrorMessage | Should Not Match 'secret123'
        }

        It "checks the drive root literally rather than a remembered mapping entry" {
            function Test-Path { [CmdletBinding()] param($LiteralPath, $PathType) $script:ProbePath = $LiteralPath; return $false }
            (Test-AutoMapDriveAccess -Drive 'Z:' -TimeoutSeconds 5) | Should Be $false
            $script:ProbePath | Should Be 'Z:\'
        }

        It "does not count a successful mapping command as accessible" {
            $cfg = [PSCustomObject]@{ Shares = @([PSCustomObject]@{ Enabled = $true; DriveLetter = 'Z'; SharePath = '\\srv\docs'; Username = 'test'; Name = 'Test' }) }
            $credMap = @{ test = (ConvertTo-SecureString synthetic -AsPlainText -Force) }
            $successCount = 0; $failCount = 0; $skipCount = 0; $netUseTimeoutSeconds = 5
            function Set-AutoMapCredentialTarget { param($ServerTarget, $Username, $Password) return @{ Updated = $true; ExitCode = 0 } }
            function Repair-AutoMapUnavailableSmbMapping { param($Drive, $Share, $Username, $Password, $Name) return $false }
            function Get-AutoMapSmbMapping { param($Drive) return $null }
            function Invoke-AutoMapNetUseQuery { param($Drive) return '' }
            function Invoke-AutoMapNetUseMap { param($Drive, $Share, $Username, $Password, $TimeoutSeconds) $script:MapCalls++; return @{ ExitCode = 0; Output = '' } }
            function Test-AutoMapDriveAccess { param($Drive, $TimeoutSeconds) return $false }
            function Start-Sleep { param($Seconds) }
            . $script:AutoLoop
            $successCount | Should Be 0
            $failCount | Should Be 1
            $script:MapCalls | Should Be 3
        }

        It "attempts the configured share directly and recovers from transient network failures" {
            $autoSource | Should Not Match 'Test-NetworkAvailable|Get-NetIPAddress|Get-NetAdapter|8\.8\.8\.8'
            $cfg = [PSCustomObject]@{ Shares = @([PSCustomObject]@{ Enabled = $true; DriveLetter = 'Z'; SharePath = '\\srv\docs'; Username = 'test'; Name = 'Test' }) }
            $credMap = @{ test = (ConvertTo-SecureString synthetic -AsPlainText -Force) }
            $successCount = 0; $failCount = 0; $skipCount = 0; $netUseTimeoutSeconds = 5
            function Set-AutoMapCredentialTarget { param($ServerTarget, $Username, $Password) return @{ Updated = $true; ExitCode = 0 } }
            function Repair-AutoMapUnavailableSmbMapping { param($Drive, $Share, $Username, $Password, $Name) return $false }
            function Get-AutoMapSmbMapping { param($Drive) return $null }
            function Invoke-AutoMapNetUseQuery { param($Drive) return '' }
            function Invoke-AutoMapNetUseMap {
                param($Drive, $Share, $Username, $Password, $TimeoutSeconds)
                $script:MapCalls++
                if ($script:MapCalls -lt 3) { return @{ ExitCode = 2; Output = 'System error 53' } }
                return @{ ExitCode = 0; Output = '' }
            }
            function Test-AutoMapDriveAccess { param($Drive, $TimeoutSeconds) return $true }
            function Start-Sleep { param($Seconds) }
            . $script:AutoLoop
            $script:MapCalls | Should Be 3
            $successCount | Should Be 1
            $failCount | Should Be 0
        }

        It "leaves existing mappings untouched when credentials cannot be loaded" {
            $cfg = [PSCustomObject]@{ Shares = @([PSCustomObject]@{ Enabled = $true; DriveLetter = 'Z'; SharePath = '\\srv\docs'; Username = 'test'; Name = 'Test' }) }
            $credMap = @{}
            $successCount = 0; $failCount = 0; $skipCount = 0
            function Invoke-AutoMapNetUseDelete { param($Drive) $script:DeletedMappings++ }
            function Invoke-AutoMapNetUseMap { param($Drive, $Share, $Username, $Password, $TimeoutSeconds) $script:MapCalls++ }
            . $script:AutoLoop
            $failCount | Should Be 1
            $script:DeletedMappings | Should Be 0
            $script:MapCalls | Should Be 0
        }
    }

    Context "Stable release updater" {
        BeforeEach {
            $script:UpdateTarget = Join-Path $script:TestRoot 'updater-target.ps1'
            $script:UpdateDownload = Join-Path $script:TestRoot 'updater-download.ps1'
            $script:OldUpdateContent = '$version = ''2.4.0''; function Connect-NetworkShare {}; function Start-CliMode {}; function Show-GUI {}'
            $script:NewUpdateContent = $script:OldUpdateContent.Replace('2.4.0', '2.4.1')
            [IO.File]::WriteAllText($script:UpdateTarget, $script:OldUpdateContent)
            [IO.File]::WriteAllText($script:UpdateDownload, $script:NewUpdateContent)
            $script:RawRelease = [PSCustomObject]@{
                tag_name = 'V2.4.1'; draft = $false; prerelease = $false
                assets = @([PSCustomObject]@{
                    name = 'Share_Manager.ps1'; state = 'uploaded'
                    digest = 'sha256:' + (Get-FileHash -LiteralPath $script:UpdateDownload -Algorithm SHA256).Hash
                    size = (Get-Item -LiteralPath $script:UpdateDownload).Length
                    browser_download_url = 'https://github.com/Dantdmnl/Share_Manager/releases/download/V2.4.1/Share_Manager.ps1'
                })
            }
            Mock Invoke-WebRequest { Copy-Item -LiteralPath $script:UpdateDownload -Destination $OutFile }
        }

        It "accepts a stable release and compares versions numerically" {
            $release = ConvertTo-ShareManagerReleaseInfo $script:RawRelease
            $release.Version | Should Be '2.4.1'
            ([version]'2.10.0' -gt [version]$release.Version) | Should Be $true
        }

        It "rejects prereleases and unsupported tags" {
            $script:RawRelease.prerelease = $true
            { ConvertTo-ShareManagerReleaseInfo $script:RawRelease } | Should Throw
            $script:RawRelease.prerelease = $false
            $script:RawRelease.tag_name = 'V2.4.1-preview'
            { ConvertTo-ShareManagerReleaseInfo $script:RawRelease } | Should Throw
        }

        It "rejects missing digests, foreign URLs, and duplicate assets" {
            $originalDigest = $script:RawRelease.assets[0].digest
            $script:RawRelease.assets[0].digest = $null
            { ConvertTo-ShareManagerReleaseInfo $script:RawRelease } | Should Throw
            $script:RawRelease.assets[0].digest = $originalDigest
            $script:RawRelease.assets[0].browser_download_url = 'https://example.com/Share_Manager.ps1'
            { ConvertTo-ShareManagerReleaseInfo $script:RawRelease } | Should Throw
            $script:RawRelease.assets += $script:RawRelease.assets[0]
            { ConvertTo-ShareManagerReleaseInfo $script:RawRelease } | Should Throw
        }

        It "installs verified bytes and retains an exact backup" {
            $release = ConvertTo-ShareManagerReleaseInfo $script:RawRelease
            $installed = Install-ShareManagerUpdate -Release $release -CurrentScriptPath $script:UpdateTarget
            [IO.File]::ReadAllText($script:UpdateTarget) | Should Be $script:NewUpdateContent
            [IO.File]::ReadAllText($installed.BackupPath) | Should Be $script:OldUpdateContent
            @(Get-ChildItem -LiteralPath $script:TestRoot -Filter '*.update.ps1' -Force).Count | Should Be 0
        }

        It "keeps the original script after download failure" {
            Mock Invoke-WebRequest { throw 'synthetic network failure' }
            $release = ConvertTo-ShareManagerReleaseInfo $script:RawRelease
            { Install-ShareManagerUpdate -Release $release -CurrentScriptPath $script:UpdateTarget } | Should Throw
            [IO.File]::ReadAllText($script:UpdateTarget) | Should Be $script:OldUpdateContent
        }

        It "rejects corrupted bytes without replacing the script" {
            $release = ConvertTo-ShareManagerReleaseInfo $script:RawRelease
            [IO.File]::WriteAllText($script:UpdateDownload, $script:NewUpdateContent.Replace('2.4.1', '9.9.9'))
            { Install-ShareManagerUpdate -Release $release -CurrentScriptPath $script:UpdateTarget } | Should Throw
            [IO.File]::ReadAllText($script:UpdateTarget) | Should Be $script:OldUpdateContent
            @(Get-ChildItem -LiteralPath $script:TestRoot -Filter '*.update.ps1' -Force).Count | Should Be 0
        }

        It "rejects truncated downloads before replacing the script" {
            $release = ConvertTo-ShareManagerReleaseInfo $script:RawRelease
            [IO.File]::WriteAllText($script:UpdateDownload, 'truncated')
            { Install-ShareManagerUpdate -Release $release -CurrentScriptPath $script:UpdateTarget } | Should Throw
            [IO.File]::ReadAllText($script:UpdateTarget) | Should Be $script:OldUpdateContent
            Assert-MockCalled Invoke-WebRequest -Times 1 -Exactly -Scope It
        }

        It "keeps the original when verified bytes contain invalid syntax" {
            [IO.File]::WriteAllText($script:UpdateDownload, 'function {')
            $script:RawRelease.assets[0].digest = 'sha256:' + (Get-FileHash -LiteralPath $script:UpdateDownload -Algorithm SHA256).Hash
            $script:RawRelease.assets[0].size = (Get-Item -LiteralPath $script:UpdateDownload).Length
            $release = ConvertTo-ShareManagerReleaseInfo $script:RawRelease
            { Install-ShareManagerUpdate -Release $release -CurrentScriptPath $script:UpdateTarget } | Should Throw
            [IO.File]::ReadAllText($script:UpdateTarget) | Should Be $script:OldUpdateContent
            Assert-MockCalled Invoke-WebRequest -Times 1 -Exactly -Scope It
        }

        It "rejects a valid checksum when the script version disagrees with the tag" {
            [IO.File]::WriteAllText($script:UpdateDownload, $script:NewUpdateContent.Replace('2.4.1', '2.4.2'))
            $script:RawRelease.assets[0].digest = 'sha256:' + (Get-FileHash -LiteralPath $script:UpdateDownload -Algorithm SHA256).Hash
            $release = ConvertTo-ShareManagerReleaseInfo $script:RawRelease
            { Install-ShareManagerUpdate -Release $release -CurrentScriptPath $script:UpdateTarget } | Should Throw
            [IO.File]::ReadAllText($script:UpdateTarget) | Should Be $script:OldUpdateContent
        }

        It "rejects scripts with parser errors or missing application functions" {
            [IO.File]::WriteAllText($script:UpdateDownload, 'function {')
            { Get-ShareManagerScriptVersion -Path $script:UpdateDownload } | Should Throw
            [IO.File]::WriteAllText($script:UpdateDownload, '$version = ''2.4.1''')
            { Get-ShareManagerScriptVersion -Path $script:UpdateDownload } | Should Throw
        }

        It "refuses repeat installs and downgrades before downloading" {
            [IO.File]::WriteAllText($script:UpdateTarget, $script:NewUpdateContent)
            $release = ConvertTo-ShareManagerReleaseInfo $script:RawRelease
            { Install-ShareManagerUpdate -Release $release -CurrentScriptPath $script:UpdateTarget } | Should Throw
            [IO.File]::WriteAllText($script:UpdateTarget, $script:NewUpdateContent.Replace('2.4.1', '2.5.0'))
            { Install-ShareManagerUpdate -Release $release -CurrentScriptPath $script:UpdateTarget } | Should Throw
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }

        It "preserves local edits made during the download" {
            Mock Invoke-WebRequest {
                Copy-Item -LiteralPath $script:UpdateDownload -Destination $OutFile
                [IO.File]::WriteAllText($script:UpdateTarget, '# concurrent edit')
            }
            $release = ConvertTo-ShareManagerReleaseInfo $script:RawRelease
            { Install-ShareManagerUpdate -Release $release -CurrentScriptPath $script:UpdateTarget } | Should Throw
            [IO.File]::ReadAllText($script:UpdateTarget) | Should Be '# concurrent edit'
        }

        It "does not install after the user declines" {
            Mock Invoke-ShareManagerUpdateTask { return [PSCustomObject]@{ Version = '99.0.0'; ReleaseUrl = 'https://github.com/Dantdmnl/Share_Manager/releases' } }
            Mock Read-Host { return 'n' }
            Mock Write-Host { }
            Update-ShareManager
            Assert-MockCalled Invoke-ShareManagerUpdateTask -Times 0 -Exactly -Scope It -ParameterFilter { $Operation -eq 'Install' }
        }

        It "starts the post-update run hidden with -PostUpdate and reports its exit code" {
            $script:PostUpdateExit = 0
            Mock Start-HiddenProcess {
                $process = [PSCustomObject]@{ ExitCode = $script:PostUpdateExit }
                $process | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value { param($Milliseconds) $null = $Milliseconds; return $true }
                return $process
            }
            (Invoke-ShareManagerPostUpdate -ScriptPath 'C:\Tools\Share_Manager.ps1') | Should Be $true
            Assert-MockCalled Start-HiddenProcess -Times 1 -Exactly -Scope It -ParameterFilter {
                $ArgumentList -match '-PostUpdate' -and $ArgumentList -notmatch '-StartupMode' -and
                $ArgumentList -notmatch '-STA(\s|$)' -and $ArgumentList -match '-File "C:\\Tools\\Share_Manager.ps1"'
            }
            $script:PostUpdateExit = 1
            (Invoke-ShareManagerPostUpdate -ScriptPath 'C:\Tools\Share_Manager.ps1') | Should Be $false
        }

        It "refreshes generated files with the new script after installing, and restarts only when asked" {
            Mock Invoke-ShareManagerUpdateTask { return [PSCustomObject]@{ Version = '99.0.0'; ReleaseUrl = 'https://github.com/Dantdmnl/Share_Manager/releases' } } -ParameterFilter { $Operation -eq 'Check' }
            Mock Invoke-ShareManagerUpdateTask { return [PSCustomObject]@{ Version = '99.0.0'; BackupPath = 'backup.bak' } } -ParameterFilter { $Operation -eq 'Install' }
            Mock Invoke-ShareManagerPostUpdate { return $true }
            Mock Restart-ShareManagerGui { }
            Mock Show-GuiMessage { if ($YesText -eq 'Install') { return 'Yes' } return 'No' }
            Update-ShareManager -UseGUI
            Assert-MockCalled Invoke-ShareManagerPostUpdate -Times 1 -Exactly -Scope It
            Assert-MockCalled Restart-ShareManagerGui -Times 0 -Exactly -Scope It

            Mock Show-GuiMessage { return 'Yes' }
            Update-ShareManager -UseGUI
            Assert-MockCalled Restart-ShareManagerGui -Times 1 -Exactly -Scope It
        }

        It "refreshes the AutoMap logon script in post-update mode only with persistent mapping" {
            Mock Install-LogonScript { }
            Mock Get-PreferenceValue { return $true } -ParameterFilter { $Name -eq 'PersistentMapping' }
            Invoke-ShareManagerPostUpdateTask
            Mock Get-PreferenceValue { return $false } -ParameterFilter { $Name -eq 'PersistentMapping' }
            Invoke-ShareManagerPostUpdateTask
            Assert-MockCalled Install-LogonScript -Times 1 -Exactly -Scope It -ParameterFilter { $Silent }
        }
    }

    Context "Modern interface host" {
        It "uses the Fluent interface in PowerShell 7.5+ with the Modern theme" {
            Get-GuiHostPlan -Theme Modern -Edition Core -HostVersion ([version]'7.5.0') -WindowsBuild 22631 | Should Be 'Fluent'
            Get-GuiHostPlan -Theme Modern -Edition Core -HostVersion ([version]'7.6.1') -WindowsBuild 19045 | Should Be 'Fluent'
        }

        It "keeps the Classic theme and old Windows builds on the standard interface" {
            Get-GuiHostPlan -Theme Classic -Edition Core -HostVersion ([version]'7.6.0') -WindowsBuild 22631 | Should Be 'Standard'
            Get-GuiHostPlan -Theme Modern -Edition Desktop -HostVersion ([version]'5.1') -WindowsBuild 17134 | Should Be 'Standard'
        }

        It "moves to an installed PowerShell 7.5+ unless host switching is disabled" {
            $pwsh = [PSCustomObject]@{ Path = 'C:\Program Files\PowerShell\7\pwsh.exe'; Version = [version]'7.6.0' }
            Get-GuiHostPlan -Theme Modern -Edition Desktop -HostVersion ([version]'5.1') -WindowsBuild 22631 -PowerShell7 $pwsh | Should Be 'Relaunch'
            Get-GuiHostPlan -Theme Modern -Edition Desktop -HostVersion ([version]'5.1') -WindowsBuild 22631 -PowerShell7 $pwsh -NoHostSwitch | Should Be 'Standard'
        }

        It "explains winget exit codes, including negative HRESULTs" {
            Get-WingetExitDescription -ExitCode 0 | Should Match '0x00000000'
            Get-WingetExitDescription -ExitCode -1978335135 | Should Match 'already installed.*0x8A150061'
            Get-WingetExitDescription -ExitCode -1978334967 | Should Match 'restart'
            Get-WingetExitDescription -ExitCode 1602 | Should Match 'cancelled'
            Get-WingetExitDescription -ExitCode $null | Should Match 'did not report'
        }

        It "reports PowerShell 7 as installed when it is found despite a winget error code" {
            Mock Get-Command { [PSCustomObject]@{ Source = 'C:\winget.exe' } } -ParameterFilter { $Name -eq 'winget.exe' }
            Mock Invoke-GuiBackgroundTask { -1978335135 }
            Mock Wait-PowerShell7Installation { [PSCustomObject]@{ Path = 'C:\Program Files\PowerShell\7\pwsh.exe'; Version = [version]'7.6.1' } }
            Mock Get-PowerShell7RegisteredLocations { @('C:\Program Files\PowerShell\7\') }
            $result = Install-PowerShell7
            $result.Success | Should Be $true
            $result.Message | Should Match '7\.6\.1'
        }

        It "explains why PowerShell 7 is missing after installing" {
            Mock Get-Command { [PSCustomObject]@{ Source = 'C:\winget.exe' } } -ParameterFilter { $Name -eq 'winget.exe' }
            Mock Invoke-GuiBackgroundTask { 1602 }
            Mock Wait-PowerShell7Installation { $null }
            Mock Get-PowerShell7RegisteredLocations { @() }
            $result = Install-PowerShell7
            $result.Success | Should Be $false
            $result.Message | Should Match 'cancelled'
        }

        It "reads registered PowerShell 7 folders without failing" {
            { @(Get-PowerShell7RegisteredLocations) } | Should Not Throw
        }

        It "opens the Fluent first-setup window while the Fluent interface is active" {
            $script:GuiFlavor = 'Fluent'
            try {
                Mock Show-FluentFirstRunChoice { [PSCustomObject]@{ Action = 'Finish'; ShareId = $null } }
                (Show-FirstRunChoiceGUI -Preferences ([PSCustomObject]@{ PreferredMode = 'GUI'; Theme = 'Modern' })).Action | Should Be 'Finish'
                Assert-MockCalled Show-FluentFirstRunChoice -Times 1 -Exactly -Scope It
            } finally { $script:GuiFlavor = $null }
        }

        It "keeps Modern on the standard interface when the Windows 11 style is turned off" {
            $pwsh = [PSCustomObject]@{ Path = 'C:\Program Files\PowerShell\7\pwsh.exe'; Version = [version]'7.6.0' }
            Get-GuiHostPlan -Theme Modern -Edition Core -HostVersion ([version]'7.6.0') -WindowsBuild 22631 -FluentStyle $false | Should Be 'Standard'
            Get-GuiHostPlan -Theme Modern -Edition Desktop -HostVersion ([version]'5.1') -WindowsBuild 22631 -PowerShell7 $pwsh -FluentStyle $false | Should Be 'Standard'
            Get-GuiHostPlan -Theme Modern -Edition Desktop -HostVersion ([version]'5.1') -WindowsBuild 22631 -FluentStyle $false | Should Be 'Standard'
        }

        It "offers to install or update PowerShell 7 until the offer is declined" {
            $old = [PSCustomObject]@{ Path = 'C:\Program Files\PowerShell\7\pwsh.exe'; Version = [version]'7.4.6' }
            Get-GuiHostPlan -Theme Modern -Edition Desktop -HostVersion ([version]'5.1') -WindowsBuild 22631 | Should Be 'OfferInstall'
            Get-GuiHostPlan -Theme Modern -Edition Desktop -HostVersion ([version]'5.1') -WindowsBuild 22631 -PowerShell7 $old | Should Be 'OfferUpgrade'
            Get-GuiHostPlan -Theme Modern -Edition Core -HostVersion ([version]'7.4.6') -WindowsBuild 22631 -PowerShell7 $old | Should Be 'OfferUpgrade'
            Get-GuiHostPlan -Theme Modern -Edition Desktop -HostVersion ([version]'5.1') -WindowsBuild 22631 -PromptState Declined | Should Be 'Standard'
        }

        It "reads stable PowerShell versions and ignores previews" {
            ConvertTo-PowerShellReleaseVersion -ProductVersion '7.5.2 SHA: 0123abcd' | Should Be ([version]'7.5.2')
            ConvertTo-PowerShellReleaseVersion -ProductVersion '7.6.0' | Should Be ([version]'7.6.0')
            ConvertTo-PowerShellReleaseVersion -ProductVersion '7.6.0-preview.4 SHA: 0123abcd' | Should BeNullOrEmpty
            ConvertTo-PowerShellReleaseVersion -ProductVersion '' | Should BeNullOrEmpty
        }

        It "builds launch arguments for the GUI, the CLI and post-update runs" {
            $gui = Get-ShareManagerLaunchArguments -Mode GUI -ScriptPath 'C:\My Tools\Share_Manager.ps1' -NoHostSwitch
            $gui | Should Match '-STA(\s|$)'
            $gui | Should Match '-File "C:\\My Tools\\Share_Manager.ps1"'
            $gui | Should Match '-StartupMode GUI'
            $gui | Should Match '-NoHostSwitch'
            $cli = Get-ShareManagerLaunchArguments -Mode CLI -ScriptPath 'C:\Share_Manager.ps1'
            $cli | Should Not Match '-STA(\s|$)'
            $cli | Should Match '-StartupMode CLI'
        }

        It "does not offer PowerShell 7 before setup finishes" {
            Mock Get-PreferenceValue { return $Default }
            Mock Get-PowerShell7Installation { return $null }
            Mock Get-WindowsBuildNumber { return 22631 }
            Mock Show-PowerShell7Offer { return 'Install' }
            Resolve-GuiHost -Theme Modern | Should Be 'Standard'
            Assert-MockCalled Show-PowerShell7Offer -Times 0 -Exactly -Scope It
        }

        It "remembers a declined PowerShell 7 offer" {
            Mock Get-PreferenceValue { if ($Name -eq 'Theme') { return 'Modern' } return $Default }
            Mock Get-PowerShell7Installation { return $null }
            Mock Get-WindowsBuildNumber { return 22631 }
            Mock Set-GuiVisualStyle { }
            Mock Show-PowerShell7Offer { return 'Decline' }
            Mock Set-PreferenceValue { return $true }
            Mock Install-PowerShell7 { }
            Resolve-GuiHost -AllowOffer | Should Be 'Standard'
            Assert-MockCalled Set-PreferenceValue -Times 1 -Exactly -Scope It -ParameterFilter { $Name -eq 'PowerShell7Prompt' -and $Value -eq 'Declined' }
            Assert-MockCalled Set-PreferenceValue -Times 1 -Exactly -Scope It -ParameterFilter { $Name -eq 'FluentStyle' -and $Value -eq $false }
            Assert-MockCalled Install-PowerShell7 -Times 0 -Exactly -Scope It
        }

        It "installs PowerShell 7 after consent and reopens the GUI in it" {
            $script:PwshLookups = 0
            Mock Get-PreferenceValue { if ($Name -eq 'Theme') { return 'Modern' } return $Default }
            Mock Get-PowerShell7Installation {
                $script:PwshLookups++
                if ($script:PwshLookups -gt 1) { return [PSCustomObject]@{ Path = 'C:\pwsh\pwsh.exe'; Version = [version]'7.6.0' } }
                return $null
            }
            Mock Get-WindowsBuildNumber { return 22631 }
            Mock Set-GuiVisualStyle { }
            Mock Show-PowerShell7Offer { return 'Install' }
            Mock Invoke-PowerShell7Setup { return $true }
            Mock Show-GuiMessage { return 'OK' }
            Mock Start-ShareManagerProcess { }
            Mock Write-Host { }
            Resolve-GuiHost -AllowOffer | Should Be 'Relaunched'
            Assert-MockCalled Start-ShareManagerProcess -Times 1 -Exactly -Scope It -ParameterFilter { $Mode -eq 'GUI' -and $HostPath -eq 'C:\pwsh\pwsh.exe' -and $NoHostSwitch }
        }

        It "moves the standard window from PowerShell 7 to Windows PowerShell 5.1" {
            Mock Select-GuiHost { return 'Standard' }
            Mock Get-WindowsPowerShellPath { return 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' }
            Mock Start-ShareManagerProcess { }
            Resolve-GuiHost -Edition Core | Should Be 'Relaunched'
            Assert-MockCalled Start-ShareManagerProcess -Times 1 -Exactly -Scope It -ParameterFilter { $Mode -eq 'GUI' -and $HostPath -like '*\WindowsPowerShell\v1.0\powershell.exe' -and $NoHostSwitch }
        }

        It "keeps the GUI where it is after a host switch, in Windows PowerShell, for Fluent, or without 5.1" {
            Mock Get-WindowsPowerShellPath { return 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' }
            Mock Start-ShareManagerProcess { }
            Mock Select-GuiHost { return 'Standard' }
            Resolve-GuiHost -Edition Core -NoHostSwitch | Should Be 'Standard'
            Resolve-GuiHost -Edition Desktop | Should Be 'Standard'
            Mock Select-GuiHost { return 'Fluent' }
            Resolve-GuiHost -Edition Core | Should Be 'Fluent'
            Mock Select-GuiHost { return 'Standard' }
            Mock Get-WindowsPowerShellPath { return $null }
            Resolve-GuiHost -Edition Core | Should Be 'Standard'
            Assert-MockCalled Start-ShareManagerProcess -Times 0 -Exactly -Scope It
        }

        It "restarts the standard window in Windows PowerShell 5.1" {
            Mock Get-PreferenceValue { if ($Name -eq 'Theme') { return 'Classic' } return $Default }
            Mock Get-WindowsPowerShellPath { return 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' }
            Get-PreferredGuiHostPath | Should Be 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
        }

        It "stops before setup when the GUI moves to PowerShell 7" {
            Mock Test-GuiAvailability { [PSCustomObject]@{ Available = $true; Reason = $null } }
            Mock Test-TerminalHostedConsole { $false }
            Mock Start-StartupSplash { }
            Mock Wait-StartupHandoff { }
            Mock Resolve-GuiHost { return 'Relaunched' }
            Mock Initialize-Config-GUI { return $true }
            Mock Show-GUI { }
            Mock Start-GuiRunner { }
            Start-GuiMode -NeedsSetup $true
            Assert-MockCalled Initialize-Config-GUI -Times 0 -Exactly -Scope It
            Assert-MockCalled Show-GUI -Times 0 -Exactly -Scope It
        }

        It "runs setup, then the standard GUI, when PowerShell 7 is not used" {
            Mock Test-GuiAvailability { [PSCustomObject]@{ Available = $true; Reason = $null } }
            Mock Test-TerminalHostedConsole { $false }
            Mock Start-StartupSplash { }
            Mock Wait-StartupHandoff { }
            Mock Resolve-GuiHost { return 'Standard' }
            Mock Initialize-Config-GUI { return $true }
            Mock Get-PreferenceValue { return $Default }
            Mock Show-GUI { }
            Mock Start-GuiRunner { }
            Start-GuiMode -NeedsSetup $true
            Assert-MockCalled Initialize-Config-GUI -Times 1 -Exactly -Scope It
            Assert-MockCalled Resolve-GuiHost -Times 1 -Exactly -Scope It -ParameterFilter { $AllowOffer }
            Assert-MockCalled Show-GUI -Times 1 -Exactly -Scope It
            $script:GuiFlavor | Should Be 'WinForms'
        }
    }

    Context "Windows 11 style preference" {
        It "asks about PowerShell 7 again when the Windows 11 style is turned back on" {
            $config = New-DefaultSharesConfig
            $config.Preferences.Theme = 'Modern'
            $config.Preferences | Add-Member -NotePropertyName FluentStyle -NotePropertyValue $false -Force
            $config.Preferences | Add-Member -NotePropertyName PowerShell7Prompt -NotePropertyValue 'Declined' -Force
            Save-AllShares -Config $config | Out-Null
            Mock Show-PreferencesForm { [PSCustomObject]@{ Theme = 'Modern'; FluentStyle = $true } }
            Mock Show-GuiMessage { 'No' }
            Show-PreferencesDialog
            $saved = Get-CachedConfig -Force
            $saved.Preferences.FluentStyle | Should Be $true
            $saved.Preferences.PowerShell7Prompt | Should Be 'Ask'
        }
    }

    Context "Startup window" {
        It "keeps the startup window until a relaunched GUI is ready, and passes the signal name only to it" {
            $script:SeenSignal = $null
            Mock Resolve-GuiHost { $script:SeenSignal = $env:SM_STARTUP_SIGNAL; 'Relaunched' }
            Mock Wait-StartupHandoff { }
            Resolve-GuiHostWithHandoff -AllowOffer | Should Be 'Relaunched'
            $script:SeenSignal | Should Match '^Local\\ShareManagerStartup_[0-9a-f]{32}$'
            $env:SM_STARTUP_SIGNAL | Should BeNullOrEmpty
            Assert-MockCalled Wait-StartupHandoff -Times 1 -Exactly -Scope It
        }

        It "does not wait when the GUI stays in this process" {
            Mock Resolve-GuiHost { 'Standard' }
            Mock Wait-StartupHandoff { }
            Resolve-GuiHostWithHandoff | Should Be 'Standard'
            Assert-MockCalled Wait-StartupHandoff -Times 0 -Exactly -Scope It
        }

        It "tells the parent process that the GUI is ready, once" {
            $name = 'Local\ShareManagerTest_' + [guid]::NewGuid().ToString('N')
            $ready = New-Object System.Threading.EventWaitHandle($false, [System.Threading.EventResetMode]::ManualReset, $name)
            try {
                $script:StartupSignalName = $name
                Complete-StartupSplash
                $ready.WaitOne(0) | Should Be $true
                $script:StartupSignalName | Should BeNullOrEmpty
                { Complete-StartupSplash } | Should Not Throw
            } finally { $ready.Dispose(); $script:StartupSignalName = $null }
        }

        It "times each startup step and reads the lines another process wrote" {
            $script:StartupSplash = $null; $script:StartupSignalName = $null
            $script:StartupDoneSteps = $null; $script:StartupCurrentStep = $null
            try {
                Write-StartupStep -Text 'Choosing the window style'
                $script:StartupCurrentStep.Started = $script:StartupCurrentStep.Started - 5000000
                Write-StartupStep -Text 'Building the window'
                $lines = @(Get-StartupStepLines)
                $lines.Count | Should Be 2
                $parsed = ConvertFrom-StartupStepLines -Lines $lines
                $parsed.Done.Count | Should Be 1
                [long]($parsed.Done[0].Split("`t")[2]) | Should Not BeLessThan 500
                $parsed.Current.Text | Should Be 'Building the window'
                (ConvertFrom-StartupStepLines -Lines @('', 'no tab', "Text`tnot a number")) | Should BeNullOrEmpty
            } finally { $script:StartupDoneSteps = $null; $script:StartupCurrentStep = $null; $script:StartupFirstTicks = $null }
        }

        It "writes the steps to a file only for its own kind of signal name" {
            (Get-StartupStatusPath -SignalName '') | Should BeNullOrEmpty
            (Get-StartupStatusPath -SignalName 'Local\..\..\evil') | Should BeNullOrEmpty
            $path = Get-StartupStatusPath -SignalName 'Local\ShareManagerStartup_0123456789abcdef0123456789abcdef'
            [System.IO.Path]::GetFileName($path) | Should Be 'ShareManagerStartup_0123456789abcdef0123456789abcdef.status'
        }

        It "removes the steps file when the GUI is ready" {
            $script:StartupSignalName = 'Local\ShareManagerStartup_' + [guid]::NewGuid().ToString('N')
            $path = Get-StartupStatusPath -SignalName $script:StartupSignalName
            try {
                Write-StartupStep -Text 'Building the window'
                Test-Path -LiteralPath $path | Should Be $true
                Complete-StartupSplash
                Test-Path -LiteralPath $path | Should Be $false
            } finally {
                $script:StartupSignalName = $null; $script:StartupDoneSteps = $null; $script:StartupCurrentStep = $null
                Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
            }
        }

        It "shows the steps of the process it started after its own" {
            $script:StartupSignalName = $null; $script:StartupDoneSteps = $null
            $script:StartupCurrentStep = @{ Text = 'Starting PowerShell 7.5.0 for the Windows 11 style'; Started = [long]1000000 }
            $sync = @{ Status = ''; StatusStarted = [long]0; Steps = [string[]]@() }
            $script:StartupSplash = @{ Sync = $sync }
            $path = Join-Path $script:TestRoot 'child.status'
            [System.IO.File]::WriteAllLines($path, [string[]]@("Choosing the window style`t31000000`t200", "Building the window`t33000000"))
            try {
                (Show-StartupChildSteps -Path $path) | Should Be $true
                (Show-StartupChildSteps -Path (Join-Path $script:TestRoot 'missing.status')) | Should Be $false
            } finally { $script:StartupSplash = $null; $script:StartupDoneSteps = $null; $script:StartupCurrentStep = $null }
            @($sync.Steps).Count | Should Be 2
            @($sync.Steps)[0] | Should Be "Starting PowerShell 7.5.0 for the Windows 11 style`t1000000`t3000"
            $sync.Status | Should Be 'Building the window'
            $sync.StatusStarted | Should Be 33000000
        }

        It "shows no own startup window when a parent process shows one" {
            Mock Test-GuiAvailability { [PSCustomObject]@{ Available = $true; Reason = $null } }
            Mock Test-TerminalHostedConsole { $false }
            Mock Start-StartupSplash { }
            Mock Resolve-GuiHost { 'Standard' }
            Mock Start-GuiRunner { }
            Mock Get-PreferenceValue { $Default }
            Mock Show-GUI { }
            $env:SM_STARTUP_SIGNAL = 'Local\ShareManagerTest_parent'
            try { Start-GuiMode -NeedsSetup $false } finally { $env:SM_STARTUP_SIGNAL = $null }
            Assert-MockCalled Start-StartupSplash -Times 0 -Exactly -Scope It
            $env:SM_STARTUP_SIGNAL | Should BeNullOrEmpty
        }
    }

    Context "GUI availability" {
        It "finds the GUI available in this test session" {
            $environment = Get-GuiEnvironment
            $environment.IsWindows | Should Be $true
            $environment.FormsError | Should BeNullOrEmpty
        }

        It "names why the GUI cannot open" {
            Mock Get-GuiEnvironment { [PSCustomObject]@{ IsWindows = $true; Remote = $false; UserInteractive = $true; FormsError = $null } }
            (Test-GuiAvailability).Available | Should Be $true
            Mock Get-GuiEnvironment { [PSCustomObject]@{ IsWindows = $true; Remote = $true; UserInteractive = $false; FormsError = $null } }
            (Test-GuiAvailability).Reason | Should Match 'remote'
            Mock Get-GuiEnvironment { [PSCustomObject]@{ IsWindows = $true; Remote = $false; UserInteractive = $false; FormsError = $null } }
            (Test-GuiAvailability).Reason | Should Match 'no desktop'
            Mock Get-GuiEnvironment { [PSCustomObject]@{ IsWindows = $true; Remote = $false; UserInteractive = $true; FormsError = 'missing' } }
            $result = Test-GuiAvailability
            $result.Available | Should Be $false
            $result.Reason | Should Match 'Windows Forms'
        }
    }

    Context "CLI when the GUI cannot open" {
        It "starts the CLI and saves CLI as the startup mode" {
            $config = New-DefaultSharesConfig
            $config.Preferences.PreferredMode = 'GUI'
            Save-AllShares -Config $config | Out-Null
            Mock Test-GuiAvailability { [PSCustomObject]@{ Available = $false; Reason = 'this session has no desktop' } }
            Mock Start-CliMode { }
            Mock Show-GUI { }
            Mock Start-StartupSplash { }
            Mock Write-Host { }
            Start-GuiMode -NeedsSetup $false
            Assert-MockCalled Start-CliMode -Times 1 -Exactly -Scope It
            Assert-MockCalled Show-GUI -Times 0 -Exactly -Scope It
            Assert-MockCalled Start-StartupSplash -Times 0 -Exactly -Scope It
            (Get-CachedConfig -Force).Preferences.PreferredMode | Should Be 'CLI'
            $script:UseGUI | Should Be $false
        }

        It "runs the CLI setup when setup is still needed" {
            Mock Test-GuiAvailability { [PSCustomObject]@{ Available = $false; Reason = 'Windows Forms is not installed' } }
            Mock Initialize-Config-CLI { $true }
            Mock Initialize-Config-GUI { $true }
            Mock Start-CliMode { }
            Mock Write-Host { }
            Start-GuiMode -NeedsSetup $true
            Assert-MockCalled Initialize-Config-CLI -Times 1 -Exactly -Scope It
            Assert-MockCalled Initialize-Config-GUI -Times 0 -Exactly -Scope It
            Assert-MockCalled Start-CliMode -Times 1 -Exactly -Scope It
        }
    }

    Context "Log privacy" {
        It "removes network paths, profile folders and the user and computer names" {
            $text = "Mapped Z to \\192.168.1.100\share\photos; shortcut C:\Users\anna\Desktop\Share Manager.lnk -> D:\Users\anna\Downloads\Share_Manager.ps1"
            $safe = Protect-LogText -Text $text
            $safe | Should Be 'Mapped Z to <network path>; shortcut %USERPROFILE%\Desktop\Share Manager.lnk -> %USERPROFILE%\Downloads\Share_Manager.ps1'
            $previousUser = $env:USERNAME; $previousComputer = $env:COMPUTERNAME
            try {
                $env:USERNAME = 'anna'; $env:COMPUTERNAME = 'ANNA-PC'
                Protect-LogText -Text 'Signed in as anna on ANNA-PC; annabel stays' | Should Be 'Signed in as <user> on <computer>; annabel stays'
                $env:USERNAME = 'al'
                Protect-LogText -Text 'al is too short to replace safely' | Should Be 'al is too short to replace safely'
            } finally { $env:USERNAME = $previousUser; $env:COMPUTERNAME = $previousComputer }
            Protect-LogText -Text '' | Should Be ''
        }

        It "writes personal details only when DEBUG logging is on" {
            $previousLevel = $script:MinLogLevel
            try {
                $script:MinLogLevel = $script:LogLevelMap['INFO']
                Write-ActionLog -Message 'Mapped Q to \\nas\private' -Category 'Test' -Data @{ output = @('System error 53 on \\nas\private') }
                $line = @(Get-Content -LiteralPath $logPath)[-1]
                $line | Should Match 'Mapped Q to <network path>'
                $line | Should Not Match 'nas'
                (@(Get-Content -LiteralPath $eventsPath)[-1] | ConvertFrom-Json).data.output | Should Be 'System error 53 on <network path>'
                $script:MinLogLevel = $script:LogLevelMap['DEBUG']
                Write-ActionLog -Message 'Mapped Q to \\nas\private' -Category 'Test'
                @(Get-Content -LiteralPath $logPath)[-1] | Should Match ([regex]::Escape('\\nas\private'))
            } finally { $script:MinLogLevel = $previousLevel }
        }

        It "throttles repeated messages without a key" {
            Write-ActionLog -Message 'Throttled once' -Category 'Test' -OncePerSeconds 60
            Write-ActionLog -Message 'Throttled once' -Category 'Test' -OncePerSeconds 60
            @(Get-Content -LiteralPath $logPath | Where-Object { $_ -match 'Throttled once' }).Count | Should Be 1
        }
    }

    Context "PowerShell 7 MSIX package" {
        BeforeEach {
            $script:PackageRoot = 'HKCU:\Software\ShareManagerTests'
            $script:PackageKey = Join-Path $script:PackageRoot ([guid]::NewGuid().ToString('N'))
            New-Item -Path $script:PackageKey -Force | Out-Null
            $script:AliasFolder = Join-Path ([IO.Path]::GetTempPath()) ('smalias_' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path (Join-Path $script:AliasFolder 'Microsoft.PowerShell_8wekyb3d8bbwe') -Force | Out-Null
            $script:AddPackage = { param($Name) New-Item -Path (Join-Path $script:PackageKey $Name) | Out-Null }
        }
        AfterEach {
            Remove-Item -LiteralPath $script:PackageKey -Recurse -Force -ErrorAction SilentlyContinue
            if (-not (Get-ChildItem -LiteralPath $script:PackageRoot -ErrorAction SilentlyContinue)) { Remove-Item -LiteralPath $script:PackageRoot -Force -ErrorAction SilentlyContinue }
            Remove-Item -LiteralPath $script:AliasFolder -Recurse -Force -ErrorAction SilentlyContinue
        }

        It "finds the newest stable package and starts it through its app alias" {
            foreach ($name in 'Microsoft.PowerShell_7.6.1.0_x64__8wekyb3d8bbwe', 'Microsoft.PowerShell_7.7.0.0_x64__8wekyb3d8bbwe',
                'Microsoft.PowerShellPreview_7.8.0.0_x64__8wekyb3d8bbwe', 'Microsoft.WindowsTerminal_1.25.3131.0_x64__8wekyb3d8bbwe') { & $script:AddPackage $name }
            $alias = Join-Path $script:AliasFolder 'Microsoft.PowerShell_8wekyb3d8bbwe\pwsh.exe'
            New-Item -ItemType File -Path $alias | Out-Null
            $package = Get-PowerShell7Package -PackagesKey $script:PackageKey -AliasFolder $script:AliasFolder
            $package.Version | Should Be ([version]'7.7.0')
            $package.Path | Should Be $alias
        }

        It "reports no package without its alias or without a registered package" {
            & $script:AddPackage 'Microsoft.PowerShell_7.7.0.0_x64__8wekyb3d8bbwe'
            Get-PowerShell7Package -PackagesKey $script:PackageKey -AliasFolder $script:AliasFolder | Should BeNullOrEmpty
            New-Item -ItemType File -Path (Join-Path $script:AliasFolder 'pwsh.exe') | Out-Null
            (Get-PowerShell7Package -PackagesKey $script:PackageKey -AliasFolder $script:AliasFolder).Path | Should Be (Join-Path $script:AliasFolder 'pwsh.exe')
            Remove-Item -LiteralPath (Join-Path $script:PackageKey 'Microsoft.PowerShell_7.7.0.0_x64__8wekyb3d8bbwe')
            Get-PowerShell7Package -PackagesKey $script:PackageKey -AliasFolder $script:AliasFolder | Should BeNullOrEmpty
        }

        It "prefers a newer package and never returns a versioned WindowsApps folder" {
            Mock Get-PowerShell7RegisteredLocations { @() }
            Mock Get-Command { @([PSCustomObject]@{ Source = 'C:\Program Files\WindowsApps\Microsoft.PowerShell_99.0.0.0_x64__8wekyb3d8bbwe\pwsh.exe' }) } -ParameterFilter { $Name -eq 'pwsh.exe' }
            Mock Get-PowerShell7Package { [PSCustomObject]@{ Path = 'C:\Users\anna\AppData\Local\Microsoft\WindowsApps\Microsoft.PowerShell_8wekyb3d8bbwe\pwsh.exe'; Version = [version]'99.0.0' } }
            $found = Get-PowerShell7Installation
            $found.Version | Should Be ([version]'99.0.0')
            $found.Path | Should Match 'Local\\Microsoft\\WindowsApps\\Microsoft\.PowerShell_8wekyb3d8bbwe\\pwsh\.exe$'
        }
    }

    Context "Share list rows" {
        BeforeEach {
            $script:RowShares = @(
                [PSCustomObject]@{ Id = '1'; Name = 'NAS backup'; SharePath = '\\nas\backup'; DriveLetter = 'G'; Enabled = $true; IsFavorite = $true; Category = 'Backups'; Description = 'Nightly'; LastConnected = $null; ConnectionCount = 3 }
                [PSCustomObject]@{ Id = '2'; Name = 'Media'; SharePath = '\\nas\media'; DriveLetter = 'N'; Enabled = $true; IsFavorite = $false; Category = 'Media'; Description = '' }
                [PSCustomObject]@{ Id = '3'; Name = 'Archive'; SharePath = '\\old\archive'; DriveLetter = 'Z'; Enabled = $false; Category = '' }
            )
            $script:Rows = @(
                ConvertTo-GuiShareRow -Share $script:RowShares[0] -IsConnected $true
                ConvertTo-GuiShareRow -Share $script:RowShares[1] -IsConnected $false
                ConvertTo-GuiShareRow -Share $script:RowShares[2] -IsConnected $true
            )
        }

        It "derives state, status text, category and dimming" {
            $script:Rows[0].State | Should Be 'Connected'
            $script:Rows[0].Drive | Should Be 'G:'
            $script:Rows[0].ToolTip | Should Match 'Connections: 3'
            $script:Rows[1].State | Should Be 'Disconnected'
            $script:Rows[1].StatusText | Should Be 'Not connected'
            $script:Rows[2].State | Should Be 'Disabled'
            $script:Rows[2].StatusText | Should Be 'Disabled, connected'
            $script:Rows[2].Category | Should Be 'General'
            $script:Rows[2].IsFavorite | Should Be $false
            ($script:Rows[2].RowOpacity -lt 1) | Should Be $true
        }

        It "filters by category, favorites and search text" {
            @(Select-GuiShareRows -Rows $script:Rows -Category 'Media').Count | Should Be 1
            $favorites = @(Select-GuiShareRows -Rows $script:Rows -FavoritesOnly $true)
            $favorites.Count | Should Be 1
            $favorites[0].Name | Should Be 'NAS backup'
            $found = @(Select-GuiShareRows -Rows $script:Rows -SearchText 'NIGHTLY')
            $found.Count | Should Be 1
            $found[0].Name | Should Be 'NAS backup'
            @(Select-GuiShareRows -Rows $script:Rows -SearchText 'z:')[0].Name | Should Be 'Archive'
            @(Select-GuiShareRows -Rows $script:Rows -SearchText '  ').Count | Should Be 3
            @(Select-GuiShareRows -Rows $script:Rows -Category 'Work').Count | Should Be 0
        }

        It "sorts by status as connected, not connected, then disabled" {
            (@(Get-SortedGuiShareRows -Rows $script:Rows -Column State) | ForEach-Object { $_.Name }) -join ',' | Should Be 'NAS backup,Media,Archive'
            (@(Get-SortedGuiShareRows -Rows $script:Rows -Column Name) | ForEach-Object { $_.Name }) -join ',' | Should Be 'Archive,Media,NAS backup'
            (@(Get-SortedGuiShareRows -Rows $script:Rows -Column Drive -Descending $true) | ForEach-Object { $_.Name }) -join ',' | Should Be 'Archive,Media,NAS backup'
        }

        It "shows Checking until a share's connection state is known" {
            $row = ConvertTo-GuiShareRow -Share $script:RowShares[1] -IsConnected $null
            $row.State | Should Be 'Checking'
            $row.StatusText | Should Be 'Checking...'
            $row.IsConnected | Should Be $false
            (ConvertTo-GuiShareRow -Share $script:RowShares[2] -IsConnected $null).State | Should Be 'Disabled'
        }
    }

    Context "Reconnect dropped drives" {
        BeforeEach {
            $script:KeepShares = @(
                [PSCustomObject]@{ Id = 'a'; Name = 'NAS'; DriveLetter = 'G'; SharePath = '\\nas\g'; Enabled = $true; Username = 'u' }
                [PSCustomObject]@{ Id = 'b'; Name = 'Off'; DriveLetter = 'K'; SharePath = '\\nas\k'; Enabled = $false; Username = 'u' }
                [PSCustomObject]@{ Id = 'c'; Name = 'Media'; DriveLetter = 'M'; SharePath = '\\nas\m'; Enabled = $true; Username = 'u' }
            )
            Mock Get-ShareConfiguration { $script:KeepShares }
            Mock Get-CredentialForShare { New-Object System.Management.Automation.PSCredential('u', (ConvertTo-SecureString 'x' -AsPlainText -Force)) }
            $script:GuiKeepConnectedPending = @()
        }

        It "only picks enabled shares that were connected and dropped" {
            $previous = @{ G = $true; K = $true; M = $false }
            $current = @{ G = $false; K = $false; M = $false }
            $picked = @(Get-GuiReconnectCandidates -Previous $previous -Current $current -Shares $script:KeepShares)
            $picked.Count | Should Be 1
            $picked[0].DriveLetter | Should Be 'G'
            @(Get-GuiReconnectCandidates -Previous $null -Current $current -Shares $script:KeepShares).Count | Should Be 0
        }

        It "reconnects quietly and records the new state" {
            Mock Connect-GuiNetworkShare { [PSCustomObject]@{ Success = $true } }
            Mock Show-GuiMessage { 'OK' }
            $current = @{ G = $false; M = $false }
            $result = Invoke-GuiReconnectDropped -Previous @{ G = $true; M = $false } -Current $current
            $result.Reconnected | Should Be 1
            $current['G'] | Should Be $true
            Assert-MockCalled Connect-GuiNetworkShare -Times 1 -Exactly -Scope It -ParameterFilter { $DriveLetter -eq 'G' }
            Assert-MockCalled Show-GuiMessage -Times 0 -Exactly -Scope It
        }

        It "keeps trying a drive that is still unavailable" {
            Mock Connect-GuiNetworkShare { [PSCustomObject]@{ Success = $false; ErrorMessage = 'offline' } }
            $states = @{ G = $true; M = $false }
            $first = Invoke-GuiKeepConnectedCheck -Previous $states -Refresh { @{ G = $false; M = $false } }
            $first.Reconnected | Should Be 0
            @($script:GuiKeepConnectedPending) | Should Be @('G')
            # The next check starts from "disconnected", but G is still wanted.
            Mock Connect-GuiNetworkShare { [PSCustomObject]@{ Success = $true } }
            $second = Invoke-GuiKeepConnectedCheck -Previous @{ G = $false; M = $false } -Refresh { @{ G = $false; M = $false } }
            $second.Reconnected | Should Be 1
            @($script:GuiKeepConnectedPending).Count | Should Be 0
        }

        It "skips shares without a saved password" {
            Mock Get-CredentialForShare { $null }
            Mock Connect-GuiNetworkShare { [PSCustomObject]@{ Success = $true } }
            $result = Invoke-GuiReconnectDropped -Previous @{ G = $true } -Current @{ G = $false }
            $result.Reconnected | Should Be 0
            Assert-MockCalled Connect-GuiNetworkShare -Times 0 -Exactly -Scope It
        }

        It "drops the settings that never had an effect" {
            $defaults = (New-DefaultSharesConfig).Preferences
            $defaults.PSObject.Properties['AutoReconnect'] | Should BeNullOrEmpty
            $defaults.PSObject.Properties['ReconnectInterval'] | Should BeNullOrEmpty
            $defaults.KeepConnected | Should Be $false
        }
    }

    Context "CLI settings menus" {
        BeforeEach {
            $script:MenuKeys = New-Object System.Collections.Queue
            $script:PromptAnswers = New-Object System.Collections.Queue
            $script:SavedPrefs = @{}
            Mock Clear-Host { }
            Mock Write-Host { }
            Mock Read-CliMenuKey { if ($script:MenuKeys.Count) { $script:MenuKeys.Dequeue() } else { 'B' } }
            Mock Read-CliPrompt { if ($script:PromptAnswers.Count) { $script:PromptAnswers.Dequeue() } else { '' } }
            Mock Wait-CliKeyPress { }
            Mock Get-DesktopShortcutStatus { [PSCustomObject]@{ State = 'Missing' } }
            Mock Get-DesktopShortcutView { [PSCustomObject]@{ ButtonText = 'Create'; Text = 'No shortcut'; Action = 'Create' } }
            Mock Get-PreferenceValue {
                if ($script:SavedPrefs.ContainsKey($Name)) { return $script:SavedPrefs[$Name] }
                return $Default
            }
            Mock Set-PreferenceValue { $script:SavedPrefs[$Name] = $Value; $true }
        }

        It "toggles keep connected with one key and returns on Back" {
            $script:MenuKeys.Enqueue('2'); $script:MenuKeys.Enqueue('B')
            Set-CliPreferences
            $script:SavedPrefs['KeepConnected'] | Should Be $true
            Assert-MockCalled Read-CliMenuKey -Times 2 -Exactly -Scope It
        }

        It "cycles the startup mode" {
            $script:SavedPrefs['PreferredMode'] = 'GUI'
            $script:MenuKeys.Enqueue('7'); $script:MenuKeys.Enqueue('B')
            Set-CliPreferences
            $script:SavedPrefs['PreferredMode'] | Should Be 'Prompt'
        }

        It "cycles the GUI style through Classic, Modern and the Windows 11 style" {
            Mock Get-WindowsBuildNumber { 22631 }
            $script:SavedPrefs['Theme'] = 'Classic'
            $script:SavedPrefs['FluentStyle'] = $true
            $script:MenuKeys.Enqueue('9'); $script:MenuKeys.Enqueue('B')
            Set-CliPreferences
            $script:SavedPrefs['Theme'] | Should Be 'Modern'
            $script:SavedPrefs['FluentStyle'] | Should Be $false

            $script:MenuKeys.Enqueue('9'); $script:MenuKeys.Enqueue('B')
            Set-CliPreferences
            $script:SavedPrefs['FluentStyle'] | Should Be $true
            $script:SavedPrefs['PowerShell7Prompt'] | Should Be 'Ask'

            $script:MenuKeys.Enqueue('9'); $script:MenuKeys.Enqueue('B')
            Set-CliPreferences
            $script:SavedPrefs['Theme'] | Should Be 'Classic'
        }

        It "offers only Classic and Modern on Windows versions without the Windows 11 style" {
            Mock Get-WindowsBuildNumber { 17134 }
            $script:SavedPrefs['Theme'] = 'Modern'
            $script:SavedPrefs['FluentStyle'] = $true
            $script:MenuKeys.Enqueue('9'); $script:MenuKeys.Enqueue('B')
            Set-CliPreferences
            $script:SavedPrefs['Theme'] | Should Be 'Classic'
            Assert-MockCalled Write-Host -Scope It -ParameterFilter { "$Object" -like '*(Classic or Modern)' }
        }

        It "shows the shortcut state with what key 8 does" {
            Mock Get-DesktopShortcutStatus { [PSCustomObject]@{ State = 'Other'; TargetScript = 'C:\Other\Share_Manager.ps1' } }
            Set-CliPreferences
            Assert-MockCalled Write-Host -Scope It -ParameterFilter { "$Object" -like '*(8 points it here)' }
            Assert-MockCalled Write-Host -Scope It -ParameterFilter { "$Object" -like '*C:\Other\Share_Manager.ps1' }
        }

        It "keeps a timeout when the number is out of range or empty" {
            $script:MenuKeys.Enqueue('5'); $script:MenuKeys.Enqueue('6'); $script:MenuKeys.Enqueue('B')
            $script:PromptAnswers.Enqueue('99'); $script:PromptAnswers.Enqueue('7'); $script:PromptAnswers.Enqueue('')
            Set-CliPreferences
            $script:SavedPrefs['UncProbeTimeoutSeconds'] | Should Be 7
            $script:SavedPrefs.ContainsKey('NetUseTimeoutSeconds') | Should Be $false
        }

        It "installs the logon script only when reconnect at logon is switched on" {
            Mock Install-LogonScript { }
            Mock Remove-LogonScript { }
            $script:MenuKeys.Enqueue('1'); $script:MenuKeys.Enqueue('1'); $script:MenuKeys.Enqueue('B')
            Set-CliPreferences
            Assert-MockCalled Install-LogonScript -Times 1 -Exactly -Scope It
            Assert-MockCalled Remove-LogonScript -Times 1 -Exactly -Scope It
            $script:SavedPrefs['PersistentMapping'] | Should Be $false
        }

        It "removes a credential only after confirmation" {
            Mock Get-AllCredentials { @([PSCustomObject]@{ Username = 'bob' }, [PSCustomObject]@{ Username = 'alice' }) }
            Mock Get-ShareConfiguration { @() }
            Mock Remove-Credential { }
            $script:MenuKeys.Enqueue('R'); $script:MenuKeys.Enqueue('R'); $script:MenuKeys.Enqueue('B')
            $script:PromptAnswers.Enqueue('1'); $script:PromptAnswers.Enqueue('n')
            $script:PromptAnswers.Enqueue('2'); $script:PromptAnswers.Enqueue('y')
            Update-CliCredentialsMenu
            # Sorted list: 1 = alice, 2 = bob.
            Assert-MockCalled Remove-Credential -Times 1 -Exactly -Scope It -ParameterFilter { $Username -eq 'bob' }
        }

        It "returns to the menu when password entry is cancelled" {
            Mock Get-AllCredentials { @() }
            Mock Get-ShareConfiguration { @() }
            Mock Save-Credential { }
            Mock Read-Password { throw [System.OperationCanceledException]::new('Esc') }
            $script:MenuKeys.Enqueue('A'); $script:MenuKeys.Enqueue('B')
            $script:PromptAnswers.Enqueue('bob')
            { Update-CliCredentialsMenu } | Should Not Throw
            Assert-MockCalled Save-Credential -Times 0 -Exactly -Scope It
            Assert-MockCalled Read-CliMenuKey -Times 2 -Exactly -Scope It
        }

        It "no longer uses the Visual Basic input box" {
            $source = Get-Content -LiteralPath $script:ScriptPath -Raw
            $source -match 'Microsoft\.VisualBasic' | Should Be $false
        }
    }

    Context "Legacy credential storage" {
        BeforeEach {
            foreach ($file in @($credentialsStorePath, $keyPath, $credentialPath, "$credentialPath.v1.backup") + @(Get-ChildItem -LiteralPath $baseFolder -Filter 'creds_backup_*.json' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })) {
                if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
            }
            $script:LegacyKey = [byte[]](1..32)
            $script:AesSecret = { param($Text) ConvertTo-SecureString $Text -AsPlainText -Force | ConvertFrom-SecureString -Key $script:LegacyKey }
            $script:ReadPassword = { param($User) (Get-CredentialForShare -Username $User).GetNetworkCredential().Password }
        }

        It "does nothing when no legacy files exist" {
            Invoke-CredentialStorageMigration | Should BeNullOrEmpty
        }

        It "converts AES entries in the store and in backups, then removes key.bin" {
            [IO.File]::WriteAllBytes($keyPath, $script:LegacyKey)
            $store = [PSCustomObject]@{ Entries = @(
                [PSCustomObject]@{ Username = 'aes-user'; Encrypted = (& $script:AesSecret 'aes pass') }
                [PSCustomObject]@{ Username = 'dpapi-user'; Encrypted = (ConvertTo-SecureString 'dpapi pass' -AsPlainText -Force | ConvertFrom-SecureString); EncryptionType = 'DPAPI' }
            ) }
            $store | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $credentialsStorePath -Encoding UTF8
            $backup = Join-Path $baseFolder 'creds_backup_2020-01-01_000000.json'
            [PSCustomObject]@{ Entries = @([PSCustomObject]@{ Username = 'old-backup'; Encrypted = (& $script:AesSecret 'backup pass'); EncryptionType = 'AES' }) } |
                ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $backup -Encoding UTF8

            $summary = Invoke-CredentialStorageMigration
            $summary.Converted | Should Be 2
            $summary.Unreadable | Should Be 0
            Test-Path -LiteralPath $keyPath | Should Be $false
            & $script:ReadPassword 'aes-user' | Should Be 'aes pass'
            & $script:ReadPassword 'dpapi-user' | Should Be 'dpapi pass'
            @((Get-Content -LiteralPath $backup -Raw | ConvertFrom-Json).Entries)[0].EncryptionType | Should Be 'DPAPI'
        }

        It "recovers the password the 2.0 upgrade left in cred.txt.v1.backup" {
            [IO.File]::WriteAllBytes($keyPath, $script:LegacyKey)
            Set-Content -LiteralPath "$credentialPath.v1.backup" -Value @('legacy-user', (& $script:AesSecret 'legacy pass')) -Encoding UTF8
            [PSCustomObject]@{ Entries = @() } | ConvertTo-Json | Set-Content -LiteralPath $credentialsStorePath -Encoding UTF8

            $summary = Invoke-CredentialStorageMigration
            $summary.Recovered | Should Be 1
            & $script:ReadPassword 'legacy-user' | Should Be 'legacy pass'
            Test-Path -LiteralPath "$credentialPath.v1.backup" | Should Be $false
            Test-Path -LiteralPath $keyPath | Should Be $false
        }

        It "keeps key.bin when an entry cannot be converted" {
            [IO.File]::WriteAllBytes($keyPath, $script:LegacyKey)
            [PSCustomObject]@{ Entries = @([PSCustomObject]@{ Username = 'broken'; Encrypted = 'not-a-secret'; EncryptionType = 'AES' }) } |
                ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $credentialsStorePath -Encoding UTF8
            $summary = Invoke-CredentialStorageMigration
            $summary.Unreadable | Should Be 1
            Test-Path -LiteralPath $keyPath | Should Be $true
        }

        It "warns about pre-2.0 passwords in an imported backup once key.bin is gone" {
            $import = Join-Path $baseFolder 'old-export.json'
            [PSCustomObject]@{ Entries = @([PSCustomObject]@{ Username = 'gone'; Encrypted = (& $script:AesSecret 'x'); EncryptionType = 'AES' }) } |
                ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $import -Encoding UTF8
            Mock Write-Host { }
            Mock Show-GuiMessage { 'OK' }
            $previousUseGui = $script:UseGUI
            try {
                $script:UseGUI = $false
                Import-Credentials -ImportPath $import
                Assert-MockCalled Write-Host -Scope It -ParameterFilter { "$Object" -match 'before version 2\.0' }
                $script:UseGUI = $true
                Import-Credentials -ImportPath $import
                Assert-MockCalled Show-GuiMessage -Scope It -ParameterFilter { $Message -match 'before version 2\.0' }
            } finally { $script:UseGUI = $previousUseGui }
            Remove-Item -LiteralPath $import -Force
        }
    }

    Context "Desktop shortcut without a console window" {
        BeforeEach {
            $script:LinkDir = Join-Path ([IO.Path]::GetTempPath()) ('smlnk_' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $script:LinkDir | Out-Null
            $script:LinkPath = Join-Path $script:LinkDir 'Share Manager.lnk'
            $script:CopyA = Join-Path $script:LinkDir 'A\Share_Manager.ps1'
            New-Item -ItemType File -Path $script:CopyA -Force | Out-Null
        }
        AfterEach { Remove-Item -LiteralPath $script:LinkDir -Recurse -Force -ErrorAction SilentlyContinue }

        It "starts without a console window where Windows supports it, and still finds its PowerShell" {
            Mock Get-WindowsBuildNumber { 22631 }
            Set-DesktopShortcut -ShortcutPath $script:LinkPath -ScriptPath $script:CopyA | Should Be $true
            $link = (New-Object -ComObject WScript.Shell).CreateShortcut($script:LinkPath)
            (Split-Path -Leaf $link.TargetPath) | Should Be 'conhost.exe'
            $link.Arguments | Should Match '^--headless "[^"]+" -NoProfile -ExecutionPolicy Bypass -File "[^"]+" -NoConsole$'
            $status = Get-DesktopShortcutStatus -ShortcutPath $script:LinkPath -ScriptPath $script:CopyA
            $status.State | Should Be 'Current'
            $status.NoConsole | Should Be $true
            Get-ShortcutHostPath -TargetPath 'C:\Windows\System32\conhost.exe' -Arguments '--headless "C:\Missing PowerShell\pwsh.exe" -File "x.ps1"' | Should Be 'C:\Missing PowerShell\pwsh.exe'
        }

        It "reports a no-console shortcut whose PowerShell is gone as broken" {
            $shell = New-Object -ComObject WScript.Shell
            $link = $shell.CreateShortcut($script:LinkPath)
            $link.TargetPath = Join-Path $env:SystemRoot 'System32\conhost.exe'
            $link.Arguments = ('--headless "C:\Missing PowerShell\pwsh.exe" -NoProfile -File "{0}" -NoConsole' -f $script:CopyA)
            $link.Save()
            (Get-DesktopShortcutStatus -ShortcutPath $script:LinkPath -ScriptPath $script:CopyA).State | Should Be 'Broken'
        }

        It "starts PowerShell directly on Windows without conhost --headless" {
            Mock Get-WindowsBuildNumber { 18363 }
            [void](Set-DesktopShortcut -ShortcutPath $script:LinkPath -ScriptPath $script:CopyA)
            $link = (New-Object -ComObject WScript.Shell).CreateShortcut($script:LinkPath)
            $link.TargetPath | Should Be (Get-DesktopShortcutHostPath)
            $link.Arguments | Should Not Match 'NoConsole'
        }

        It "updates an older shortcut of this copy to start without a console window" {
            Mock Get-DesktopShortcutPath { $script:LinkPath }
            $previousPath = $script:ApplicationPath
            try {
                $script:ApplicationPath = $script:CopyA
                Mock Get-WindowsBuildNumber { 18363 }
                [void](Set-DesktopShortcut -ShortcutPath $script:LinkPath -ScriptPath $script:CopyA)
                Mock Get-WindowsBuildNumber { 22631 }
                Get-DesktopShortcutHint | Should BeNullOrEmpty
                (Get-DesktopShortcutStatus -ShortcutPath $script:LinkPath -ScriptPath $script:CopyA).NoConsole | Should Be $true
            } finally { $script:ApplicationPath = $previousPath }
        }

        It "opens a console window from the shortcut only for the CLI and the startup question" {
            Mock Test-GuiAvailability { [PSCustomObject]@{ Available = $true; Reason = '' } }
            $config = [PSCustomObject]@{ Preferences = [PSCustomObject]@{ PreferredMode = 'GUI' } }
            Get-NoConsoleStartMode -Config $config -NeedsSetup $false | Should BeNullOrEmpty
            (Get-NoConsoleStartMode -Config $config -NeedsSetup $false) -eq $null | Should Be $true
            $config.Preferences.PreferredMode = 'CLI'
            Get-NoConsoleStartMode -Config $config -NeedsSetup $false | Should Be 'CLI'
            Get-NoConsoleStartMode -Config $config -NeedsSetup $false -StartupMode 'GUI' | Should Be $null
            $config.Preferences.PreferredMode = 'Prompt'
            (Get-NoConsoleStartMode -Config $config -NeedsSetup $false) -eq '' | Should Be $true
            (Get-NoConsoleStartMode -Config $config -NeedsSetup $true) -eq '' | Should Be $true
            Mock Test-GuiAvailability { [PSCustomObject]@{ Available = $false; Reason = 'No desktop' } }
            $config.Preferences.PreferredMode = 'GUI'
            (Get-NoConsoleStartMode -Config $config -NeedsSetup $false) -eq '' | Should Be $true
        }
    }
    Context "Desktop shortcut" {
        BeforeEach {
            $script:LinkDir = Join-Path ([IO.Path]::GetTempPath()) ('smlnk_' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $script:LinkDir | Out-Null
            $script:LinkPath = Join-Path $script:LinkDir 'Share Manager.lnk'
            $script:CopyA = Join-Path $script:LinkDir 'A\Share_Manager.ps1'
            $script:CopyB = Join-Path $script:LinkDir 'B\Share_Manager.ps1'
            foreach ($copy in $script:CopyA, $script:CopyB) { New-Item -ItemType File -Path $copy -Force | Out-Null }
        }
        AfterEach { Remove-Item -LiteralPath $script:LinkDir -Recurse -Force -ErrorAction SilentlyContinue }

        It "reads the script path from shortcut arguments" {
            Get-ShortcutScriptPath -Arguments '-NoProfile -ExecutionPolicy Bypass -File "C:\My Tools\Share_Manager.ps1"' | Should Be 'C:\My Tools\Share_Manager.ps1'
            Get-ShortcutScriptPath -Arguments '-File C:\Tools\Share_Manager.ps1 -StartupMode GUI' | Should Be 'C:\Tools\Share_Manager.ps1'
            Get-ShortcutScriptPath -Arguments '-NoProfile' | Should BeNullOrEmpty
        }

        It "creates a shortcut that opens this copy and reports it as current" {
            (Get-DesktopShortcutStatus -ShortcutPath $script:LinkPath -ScriptPath $script:CopyA).State | Should Be 'Missing'
            Set-DesktopShortcut -ShortcutPath $script:LinkPath -ScriptPath $script:CopyA | Should Be $true
            $status = Get-DesktopShortcutStatus -ShortcutPath $script:LinkPath -ScriptPath $script:CopyA
            $status.State | Should Be 'Current'
            $status.TargetScript | Should Be $script:CopyA
            (Get-DesktopShortcutView -Status $status).Action | Should Be 'Remove'
        }

        It "tells another existing copy apart from a moved one" {
            [void](Set-DesktopShortcut -ShortcutPath $script:LinkPath -ScriptPath $script:CopyA)
            $other = Get-DesktopShortcutStatus -ShortcutPath $script:LinkPath -ScriptPath $script:CopyB
            $other.State | Should Be 'Other'
            (Get-DesktopShortcutView -Status $other).Action | Should Be 'Update'
            Remove-Item -LiteralPath $script:CopyA -Force
            $broken = Get-DesktopShortcutStatus -ShortcutPath $script:LinkPath -ScriptPath $script:CopyB
            $broken.State | Should Be 'Broken'
            (Get-DesktopShortcutView -Status $broken).Text | Should Match ([regex]::Escape($script:CopyA))
            Set-DesktopShortcut -ShortcutPath $script:LinkPath -ScriptPath $script:CopyB | Should Be $true
            (Get-DesktopShortcutStatus -ShortcutPath $script:LinkPath -ScriptPath $script:CopyB).State | Should Be 'Current'
        }

        It "removes the shortcut" {
            [void](Set-DesktopShortcut -ShortcutPath $script:LinkPath -ScriptPath $script:CopyA)
            Remove-DesktopShortcut -ShortcutPath $script:LinkPath | Should Be $true
            Test-Path -LiteralPath $script:LinkPath | Should Be $false
        }

        It "opens PowerShell 7.5+ when installed, whatever the theme" {
            Mock Get-PreferenceValue { 'Classic' } -ParameterFilter { $Name -eq 'Theme' }
            Mock Get-PowerShell7Installation { [PSCustomObject]@{ Path = 'C:\pwsh\pwsh.exe'; Version = [version]'7.5.1' } }
            Get-DesktopShortcutHostPath | Should Be 'C:\pwsh\pwsh.exe'
            Mock Get-PowerShell7Installation { [PSCustomObject]@{ Path = 'C:\pwsh\pwsh.exe'; Version = [version]'7.4.6' } }
            Get-DesktopShortcutHostPath | Should Match 'WindowsPowerShell\\v1\.0\\powershell\.exe$'
            Mock Get-PowerShell7Installation { $null }
            Get-DesktopShortcutHostPath | Should Match 'WindowsPowerShell\\v1\.0\\powershell\.exe$'
        }

        It "offers to create a shortcut when there is none" {
            $view = Get-DesktopShortcutView -Status ([PSCustomObject]@{ State = 'Missing'; TargetScript = $null })
            $view.Action | Should Be 'Create'
            $view.ButtonText | Should Be 'Create'
        }
    }

    Context "Share editor logic" {
        BeforeEach {
            $script:EditorShares = @(
                [PSCustomObject]@{ Id = 'a'; Name = 'NAS backup'; SharePath = '\\nas\backup'; DriveLetter = 'G'; Enabled = $true; Username = 'ruben' }
                [PSCustomObject]@{ Id = 'b'; Name = 'Old archive'; SharePath = '\\old\archive'; DriveLetter = 'K'; Enabled = $false; Username = 'ruben' }
            )
            Mock Import-AllShares { return [PSCustomObject]@{ Shares = $script:EditorShares } }
            Mock Get-ShareConfiguration { if ($ShareId) { return @($script:EditorShares | Where-Object { $_.Id -eq $ShareId })[0] } return $script:EditorShares }
            Mock Show-GuiMessage { return 'Yes' }
            Mock Resolve-GuiUncPathInput { return $Path }
            $used = @([System.IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name.Substring(0, 1).ToUpperInvariant() })
            $script:FreeLetter = @([char[]](77..90) | ForEach-Object { [string]$_ } | Where-Object { $_ -notin $used -and $_ -notin @('G', 'K') })[0]
        }

        It "names the first missing or invalid field" {
            (Test-GuiShareInput -Name ' ' -Path '\\nas\x' -DriveLetter 'Z' -Username 'u').Field | Should Be 'Name'
            (Test-GuiShareInput -Name 'X' -Path '' -DriveLetter 'Z' -Username 'u').Field | Should Be 'Path'
            (Test-GuiShareInput -Name 'X' -Path '\\nas\x' -DriveLetter '' -Username 'u').Field | Should Be 'Drive'
            (Test-GuiShareInput -Name 'X' -Path '\\nas\x' -DriveLetter $script:FreeLetter -Username '').Field | Should Be 'Username'
        }

        It "rejects drive letters and paths that another share already uses when adding" {
            $drive = Test-GuiShareInput -Mode Add -Name 'X' -Path '\\nas\other' -DriveLetter 'k' -Username 'u'
            $drive.Field | Should Be 'Drive'
            $drive.Error | Should Match 'Old archive'
            $path = Test-GuiShareInput -Mode Add -Name 'X' -Path '\\nas\backup' -DriveLetter $script:FreeLetter -Username 'u'
            $path.Field | Should Be 'Path'
            $path.Error | Should Match 'NAS backup'
        }

        It "treats the letters of all other shares, also disabled ones, as conflicts when editing" {
            (Test-GuiShareInput -Mode Edit -ShareId 'x' -Name 'X' -Path '\\nas\y' -DriveLetter 'K' -Username 'u').Field | Should Be 'Drive'
            (Test-GuiShareInput -Mode Edit -ShareId 'x' -Name 'X' -Path '\\nas\y' -DriveLetter 'G' -Username 'u').Field | Should Be 'Drive'
            (Test-GuiShareInput -Mode Edit -ShareId 'a' -Name 'X' -Path '\\nas\backup' -DriveLetter 'G' -Username 'u').Error | Should BeNullOrEmpty
        }

        It "returns the resolved path, or Cancelled when a path correction is declined" {
            $ok = Test-GuiShareInput -Mode Add -Name 'X' -Path '\\nas\new' -DriveLetter $script:FreeLetter -Username 'u'
            $ok.Error | Should BeNullOrEmpty
            $ok.Path | Should Be '\\nas\new'
            Mock Resolve-GuiUncPathInput { return $null }
            $declined = Test-GuiShareInput -Mode Add -Name 'X' -Path '\\nas\new' -DriveLetter $script:FreeLetter -Username 'u'
            $declined.Cancelled | Should Be $true
            $declined.Error | Should BeNullOrEmpty
        }

        It "lists drive letters D to Z and marks the ones other shares use" {
            $choices = @(Get-GuiDriveLetterChoices -ShareId 'a')
            $choices.Count | Should Be 23
            $choices[0].Letter | Should Be 'D'
            $k = @($choices | Where-Object { $_.Letter -eq 'K' })[0]
            $k.InUse | Should Be $true
            $k.Label | Should Match 'Old archive'
            (@($choices | Where-Object { $_.Letter -eq 'G' })[0].Label) | Should Not Match 'NAS backup'
        }

        It "offers to connect a new share and reports success" {
            Mock Get-CredentialForShare { return (New-Object System.Management.Automation.PSCredential('ruben', (ConvertTo-SecureString 'x' -AsPlainText -Force))) }
            Mock Connect-NetworkShare { return @{ Success = $true } }
            Mock Get-CachedConfig { return [PSCustomObject]@{ Shares = @([PSCustomObject]@{ Id = 'a'; LastConnected = $null }) } }
            Mock Save-AllShares { return $true }
            $script:StatusLog = New-Object System.Collections.Generic.List[string]
            Complete-GuiShareAdd -ShareId 'a' -OnStatus { param($Message, $DurationMs) $null = $DurationMs; $script:StatusLog.Add($Message) }
            Assert-MockCalled Connect-NetworkShare -Times 1 -Exactly -Scope It
            Assert-MockCalled Save-AllShares -Times 1 -Exactly -Scope It
            $script:StatusLog[-1] | Should Be 'Connected: NAS backup'
        }

        It "asks for a new password after an authentication failure and retries" {
            Mock Get-CredentialForShare { return (New-Object System.Management.Automation.PSCredential('ruben', (ConvertTo-SecureString 'x' -AsPlainText -Force))) }
            $script:ConnectAttempts = 0
            Mock Connect-NetworkShare { $script:ConnectAttempts++; if ($script:ConnectAttempts -eq 1) { return @{ Success = $false; ErrorType = 'Authentication'; ErrorMessage = 'denied' } } return @{ Success = $true } }
            Mock Show-CredentialForm { return (New-Object System.Management.Automation.PSCredential('ruben', (ConvertTo-SecureString 'y' -AsPlainText -Force))) }
            Mock Save-Credential { }
            Mock Get-CachedConfig { return [PSCustomObject]@{ Shares = @() } }
            Mock Save-AllShares { return $true }
            Complete-GuiShareAdd -ShareId 'a'
            $script:ConnectAttempts | Should Be 2
            Assert-MockCalled Save-Credential -Times 1 -Exactly -Scope It
        }

        It "does not connect when no password is saved" {
            Mock Get-CredentialForShare { return $null }
            Mock Show-GuiMessage { return 'No' }
            Mock Connect-NetworkShare { return @{ Success = $true } }
            Complete-GuiShareAdd -ShareId 'a'
            Assert-MockCalled Connect-NetworkShare -Times 0 -Exactly -Scope It
            Assert-MockCalled Show-GuiMessage -Times 1 -Exactly -Scope It -ParameterFilter { $Icon -eq 'Warning' }
        }

        It "explains relabelled buttons when falling back to a Windows message box" {
            # MessageBox::Show cannot be mocked; check that the fallback appends the button legend.
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:ScriptPath, [ref]$null, [ref]$null)
            $source = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Show-GuiMessage' }, $true).Extent.Text
            $source | Should Match '= \$YesText'
            $source | Should Match 'No = \$NoText'
        }
    }

    Context "GUI messages and background runner" {
        BeforeEach { Stop-GuiRunner }

        It "gives a single OK button its full label" {
            $specs = @(Get-FluentMessageButtonSpec -Buttons OK)
            $specs.Count | Should Be 1
            $specs[0].Text | Should Be 'OK'
            $specs[0].Result | Should Be 'OK'
        }

        It "labels Yes/No/Cancel buttons and keeps their results" {
            $specs = @(Get-FluentMessageButtonSpec -Buttons YesNoCancel -YesText 'Delete' -NoText 'Keep')
            ($specs | ForEach-Object { $_.Text }) -join ',' | Should Be 'Delete,Keep,Cancel'
            ($specs | ForEach-Object { $_.Result }) -join ',' | Should Be 'Yes,No,Cancel'
            (@(Get-FluentMessageButtonSpec -Buttons YesNo) | ForEach-Object { $_.Text }) -join ',' | Should Be 'Yes,No'
            (@(Get-FluentMessageButtonSpec -Buttons OKCancel) | ForEach-Object { $_.Result }) -join ',' | Should Be 'OK,Cancel'
        }

        It "routes every message box through Show-GuiMessage" {
            $tokens = $null; $parseErrors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:ScriptPath, [ref]$tokens, [ref]$parseErrors)
            $direct = @($ast.FindAll({ param($node)
                $node -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and
                $node.Expression.Extent.Text -match 'MessageBox\]$' -and $node.Member.Extent.Text -eq 'Show' }, $true) | Where-Object {
                $owner = $_
                while ($owner -and $owner -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $owner = $owner.Parent }
                -not $owner -or $owner.Name -ne 'Show-GuiMessage'
            })
            $direct.Count | Should Be 0
        }

        It "runs work inline when no background runner is active" {
            $script:GuiRunner | Should BeNullOrEmpty
            (Invoke-GuiRunner -ArgumentList @(2, 5) -ScriptBlock { param($a, $b) $a + $b }) | Should Be 7
            [int]$script:GuiRunnerDepth | Should Be 0
        }

        It "gives a request made during another one its own runner, instead of waiting forever" {
            $script:GuiRunner = @{ InUse = $false; Stopped = $false }
            try {
                Mock New-GuiRunnerInstance { return @{ InUse = $false; Stopped = $false; Spare = $true } }
                (Get-GuiFreeRunner).ContainsKey('Spare') | Should Be $false
                $script:GuiRunner.InUse = $true
                $spare = Get-GuiFreeRunner
                $spare.Spare | Should Be $true
                (Get-GuiFreeRunner).Spare | Should Be $true
                Assert-MockCalled New-GuiRunnerInstance -Times 1 -Exactly -Scope It
                $spare.InUse = $true
                [void](Get-GuiFreeRunner)
                Assert-MockCalled New-GuiRunnerInstance -Times 2 -Exactly -Scope It
            } finally { $script:GuiRunner = $null; $script:GuiRunnerSpares = $null }
        }

        It "checks connection states for each drive letter once" {
            Mock Test-ShareConnection { return ($DriveLetter -eq 'G') }
            $states = Get-GuiConnectionStates -DriveLetters @('G', 'N', 'G', '')
            $states.Count | Should Be 2
            $states['G'] | Should Be $true
            $states['N'] | Should Be $false
            Assert-MockCalled Test-ShareConnection -Times 2 -Exactly -Scope It
        }

        It "maps and unmaps through the runner wrappers with silent status results" {
            Mock Connect-NetworkShare { return @{ Success = $true } }
            Mock Disconnect-NetworkShare { return @{ Success = $true } }
            $cred = New-Object System.Management.Automation.PSCredential('user', (ConvertTo-SecureString 'x' -AsPlainText -Force))
            (Connect-GuiNetworkShare -SharePath '\\nas\backup' -DriveLetter 'G' -Credential $cred).Success | Should Be $true
            (Disconnect-GuiNetworkShare -DriveLetter 'G').Success | Should Be $true
            Assert-MockCalled Connect-NetworkShare -Times 1 -Exactly -Scope It -ParameterFilter { $Silent -and $ReturnStatus -and $DriveLetter -eq 'G' }
            Assert-MockCalled Disconnect-NetworkShare -Times 1 -Exactly -Scope It -ParameterFilter { $Silent -and $ReturnStatus }
        }
    }

    Context "Release CLI presentation" {
        BeforeEach {
            $script:MenuOutput = ''
            Mock Clear-Host { }
            Mock Write-Host {
                $script:MenuOutput += [string]$Object
                if (-not $NoNewline) { $script:MenuOutput += "`n" }
            }
            Mock Test-ShareConnection { return $DriveLetter -eq 'X' }
        }

        It "counts enabled disconnected shares and puts Updates before Quit" {
            Mock Get-ShareConfiguration {
                return @(
                    [PSCustomObject]@{ DriveLetter = 'X'; Enabled = $true },
                    [PSCustomObject]@{ DriveLetter = 'Y'; Enabled = $true },
                    [PSCustomObject]@{ DriveLetter = 'Z'; Enabled = $false }
                )
            }
            Show-CLI-Menu
            $script:MenuOutput | Should Match ('SHARE MANAGER v' + [regex]::Escape($version))
            $script:MenuOutput | Should Match 'C Connect all \(1 remaining\)'
            $script:MenuOutput | Should Match '1/2 connected \(enabled shares\) \(1 disabled\)'
            $script:MenuOutput | Should Match 'U Updates'
            $script:MenuOutput | Should Match 'H Help'
            ($script:MenuOutput.IndexOf('U Updates') -lt $script:MenuOutput.IndexOf('Quit')) | Should Be $true
        }

        It "does not suggest connecting disabled shares" {
            Mock Get-ShareConfiguration { return [PSCustomObject]@{ DriveLetter = 'Z'; Enabled = $false } }
            Show-CLI-Menu
            $script:MenuOutput | Should Match 'no enabled shares'
            $script:MenuOutput | Should Match 'Disconnect All'
            $script:MenuOutput | Should Not Match '\d+ disconnected'
            $script:MenuOutput | Should Not Match 'N Reconnect all'
        }

        It "does not count a connected disabled share as enabled" {
            Mock Test-ShareConnection { return $true }
            Mock Get-ShareConfiguration {
                return @(
                    [PSCustomObject]@{ DriveLetter = 'X'; Enabled = $true },
                    [PSCustomObject]@{ DriveLetter = 'Z'; Enabled = $false }
                )
            }
            Show-CLI-Menu
            $script:MenuOutput | Should Match '1/1 connected \(enabled shares\) \(1 disabled\)'
            $script:MenuOutput | Should Not Match '2/1'
        }

        It "does not show Connect All as an available action when all enabled shares are connected" {
            Mock Get-ShareConfiguration { return [PSCustomObject]@{ DriveLetter = 'X'; Enabled = $true } }
            Show-CLI-Menu
            $script:MenuOutput | Should Match '1/1 connected'
            $script:MenuOutput | Should Not Match 'C Connect all'
            $script:MenuOutput | Should Not Match 'Names and prefixes'
        }

        It "shows Add Share only once for an empty configuration" {
            Mock Get-ShareConfiguration { return @() }
            Show-CLI-Menu
            ([regex]::Matches($script:MenuOutput, '1 Add')).Count | Should Be 1
            $script:MenuOutput | Should Match 'Try adding a network share to get started!'
        }

        It "highlights shortcut keys without relying on colour for labels" {
            Mock Get-ShareConfiguration { return @() }
            Show-CLI-Menu
            Assert-MockCalled Write-Host -Scope It -ParameterFilter { $Object -eq '  SHARES' -and $ForegroundColor -eq 'Cyan' }
            Assert-MockCalled Write-Host -Scope It -ParameterFilter { $Object -eq '  1' -and $ForegroundColor -eq 'Yellow' }
            Assert-MockCalled Write-Host -Scope It -ParameterFilter { $Object -eq ' Add share      ' -and $ForegroundColor -eq 'Gray' }
            Assert-MockCalled Write-Host -Scope It -ParameterFilter { $Object -eq 'Q' -and $ForegroundColor -eq 'Yellow' }
        }
    }

    Context "Modern CLI commands" {
        BeforeEach { Mock Test-CliInteractiveInput { return $false } }
        It "accepts text editing and Escape in interactive CLI prompts" {
            $script:PromptKeys = @(
                [PSCustomObject]@{ VirtualKeyCode = 65; Character = 'a' },
                [PSCustomObject]@{ VirtualKeyCode = 8; Character = [char]8 },
                [PSCustomObject]@{ VirtualKeyCode = 66; Character = 'b' },
                [PSCustomObject]@{ VirtualKeyCode = 13; Character = [char]13 },
                [PSCustomObject]@{ VirtualKeyCode = 27; Character = [char]27 }
            )
            $script:PromptKeyIndex = 0
            Mock Test-CliInteractiveInput { return $true }
            Mock Write-Host { }
            Mock Read-CliKey {
                if ($script:PromptKeyIndex -ge $script:PromptKeys.Count) { throw 'Unexpected extra key read' }
                $key = $script:PromptKeys[$script:PromptKeyIndex]
                $script:PromptKeyIndex++
                return $key
            }
            (Read-CliPrompt 'Choice') | Should Be 'b'
            { Read-CliPrompt 'Choice' } | Should Throw
        }
        It "cancels password entry with Escape instead of appending it" {
            Mock Write-Host { }
            Mock Read-CliKey { return [PSCustomObject]@{ VirtualKeyCode = 27; Character = [char]27 } }
            { Read-Password 'Password: ' } | Should Throw
        }
        It "accepts readable commands and preserves existing shortcuts" {
            (Resolve-CliCommand 'CONNECT-ALL') | Should Be 'C'
            (Resolve-CliCommand 'c') | Should Be 'C'
            (Resolve-CliCommand 'disconnect-all') | Should Be 'D'
            (Resolve-CliCommand 'd') | Should Be 'D'
            (Resolve-CliCommand 'con a') | Should Be 'C'
            (Resolve-CliCommand 'disc a') | Should Be 'D'
            (Resolve-CliCommand 'stat') | Should Be '3'
            (Resolve-CliCommand 'pref') | Should Be 'P'
            (Resolve-CliCommand '1') | Should Be '1'
            (Resolve-CliCommand 'add') | Should Be '1'
            (Resolve-CliCommand 'preferences') | Should Be 'P'
            (Resolve-CliCommand '?') | Should Be 'H'
            (Resolve-CliCommand 'exit') | Should Be 'Q'
        }
        It "rejects unknown and blank commands without guessing" {
            (Resolve-CliCommand 'connect-one') | Should BeNullOrEmpty
            (Resolve-CliCommand 'connect') | Should BeNullOrEmpty
            (Resolve-CliCommand 'disconnect') | Should BeNullOrEmpty
            (Resolve-CliCommand 'con') | Should BeNullOrEmpty
            (Resolve-CliCommand 'co a') | Should BeNullOrEmpty
            (Resolve-CliPrefix -InputText 'st' -Commands @{ status = 'S'; startup = 'P' }) | Should BeNullOrEmpty
            (Resolve-CliCommand ' ') | Should BeNullOrEmpty
            (Resolve-CliCommand $null) | Should BeNullOrEmpty
        }
        It "accepts readable Manage Shares commands and share numbers" {
            (Resolve-CliManageCommand 'status') | Should Be 'S'
            (Resolve-CliManageCommand 'stat') | Should Be 'S'
            (Resolve-CliManageCommand 'edi') | Should Be 'E'
            (Resolve-CliManageCommand 'edit') | Should Be 'E'
            (Resolve-CliManageCommand 'delete') | Should Be 'R'
            (Resolve-CliManageCommand 'search') | Should Be 'F'
            (Resolve-CliManageCommand 'batch') | Should Be 'X'
            (Resolve-CliManageCommand 'back') | Should Be 'B'
            (Resolve-CliManageCommand '12') | Should Be '12'
            (Resolve-CliManageCommand 'wat') | Should BeNullOrEmpty
        }
        It "matches Manage and Batch filters as literal text" {
            $shares = @(
                [PSCustomObject]@{ Name = 'NAS*Backup'; SharePath = '\\srv\backup'; DriveLetter = 'X' },
                [PSCustomObject]@{ Name = 'NAS?Media'; SharePath = '\\srv\media'; DriveLetter = 'Y' },
                [PSCustomObject]@{ Name = 'NAS-Work'; SharePath = '\\srv\work'; DriveLetter = 'Z' }
            )
            @(Select-CliSharesByFilter -Shares $shares -FilterText '*').Count | Should Be 1
            @(Select-CliSharesByFilter -Shares $shares -FilterText '?').Count | Should Be 1
            @(Select-CliSharesByFilter -Shares $shares -FilterText 'NAS').Count | Should Be 3
        }
        It "uses selected visible shares, otherwise the focused row" {
            $shares = @(
                [PSCustomObject]@{ Id = 'one'; Name = 'One' },
                [PSCustomObject]@{ Id = 'two'; Name = 'Two' }
            )
            $selected = @{ one = $true }
            @(Get-CliManageTargets -VisibleShares $shares -FocusedIndex 1 -SelectedIds $selected)[0].Id | Should Be 'one'
            @(Get-CliManageTargets -VisibleShares $shares -FocusedIndex 1 -SelectedIds @{})[0].Id | Should Be 'two'
            @(Get-CliManageTargets -VisibleShares @() -FocusedIndex 0 -SelectedIds @{}).Count | Should Be 0
        }
        It "does not connect disabled shares in the picker" {
            Mock Get-ShareConfiguration { return [PSCustomObject]@{ Id = 'one'; Name = 'One'; Enabled = $false; DriveLetter = 'X' } }
            Mock Test-ShareConnection { return $false }
            Mock Connect-NetworkShare { throw 'Unexpected connection attempt' }
            Mock Write-Host { }
            Invoke-CliManageAction -Action C -Targets @([PSCustomObject]@{ Id = 'one' })
            Assert-MockCalled Connect-NetworkShare -Times 0 -Exactly -Scope It
        }
        It "updates batch selection by ID when names repeat" {
            $script:BatchConfig = [PSCustomObject]@{
                Shares = @(
                    [PSCustomObject]@{ Id = 'one'; Name = 'NAS'; Enabled = $false },
                    [PSCustomObject]@{ Id = 'two'; Name = 'NAS'; Enabled = $false }
                )
            }
            Mock Get-ShareConfiguration { return $script:BatchConfig.Shares }
            Mock Get-CachedConfig { return $script:BatchConfig }
            Mock Save-AllShares { return $true }
            Mock Read-Host { return 'Y' }
            Mock Write-Host { }
            Invoke-CliManageAction -Action Enable -Targets @([PSCustomObject]@{ Id = 'two' })
            $script:BatchConfig.Shares[0].Enabled | Should Be $false
            $script:BatchConfig.Shares[1].Enabled | Should Be $true
            Assert-MockCalled Save-AllShares -Times 1 -Exactly -Scope It
        }
        It "moves focus, selects a row, and acts on the selected ID" {
            $script:PickerKeys = @(
                [PSCustomObject]@{ VirtualKeyCode = 40; Character = [char]0 },
                [PSCustomObject]@{ VirtualKeyCode = 32; Character = ' ' },
                [PSCustomObject]@{ VirtualKeyCode = 67; Character = 'c' },
                [PSCustomObject]@{ VirtualKeyCode = 13; Character = [char]13 },
                [PSCustomObject]@{ VirtualKeyCode = 27; Character = [char]27 }
            )
            $script:PickerKeyIndex = 0
            $script:PickerTarget = $null
            Mock Get-ShareConfiguration {
                return @(
                    [PSCustomObject]@{ Id = 'one'; Name = 'One'; Enabled = $true; DriveLetter = 'X'; SharePath = '\\srv\one' },
                    [PSCustomObject]@{ Id = 'two'; Name = 'Two'; Enabled = $true; DriveLetter = 'Y'; SharePath = '\\srv\two' }
                )
            }
            Mock Test-ShareConnection { return $false }
            Mock Clear-Host { }
            Mock Write-Host { }
            Mock Read-CliKey {
                if ($script:PickerKeyIndex -ge $script:PickerKeys.Count) { throw 'Unexpected extra key read' }
                $key = $script:PickerKeys[$script:PickerKeyIndex]
                $script:PickerKeyIndex++
                return $key
            }
            Mock Invoke-CliManageAction { $script:PickerTarget = [string]$Targets[0].Id; return $true }
            (Show-CliInteractiveManageShares) | Should Be $true
            $script:PickerTarget | Should Be 'two'
            Assert-MockCalled Invoke-CliManageAction -Times 1 -Exactly -Scope It -ParameterFilter { $Action -eq 'C' }
        }
        It "falls back to the typed menu when key reading is unavailable" {
            Mock Get-ShareConfiguration { return [PSCustomObject]@{ Id = 'one'; Name = 'One'; Enabled = $true; DriveLetter = 'X'; SharePath = '\\srv\one' } }
            Mock Test-ShareConnection { return $false }
            Mock Clear-Host { }
            Mock Write-Host { }
            Mock Read-CliKey { throw 'No interactive key input' }
            (Show-CliInteractiveManageShares) | Should Be $false
        }
        It "requires confirmation before disconnecting multiple selected shares" {
            Mock Get-ShareConfiguration {
                return @(
                    [PSCustomObject]@{ Id = 'one'; Name = 'One'; DriveLetter = 'X' },
                    [PSCustomObject]@{ Id = 'two'; Name = 'Two'; DriveLetter = 'Y' }
                )
            }
            Mock Read-Host { return '' }
            Mock Write-Host { }
            Mock Disconnect-NetworkShare { throw 'Unexpected disconnect attempt' }
            Invoke-CliManageAction -Action D -Targets @(
                [PSCustomObject]@{ Id = 'one' }, [PSCustomObject]@{ Id = 'two' }
            )
            Assert-MockCalled Disconnect-NetworkShare -Times 0 -Exactly -Scope It
        }
        It "does not open selection actions when nothing is selected" {
            $script:PickerKeys = @(
                [PSCustomObject]@{ VirtualKeyCode = 88; Character = 'x' },
                [PSCustomObject]@{ VirtualKeyCode = 27; Character = [char]27 }
            )
            $script:PickerKeyIndex = 0
            $script:PickerOutput = ''
            Mock Get-ShareConfiguration { return [PSCustomObject]@{ Id = 'one'; Name = 'One'; Enabled = $true; DriveLetter = 'X'; SharePath = '\\srv\one' } }
            Mock Test-ShareConnection { return $true }
            Mock Clear-Host { }
            Mock Write-Host { $script:PickerOutput += [string]$Object + "`n" }
            Mock Read-CliKey {
                if ($script:PickerKeyIndex -ge $script:PickerKeys.Count) { throw 'Unexpected extra key read' }
                $key = $script:PickerKeys[$script:PickerKeyIndex]
                $script:PickerKeyIndex++
                return $key
            }
            (Show-CliInteractiveManageShares) | Should Be $true
            $script:PickerKeyIndex | Should Be 2
            $script:PickerOutput | Should Not Match '1 Enable selected'
            $script:PickerOutput | Should Not Match 'X Enable/disable'
            $script:PickerOutput | Should Not Match 'Press any key to return'
        }
        It "returns directly when cancelling the selected-shares menu" {
            $script:PickerKeys = @(
                [PSCustomObject]@{ VirtualKeyCode = 32; Character = ' ' },
                [PSCustomObject]@{ VirtualKeyCode = 88; Character = 'x' },
                [PSCustomObject]@{ VirtualKeyCode = 27; Character = [char]27 },
                [PSCustomObject]@{ VirtualKeyCode = 27; Character = [char]27 }
            )
            $script:PickerKeyIndex = 0
            $script:PickerOutput = ''
            Mock Get-ShareConfiguration { return [PSCustomObject]@{ Id = 'one'; Name = 'One'; Enabled = $true; DriveLetter = 'X'; SharePath = '\\srv\one' } }
            Mock Test-ShareConnection { return $true }
            Mock Clear-Host { }
            Mock Write-Host { $script:PickerOutput += [string]$Object + "`n" }
            Mock Read-CliKey {
                if ($script:PickerKeyIndex -ge $script:PickerKeys.Count) { throw 'Unexpected extra key read' }
                $key = $script:PickerKeys[$script:PickerKeyIndex]
                $script:PickerKeyIndex++
                return $key
            }
            (Show-CliInteractiveManageShares) | Should Be $true
            $script:PickerKeyIndex | Should Be 4
            $script:PickerOutput | Should Match 'Disable selected'
            $script:PickerOutput | Should Not Match '1 Enable selected'
            $script:PickerOutput | Should Not Match 'C Connect selected'
            $script:PickerOutput | Should Not Match 'Press any key to return'
        }
        It "returns to Manage after cancelling a nested edit" {
            $script:ManageChoices = @('E', 'B')
            $script:ManageChoiceIndex = 0
            Mock Get-ShareConfiguration { return [PSCustomObject]@{ Id = 'one'; Name = 'One'; Enabled = $true; DriveLetter = 'X'; SharePath = '\\srv\one' } }
            Mock Test-ShareConnection { return $false }
            Mock Clear-Host { }
            Mock Write-Host { }
            Mock Read-CliPrompt {
                $choice = $script:ManageChoices[$script:ManageChoiceIndex]
                $script:ManageChoiceIndex++
                return $choice
            }
            Mock Edit-ShareCli { throw [System.OperationCanceledException]::new('cancel') }
            Show-ManageSharesMenu
            $script:ManageChoiceIndex | Should Be 2
            Assert-MockCalled Edit-ShareCli -Times 1 -Exactly -Scope It
        }
        It "lists command families in help" {
            $script:HelpOutput = ''
            Mock Clear-Host { }
            Mock Write-Host { $script:HelpOutput += [string]$Object + "`n" }
            Show-CliHelp -NoPause
            $script:HelpOutput | Should Match 'add, manage, status'
            $script:HelpOutput | Should Match 'connect-all, disconnect-all, reconnect-all'
            $script:HelpOutput | Should Match 'gui, help, docs, quit'
        }
        It "exits CLI mode cleanly when Escape cancels the main prompt" {
            Mock Write-ActionLog { }
            Mock Set-TerminalBlackBackground { }
            Mock Convert-LegacyConfig { }
            Mock Get-PreferenceValue { return $false }
            Mock Show-CLI-Menu { }
            Mock Write-Host { }
            Mock Read-CliPrompt { throw [System.OperationCanceledException]::new('cancel') }
            { Start-CliMode } | Should Not Throw
            Assert-MockCalled Show-CLI-Menu -Times 1 -Exactly -Scope It
        }
    }

    Context "CLI actions that go wrong" {
        BeforeEach {
            Mock Write-ActionLog { }
            Mock Set-TerminalBlackBackground { }
            Mock Convert-LegacyConfig { }
            Mock Get-PreferenceValue { return $false }
            Mock Show-CLI-Menu { }
            Mock Clear-Host { }
            Mock Write-Host { }
            # When the answers run out, the main prompt is cancelled as with Escape, which ends the CLI.
            Mock Read-CliPrompt {
                if ($script:CliAnswers.Count -eq 0) { throw [System.OperationCanceledException]::new('no more answers') }
                return $script:CliAnswers.Dequeue()
            }
            Mock Wait-CliKey { }
        }
        It "accepts warning as the WARN level in the log viewer" {
            $script:CliAnswers = [System.Collections.Generic.Queue[string]]::new([string[]]@('L', '2', '', 'warning', ''))
            Mock Get-LogEvents { }
            { Start-CliMode } | Should Not Throw
            Assert-MockCalled Get-LogEvents -Times 1 -Exactly -Scope It -ParameterFilter { $Level -eq 'WARN' }
        }
        It "shows all levels for an unknown level instead of ending the CLI" {
            $script:CliAnswers = [System.Collections.Generic.Queue[string]]::new([string[]]@('L', '2', '', 'loud', ''))
            Mock Get-LogEvents { }
            { Start-CliMode } | Should Not Throw
            Assert-MockCalled Get-LogEvents -Times 1 -Exactly -Scope It -ParameterFilter { [string]::IsNullOrEmpty($Level) }
        }
        It "returns to the menu when an action fails" {
            $script:CliAnswers = [System.Collections.Generic.Queue[string]]::new([string[]]@('H', 'H'))
            Mock Show-CliHelp { throw 'synthetic failure' }
            { Start-CliMode } | Should Not Throw
            Assert-MockCalled Show-CliHelp -Times 2 -Exactly -Scope It
            Assert-MockCalled Write-ActionLog -Scope It -ParameterFilter { $Level -eq 'ERROR' -and $Message -match 'synthetic failure' }
        }
        It "opens the documentation with docs" {
            $script:CliAnswers = [System.Collections.Generic.Queue[string]]::new([string[]]@('docs'))
            Mock Open-ShareManagerDocumentation { return $true }
            { Start-CliMode } | Should Not Throw
            Assert-MockCalled Open-ShareManagerDocumentation -Times 1 -Exactly -Scope It
        }
    }

    Context "CLI share editing" {
        BeforeEach {
            Mock Clear-Host { }
            Mock Write-Host { }
            Mock Get-RecentUsernames { return @() }
            Mock Get-ShareCategories { return @('General') }
            Mock Confirm-ShareCredential { return $true }
            Mock Update-ShareConfiguration { return $false }
            $script:EditShare = [PSCustomObject]@{ Id = 'one'; Name = 'One'; SharePath = '\\srv\one'; DriveLetter = 'X'; Username = 'user'; Description = ''; Enabled = $true; Category = 'General' }
        }
        It "keeps the current path when the new one is not a valid UNC path" {
            $script:CliAnswers = [System.Collections.Generic.Queue[string]]::new([string[]]@('', '\\onlyserver', '', '', '', '', ''))
            Mock Read-CliPrompt { return $script:CliAnswers.Dequeue() }
            Edit-ShareCli -Shares @($script:EditShare) -Direct
            Assert-MockCalled Update-ShareConfiguration -Times 1 -Exactly -Scope It -ParameterFilter { $SharePath -eq '\\srv\one' }
        }
        It "normalizes a new path written with forward slashes" {
            $script:CliAnswers = [System.Collections.Generic.Queue[string]]::new([string[]]@('', '//srv/new', '', '', '', '', ''))
            Mock Read-CliPrompt { return $script:CliAnswers.Dequeue() }
            Edit-ShareCli -Shares @($script:EditShare) -Direct
            Assert-MockCalled Update-ShareConfiguration -Times 1 -Exactly -Scope It -ParameterFilter { $SharePath -eq '\\srv\new' }
        }
        It "offers Disconnect only for a connected share" {
            $script:DetailOutput = ''
            Mock Write-Host { $script:DetailOutput += [string]$Object + "`n" }
            Mock Read-CliKey { return [PSCustomObject]@{ VirtualKeyCode = 68; Character = [char]'d' } }
            (Show-CliShareDetails -Share $script:EditShare -Connected $false) | Should Be $null
            $script:DetailOutput | Should Not Match '(?m)^ Disconnect$'
            (Show-CliShareDetails -Share $script:EditShare -Connected $true) | Should Be 'D'
        }
    }

    Context "Drive letters of disabled shares" {
        BeforeEach {
            $config = New-DefaultSharesConfig
            $config.SetupCompleted = $true
            $script:ActiveShare = New-ShareEntry -Name 'Active' -SharePath '\\srv\active' -DriveLetter 'P' -Username 'user'
            $script:ParkedShare = New-ShareEntry -Name 'Parked' -SharePath '\\srv\parked' -DriveLetter 'Q' -Username 'user' -Enabled $false
            $config.Shares = @($script:ActiveShare, $script:ParkedShare)
            Save-AllShares -Config $config | Out-Null
            Clear-ConfigCache
            Mock Write-Host { }
        }
        It "refuses to move a share to the letter of a disabled share" {
            Mock Show-GuiMessage { return 'OK' }
            (Update-ShareConfiguration -ShareId $script:ActiveShare.Id -Name 'Active' -SharePath '\\srv\active' -DriveLetter 'Q' -Username 'user' -Enabled $true) | Should Be $false
            (Get-ShareConfiguration -ShareId $script:ActiveShare.Id).DriveLetter | Should Be 'P'
        }
        It "reports the conflict in the share editor before saving" {
            $check = Test-GuiShareInput -Mode Edit -ShareId $script:ActiveShare.Id -Name 'Active' -Path '\\srv\active' -DriveLetter 'Q' -Username 'user'
            $check.Field | Should Be 'Drive'
            $check.Error | Should Match 'Parked'
        }
        It "lets a share keep its own letter" {
            $check = Test-GuiShareInput -Mode Edit -ShareId $script:ActiveShare.Id -Name 'Active renamed' -Path '\\srv\active' -DriveLetter 'P' -Username 'user'
            $check.Error | Should BeNullOrEmpty
        }
    }

    Context "Documentation link" {
        It "opens the documentation site" {
            Mock Write-ActionLog { }
            Mock Start-Process { }
            (Open-ShareManagerDocumentation) | Should Be $true
            Assert-MockCalled Start-Process -Times 1 -Exactly -Scope It -ParameterFilter { $FilePath -eq 'https://dantdmnl.github.io/Share_Manager/' }
        }
        It "reports when no browser can be started" {
            Mock Write-ActionLog { }
            Mock Start-Process { throw 'no browser' }
            (Open-ShareManagerDocumentation) | Should Be $false
        }
    }

    Context "Manage picker colour" {
        It "distinguishes focus, selection, and connection state" {
            $script:PickerColours = @()
            Mock Clear-Host { }
            Mock Get-ShareConfiguration { return [PSCustomObject]@{ Id = 'one'; Name = 'One'; Enabled = $true; DriveLetter = 'X'; SharePath = '\\srv\one' } }
            Mock Test-ShareConnection { return $true }
            Mock Read-CliKey { return [PSCustomObject]@{ VirtualKeyCode = 27; Character = [char]27 } }
            Mock Write-Host { $script:PickerColours += [PSCustomObject]@{ Text = [string]$Object; Colour = [string]$ForegroundColor } }
            (Show-CliInteractiveManageShares) | Should Be $true
            @($script:PickerColours | Where-Object { $_.Text -eq '  > ' -and $_.Colour -eq 'Cyan' }).Count | Should Be 1
            @($script:PickerColours | Where-Object { $_.Text -eq 'Connected' -and $_.Colour -eq 'Green' }).Count | Should Be 1
            @($script:PickerColours | Where-Object { $_.Text -eq '  Esc' -and $_.Colour -eq 'Yellow' }).Count | Should Be 1
        }
    }

    Context "CLI option colours" {
        It "uses the same key, label, and value colours across menus" {
            $script:OptionColours = @()
            Mock Write-Host { $script:OptionColours += [PSCustomObject]@{ Text = [string]$Object; Colour = [string]$ForegroundColor } }
            Write-CliMenuOption -Key '1.' -Label 'Setting: ' -Value 'True'
            @($script:OptionColours | Where-Object { $_.Text -eq '  1.' -and $_.Colour -eq 'Yellow' }).Count | Should Be 1
            @($script:OptionColours | Where-Object { $_.Text -eq ' Setting: ' -and $_.Colour -eq 'Gray' }).Count | Should Be 1
            @($script:OptionColours | Where-Object { $_.Text -eq 'True' -and $_.Colour -eq 'White' }).Count | Should Be 1
        }
    }

    Context "Credential diagnostics" {
        It "reports configured same-server username conflicts" {
            $config = [PSCustomObject]@{
                Shares = @(
                    (New-ShareEntry -Name 'One' -SharePath '\\srv\one' -DriveLetter 'O' -Username 'DOMAIN\one'),
                    (New-ShareEntry -Name 'Two' -SharePath '\\srv\two' -DriveLetter 'T' -Username 'DOMAIN\two')
                )
                Preferences = (New-TestPreferences)
            }
            (Save-AllShares -Config $config) | Should Be $true

            $diagnostics = @(Get-ShareCredentialDiagnostics)

            $diagnostics.Count | Should Be 1
            $diagnostics[0].Issue | Should Be 'MultipleConfiguredUsernames'
        }
    }

    Context "Import-ShareConfiguration merge behavior" {
        It "returns Updated and Skipped counts for duplicate merge entries" {
            $config = [PSCustomObject]@{
                Shares = @(
                    (New-ShareEntry -Name 'Docs' -SharePath '\\srv\docs' -DriveLetter 'Z' -Username 'DOMAIN\user')
                )
                Preferences = (New-TestPreferences)
            }
            (Save-AllShares -Config $config) | Should Be $true

            $importPath = Join-Path $baseFolder 'import_merge.json'
            $importData = [PSCustomObject]@{
                Shares = @(
                    [PSCustomObject]@{
                        Id = [Guid]::NewGuid().ToString()
                        Name = 'Docs Updated'
                        SharePath = '\\srv\docs'
                        DriveLetter = 'Y'
                        Username = 'DOMAIN\user2'
                        Description = 'Updated by merge'
                        Enabled = $true
                        Category = 'Work'
                        IsFavorite = $true
                    }
                )
                Preferences = (New-TestPreferences)
            }
            $importData | ConvertTo-Json -Depth 10 | Set-Content -Path $importPath -Encoding UTF8

            $result = Import-ShareConfiguration -ImportPath $importPath -Merge $true
            $result.Success | Should Be $true
            $result.Skipped | Should Be 1
            $result.Updated | Should Be 1
            $result.Added | Should Be 0
        }

        It "handles multiple existing matches without throwing" {
            $config = [PSCustomObject]@{
                Shares = @(
                    (New-ShareEntry -Name 'One' -SharePath '\\srv\one' -DriveLetter 'Z' -Username 'DOMAIN\user1'),
                    (New-ShareEntry -Name 'Two' -SharePath '\\srv\two' -DriveLetter 'Z' -Username 'DOMAIN\user2')
                )
                Preferences = (New-TestPreferences)
            }
            (Save-AllShares -Config $config) | Should Be $true

            $importPath = Join-Path $baseFolder 'import_multimatch.json'
            $importData = [PSCustomObject]@{
                Shares = @(
                    [PSCustomObject]@{
                        Id = [Guid]::NewGuid().ToString()
                        Name = 'Three'
                        SharePath = '\\srv\three'
                        DriveLetter = 'Z'
                        Username = 'DOMAIN\user3'
                        Description = 'Should update first match only'
                        Enabled = $true
                    }
                )
                Preferences = (New-TestPreferences)
            }
            $importData | ConvertTo-Json -Depth 10 | Set-Content -Path $importPath -Encoding UTF8

            { Import-ShareConfiguration -ImportPath $importPath -Merge $true | Out-Null } | Should Not Throw
            $result = Import-ShareConfiguration -ImportPath $importPath -Merge $true
            $result.Success | Should Be $true
            $result.Updated | Should Be 1
        }
    }
}
