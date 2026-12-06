#region Credential Form

function Confirm-ShareCredential {
    param([string]$Username, [switch]$Gui, [switch]$KeepExisting, [switch]$ReplaceExisting, [string]$ShareId, [switch]$ReturnToReview)
    $Username = $Username.Trim()
    if (-not $Username) { return $false }
    $existing = Get-CredentialForShare -Username $Username
    if ($existing -and $KeepExisting -and -not $ReplaceExisting) { return $true }
    $linked = @((Get-ShareConfiguration) | Where-Object { $_.Username -eq $Username -and (-not $ShareId -or $_.Id -ne $ShareId) } | ForEach-Object { $_.Name })
    $usage = if ($linked.Count) { "Used by: " + ($linked -join ', ') } else { 'No existing shares use this username.' }
    if ($existing -and $ReplaceExisting) {
        $question = "Replace the saved password for $Username ?`n`n$usage"
        if ($linked.Count -eq 0) {
            # The explicit change-password action is sufficient for an unshared credential.
        } elseif ($Gui) {
            if ((Show-GuiMessage -Message ($question) -Title ('Replace Shared Password') -Buttons 'YesNo' -Icon 'Warning') -ne 'Yes') { return $false }
        } else {
            Write-Host "  $usage" -ForegroundColor Yellow
            if ((Read-CliPrompt "  Replace the saved password for $Username for all linked shares? (Y/N) [N]") -ne 'Y') { return $false }
        }
    } elseif ($existing) {
        if ($Gui) {
            $answer = (Show-GuiMessage -Message ("A password is already saved for $Username. Use it for this share, or replace it for every share that uses $Username?`n`n$usage") -Title ('Saved password found') -Buttons 'YesNoCancel' -Icon 'Question' -YesText 'Use saved password' -NoText 'Replace password')
            if ($answer -eq 'Yes') { return $true }
            if ($answer -ne 'No') { return $false }
        } else {
            Write-Host "  $usage" -ForegroundColor Gray
            do { $answer = Read-CliPrompt "  Credential for $Username - reuse [R], replace for all linked shares [U], cancel [C] (default R)" } while ($answer -notmatch '^(|R|U|C)$')
            if ($answer -eq '' -or $answer -eq 'R') { return $true }
            if ($answer -eq 'C') { return $false }
        }
    } elseif ($linked.Count) {
        if ($Gui) {
            if ((Show-GuiMessage -Message ("Saving a password for $Username also affects these shares:`n$usage`n`nContinue?") -Title ('Shared Credential') -Buttons 'YesNo' -Icon 'Warning') -ne 'Yes') { return $false }
        } else {
            Write-Host "  $usage" -ForegroundColor Yellow
            if ((Read-CliPrompt '  Save a password for all these shares? (Y/N) [N]') -ne 'Y') { return $false }
        }
    }
    if ($Gui) {
        $credential = Show-CredentialForm -Username $Username -Message "Credential for $Username"
        if (-not $credential) { return $false }
        if ($credential.UserName -ne $Username) {
            [void](Show-GuiMessage -Message ('Change the username in the share dialog first, then save again.') -Title ('Username Changed') -Icon None)
            return $false
        }
    } else {
        $passwordPrompt = if ($existing) { '  New password (Enter keeps existing): ' } elseif ($ReturnToReview) { '  Password (Enter returns to review): ' } else { '  Password (empty cancels): ' }
        $password = Read-Password $passwordPrompt
        if (-not $password -or $password.Length -eq 0) {
            if ($existing) {
                Write-Host '  Password unchanged.' -ForegroundColor Gray
                return $true
            }
            return $false
        }
        $credential = New-Object System.Management.Automation.PSCredential($Username, $password)
    }
    return (Save-Credential -Credential $credential -PassThru)
}

function Get-RecentUsernames {
    <#
    .SYNOPSIS
        Gets list of recently used usernames from credential store
    #>
    $store = Import-CredentialStore
    if ($store -and $store.Entries) {
        return @($store.Entries | Select-Object -ExpandProperty Username | Sort-Object -Unique)
    }
    return @()
}

function Show-CredentialForm {
    param(
        [string]$Username = "",
        [string]$Message = "Enter credentials",
        [switch]$ShowUsernameDropdown
    )
    if ($script:GuiFlavor -eq 'Fluent') {
        return (Show-FluentCredentialPrompt -Username $Username -Message $Message -ShowUsernameDropdown:$ShowUsernameDropdown)
    }
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    $form = New-Object System.Windows.Forms.Form
    $form.Text = $Message
    $form.StartPosition = "CenterParent"
    $form.FormBorderStyle = "FixedDialog"
    $form.MaximizeBox = $false
    $form.MinimizeBox = $false
    $form.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $form.SuspendLayout()
    $layout = New-GuiDialogLayout -Form $form -MinimumWidth 320

    # Labels and fields in two columns; the fields take the remaining width.
    $fields = New-Object System.Windows.Forms.TableLayoutPanel
    $fields.ColumnCount = 2
    $fields.AutoSize = $true
    $fields.AutoSizeMode = [System.Windows.Forms.AutoSizeMode]::GrowAndShrink
    $fields.Dock = [System.Windows.Forms.DockStyle]::Fill
    [void]$fields.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::AutoSize)))
    [void]$fields.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 100)))

    $lblUser = New-Object System.Windows.Forms.Label
    $lblUser.Text = "Username:"
    $lblUser.AutoSize = $true
    $lblUser.Anchor = [System.Windows.Forms.AnchorStyles]::Left

    # Use ComboBox for smart username suggestions
    $txtUser = New-Object System.Windows.Forms.ComboBox
    $txtUser.Dock = [System.Windows.Forms.DockStyle]::Fill
    $txtUser.MinimumSize = New-Object System.Drawing.Size(220, 0)
    $txtUser.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDown
    $txtUser.AutoCompleteMode = [System.Windows.Forms.AutoCompleteMode]::SuggestAppend
    $txtUser.AutoCompleteSource = [System.Windows.Forms.AutoCompleteSource]::ListItems
    if ($ShowUsernameDropdown) {
        foreach ($user in @(Get-RecentUsernames)) { [void]$txtUser.Items.Add($user) }
    }
    if ($Username) { $txtUser.Text = $Username }

    $lblPass = New-Object System.Windows.Forms.Label
    $lblPass.Text = "Password:"
    $lblPass.AutoSize = $true
    $lblPass.Anchor = [System.Windows.Forms.AnchorStyles]::Left

    $txtPass = New-Object System.Windows.Forms.TextBox
    $txtPass.Dock = [System.Windows.Forms.DockStyle]::Fill
    $txtPass.UseSystemPasswordChar = $true

    $fields.Controls.Add($lblUser, 0, 0)
    $fields.Controls.Add($txtUser, 1, 0)
    $fields.Controls.Add($lblPass, 0, 1)
    $fields.Controls.Add($txtPass, 1, 1)
    $layout.Controls.Add($fields)

    $buttons = New-GuiFlowPanel -Direction RightToLeft
    $buttons.Dock = [System.Windows.Forms.DockStyle]::Fill
    $buttons.Margin = New-Object System.Windows.Forms.Padding(0, 12, 0, 0)
    $btnCancel = New-GuiDialogButton -Text 'Cancel'
    $btnCancel.Add_Click({ $form.Tag = $null; $form.Close() })
    $btnOK = New-GuiDialogButton -Text 'OK'
    $okHandler = {
        if ([string]::IsNullOrWhiteSpace($txtUser.Text) -or [string]::IsNullOrWhiteSpace($txtPass.Text)) {
            [void](Show-GuiMessage -Message ("Username and password cannot be blank.") -Title ($form.Text) -Buttons 'OK' -Icon 'Warning')
            return
        }
        $form.Tag = @($txtUser.Text, $txtPass.Text)
        $form.Close()
    }
    $btnOK.Add_Click($okHandler)
    $buttons.Controls.Add($btnCancel)
    $buttons.Controls.Add($btnOK)
    $layout.Controls.Add($buttons)
    $form.CancelButton = $btnCancel

    # Add Ctrl+A and Enter key support
    Add-CtrlASupport -TextBox $txtUser -NextControl $txtPass
    Add-CtrlASupport -TextBox $txtPass -NextControl $btnOK
    # Enter in the password box saves.
    $txtPass.Add_KeyDown({
        if ($_.KeyCode -eq 'Enter') {
            $btnOK.PerformClick()
        }
    })
    # Start in the password box when the username is known.
    if ($Username) { $form.Add_Shown({ $txtPass.Focus() }) }

    $form.ResumeLayout($true)
    Enable-GuiFormScaling -Form $form
    [void]$form.ShowDialog()
    $tag = $form.Tag
    $form.Dispose()
    if ($null -ne $tag) {
        $secure = ConvertTo-SecureString $tag[1] -AsPlainText -Force
        return New-Object System.Management.Automation.PSCredential($tag[0], $secure)
    }
    return $null
}

#endregion
