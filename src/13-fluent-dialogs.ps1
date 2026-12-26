#region Fluent Dialogs

# Windows 11 style versions of the share, credential, preference and backup dialogs. The
# WinForms dialog functions hand over to these while the Fluent interface is active.

function Get-FluentOwnerWindow {
    <# .SYNOPSIS
        Returns the window a new Fluent dialog should belong to: the active one, else the newest visible one.
    #>
    try {
        $app = [System.Windows.Application]::Current
        if ($app) {
            $visible = @($app.Windows | Where-Object { $_.IsVisible })
            $active = @($visible | Where-Object { $_.IsActive })
            if ($active.Count) { return $active[0] }
            if ($visible.Count) { return $visible[-1] }
        }
    } catch {
        Write-ActionLog -Message "Could not find a dialog owner: $_" -Level DEBUG -Category 'GUI'
    }
    if ($script:FluentMainWindow -and $script:FluentMainWindow.IsVisible) { return $script:FluentMainWindow }
    return $null
}

function Show-FluentWindowDialog {
    param([Parameter(Mandatory = $true)][System.Windows.Window]$Window)
    $owner = Get-FluentOwnerWindow
    if ($owner -and $owner -ne $Window) {
        $Window.Owner = $owner
        $Window.WindowStartupLocation = [System.Windows.WindowStartupLocation]::CenterOwner
    } else {
        $Window.WindowStartupLocation = [System.Windows.WindowStartupLocation]::CenterScreen
    }
    $Window.Add_Loaded({ param($loadedWindow) Set-FluentWindowFit -Window $loadedWindow; Set-FluentDisabledLook -Root $loadedWindow })
    return $Window.ShowDialog()
}

function New-FluentDialog {
    <# .SYNOPSIS
        Builds a dialog: heading, optional subtitle, an error bar, the body and a footer.
        Body and footer are XAML; elements with x:Name are found with FindName.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Title,
        [string]$Subtitle,
        [Parameter(Mandatory = $true)][string]$Body,
        [Parameter(Mandatory = $true)][string]$Footer,
        [int]$Width = 520,
        [int]$MaxHeight = 760
    )
    $xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Width="$Width" SizeToContent="Height" MaxHeight="$MaxHeight" ResizeMode="NoResize"
        ShowInTaskbar="False" ThemeMode="System" FontSize="14">
  <Window.Resources>
    <Style x:Key="Icon" TargetType="TextBlock">
      <Setter Property="FontFamily" Value="Segoe Fluent Icons, Segoe MDL2 Assets"/>
      <Setter Property="VerticalAlignment" Value="Center"/>
    </Style>
    <Style x:Key="Field" TargetType="StackPanel"><Setter Property="Margin" Value="0,0,0,16"/></Style>
    <Style x:Key="FieldLabel" TargetType="TextBlock"><Setter Property="Margin" Value="0,0,0,6"/></Style>
    <Style x:Key="Hint" TargetType="TextBlock">
      <Setter Property="FontSize" Value="12"/>
      <Setter Property="Margin" Value="0,4,0,0"/>
      <Setter Property="TextWrapping" Value="Wrap"/>
      <Setter Property="Foreground" Value="{DynamicResource TextFillColorSecondaryBrush}"/>
    </Style>
    <Style x:Key="FieldError" TargetType="TextBlock">
      <Setter Property="FontSize" Value="12"/>
      <Setter Property="Margin" Value="0,4,0,0"/>
      <Setter Property="TextWrapping" Value="Wrap"/>
      <Setter Property="Visibility" Value="Collapsed"/>
      <Setter Property="Foreground" Value="{DynamicResource SystemFillColorCriticalBrush}"/>
    </Style>
    <Style x:Key="Section" TargetType="TextBlock">
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Margin" Value="0,12,0,8"/>
    </Style>
    <Style x:Key="Card" TargetType="Border">
      <Setter Property="CornerRadius" Value="6"/>
      <Setter Property="Padding" Value="16,10"/>
      <Setter Property="Margin" Value="0,0,0,4"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Background" Value="{DynamicResource CardBackgroundFillColorDefaultBrush}"/>
      <Setter Property="BorderBrush" Value="{DynamicResource CardStrokeColorDefaultBrush}"/>
    </Style>
  </Window.Resources>
  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <ScrollViewer VerticalScrollBarVisibility="Auto">
      <StackPanel Margin="24,20,24,8">
        <TextBlock x:Name="Heading" FontSize="20" FontWeight="SemiBold" TextWrapping="Wrap"/>
        <TextBlock x:Name="Subtitle" Margin="0,4,0,0" TextWrapping="Wrap" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
        <Border x:Name="ErrorBar" Visibility="Collapsed" CornerRadius="4" Padding="12,8" Margin="0,12,0,0" BorderThickness="1"
                Background="{DynamicResource SystemFillColorCriticalBackgroundBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
          <StackPanel Orientation="Horizontal">
            <TextBlock Style="{StaticResource Icon}" Text="&#xEA39;" Margin="0,0,10,0" Foreground="{DynamicResource SystemFillColorCriticalBrush}"/>
            <TextBlock x:Name="ErrorText" TextWrapping="Wrap" MaxWidth="$($Width - 110)"/>
          </StackPanel>
        </Border>
        <StackPanel x:Name="Body" Margin="0,16,0,0">
$Body
        </StackPanel>
      </StackPanel>
    </ScrollViewer>
    <Border Grid.Row="1" Padding="24,16" BorderThickness="0,1,0,0"
            Background="{DynamicResource SolidBackgroundFillColorBaseBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
$Footer
    </Border>
  </Grid>
</Window>
"@
    $window = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $window.Title = $Title
    $window.FindName('Heading').Text = $Title
    $subtitleBlock = $window.FindName('Subtitle')
    if ($Subtitle) { $subtitleBlock.Text = $Subtitle } else { $subtitleBlock.Visibility = 'Collapsed' }
    return $window
}

function Set-FluentDialogError {
    <# .SYNOPSIS
        Shows (or clears, with no message) the error bar of a New-FluentDialog window.
    #>
    param([Parameter(Mandatory = $true)]$Window, [string]$Message, $Focus)
    $bar = $Window.FindName('ErrorBar')
    if ([string]::IsNullOrWhiteSpace($Message)) { $bar.Visibility = 'Collapsed'; return }
    $Window.FindName('ErrorText').Text = $Message
    $bar.Visibility = 'Visible'
    $bar.BringIntoView()
    if ($Focus) { [void]$Focus.Focus() }
}

function Set-FluentFieldError {
    <# .SYNOPSIS
        Marks a field as invalid: a red border and the message under it, in the TextBlock named after
        the field plus "Error" (NameBox -> NameBoxError). With no message it clears the mark.
    #>
    param([Parameter(Mandatory = $true)]$Window, [Parameter(Mandatory = $true)]$Field, [string]$Message)
    $label = $Window.FindName("$($Field.Name)Error")
    if ([string]::IsNullOrWhiteSpace($Message)) {
        $Field.ClearValue([System.Windows.Controls.Control]::BorderBrushProperty)
        if ($label) { $label.Visibility = 'Collapsed' }
        return
    }
    $Field.SetResourceReference([System.Windows.Controls.Control]::BorderBrushProperty, 'SystemFillColorCriticalBrush')
    if ($label) { $label.Text = $Message; $label.Visibility = 'Visible' }
}

function ConvertTo-XmlText {
    param([string]$Text)
    return [System.Security.SecurityElement]::Escape([string]$Text)
}

function Test-GuiShareInput {
    <# .SYNOPSIS
        Validates share fields for Add or Edit. Returns Error and Field when invalid, Cancelled when the
        user declined a path correction (already reported), otherwise the normalized Path.
    #>
    param(
        [ValidateSet('Add', 'Edit')][string]$Mode = 'Add',
        [string]$ShareId,
        [string]$Name,
        [string]$Path,
        [string]$DriveLetter,
        [string]$Username
    )
    $fail = { param($Message, $Field) [PSCustomObject]@{ Error = $Message; Field = $Field; Cancelled = $false; Path = $null } }
    if ([string]::IsNullOrWhiteSpace($Name)) { return (& $fail 'Enter a name for the share.' 'Name') }
    if ([string]::IsNullOrWhiteSpace($Path)) { return (& $fail 'Enter the network path, for example \\server\share.' 'Path') }
    $resolved = Resolve-GuiUncPathInput -Path $Path
    if ($null -eq $resolved) { return [PSCustomObject]@{ Error = $null; Field = 'Path'; Cancelled = $true; Path = $null } }
    if ($DriveLetter -notmatch '^[A-Za-z]$') { return (& $fail 'Choose a drive letter.' 'Drive') }
    $letter = $DriveLetter.ToUpperInvariant()
    if ([string]::IsNullOrWhiteSpace($Username)) { return (& $fail 'Enter the username for this share.' 'Username') }

    $shares = @((Import-AllShares).Shares)
    if ($Mode -eq 'Add') {
        if (Test-Path "${letter}:") {
            $psDrive = Get-PSDrive -Name $letter -ErrorAction SilentlyContinue
            if ($psDrive) {
                $driveType = if ($psDrive.Provider.Name -eq 'FileSystem' -and $psDrive.Root -match '^[A-Z]:\\$') { 'a local drive' } else { 'a mapped drive' }
                return (& $fail "Drive ${letter}: is already used by $driveType. Choose another letter." 'Drive')
            }
        }
        $conflict = @($shares | Where-Object { $_.DriveLetter -eq $letter })[0]
        if ($conflict) { return (& $fail "Drive ${letter}: is already assigned to '$($conflict.Name)'." 'Drive') }
        $pathConflict = @($shares | Where-Object { $_.SharePath -eq $resolved })[0]
        if ($pathConflict) { return (& $fail "This path is already set up as '$($pathConflict.Name)' (drive $($pathConflict.DriveLetter):)." 'Path') }
    } else {
        # A new letter must be free among all other shares, enabled or not, as Update-ShareConfiguration requires.
        $current = @($shares | Where-Object { $_.Id -eq $ShareId })[0]
        if (-not $current -or [string]$current.DriveLetter -ne $letter) {
            $conflict = @($shares | Where-Object { $_.Id -ne $ShareId -and $_.DriveLetter -eq $letter })[0]
            if ($conflict) { return (& $fail "Drive ${letter}: is already assigned to '$($conflict.Name)'." 'Drive') }
        }
    }
    return [PSCustomObject]@{ Error = $null; Field = $null; Cancelled = $false; Path = $resolved }
}

function Get-GuiDriveLetterChoices {
    <# .SYNOPSIS
        Lists drive letters D-Z with what uses them. Returns Letter, Label and InUse.
    #>
    param([string]$ShareId)
    $owners = @{}
    foreach ($share in @(Get-ShareConfiguration)) {
        if ($share.Id -ne $ShareId -and $share.DriveLetter) { $owners[[string]$share.DriveLetter] = [string]$share.Name }
    }
    $local = @{}
    try { foreach ($drive in [System.IO.DriveInfo]::GetDrives()) { $local[$drive.Name.Substring(0, 1).ToUpperInvariant()] = $drive.DriveType } } catch { $null = $_ }
    foreach ($code in 68..90) {
        $letter = [string][char]$code
        $note = if ($owners.ContainsKey($letter)) { $owners[$letter] } elseif ($local.ContainsKey($letter) -and $local[$letter] -ne 'Network') { 'in use' } else { $null }
        [PSCustomObject]@{
            Letter = $letter
            Label = if ($note) { "${letter}:   ($note)" } else { "${letter}:" }
            InUse = [bool]$note
        }
    }
}

function Complete-GuiShareAdd {
    <# .SYNOPSIS
        After adding a share: makes sure a credential exists and offers to connect, retrying on
        authentication errors. Mapping runs on the background runner.
    #>
    param([Parameter(Mandatory = $true)][string]$ShareId, [scriptblock]$OnStatus = { param($Message, $DurationMs) $null = $Message, $DurationMs })
    $share = Get-ShareConfiguration -ShareId $ShareId
    if (-not $share) { return }
    $username = [string]$share.Username
    $cred = $null
    try { $cred = Get-CredentialForShare -Username $username } catch { Write-ActionLog -Message "Error checking credentials: $_" -Level WARN -Category 'Credentials' }
    if (-not $cred) {
        $answer = Show-GuiMessage -Message "No password is saved for $username yet. Save one now? It is needed to connect." -Title 'Credentials needed' `
            -Buttons YesNo -Icon Question -YesText 'Enter password' -NoText 'Later'
        if ($answer -eq 'Yes') {
            $cred = Show-CredentialForm -Username $username -Message "Enter password for $username"
            if ($cred) { Save-Credential -Credential $cred }
        }
    }
    if (-not $cred) {
        [void](Show-GuiMessage -Message "Share '$($share.Name)' was added, but no password is saved. Add one before connecting." -Title 'Share added' -Icon Warning)
        return
    }
    if (-not $share.Enabled) { & $OnStatus "Share added: $($share.Name)" 3000; return }

    $answer = Show-GuiMessage -Message "Share '$($share.Name)' was added. Connect it to drive $($share.DriveLetter): now?" -Title 'Share added' `
        -Buttons YesNo -Icon Question -YesText 'Connect' -NoText 'Not now'
    if ($answer -ne 'Yes') { & $OnStatus "Share added: $($share.Name)" 3000; return }

    $maxAttempts = 3
    for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
        & $OnStatus "Connecting $($share.Name) to $($share.DriveLetter):..." 0
        $result = Connect-GuiNetworkShare -SharePath $share.SharePath -DriveLetter $share.DriveLetter -Credential $cred
        if ($result.Success) {
            $config = Get-CachedConfig -Force
            $shareObj = $config.Shares | Where-Object { $_.Id -eq $ShareId }
            if ($shareObj) {
                $shareObj.LastConnected = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
                Save-AllShares -Config $config | Out-Null
            }
            & $OnStatus "Connected: $($share.Name)" 3000
            return
        }
        if ($result.ErrorType -eq 'Authentication' -and $attempt -lt $maxAttempts) {
            $retry = Show-GuiMessage -Message "The server did not accept the password for $username. Try a different password?" -Title 'Sign-in failed' `
                -Buttons YesNo -Icon Warning -YesText 'Enter password' -NoText 'Cancel'
            if ($retry -ne 'Yes') { break }
            $cred = Show-CredentialForm -Username $username -Message "Enter password for $username (attempt $($attempt + 1) of $maxAttempts)"
            if (-not $cred) { break }
            Save-Credential -Credential $cred
            continue
        }
        [void](Show-GuiMessage -Message "Connection failed: $($result.ErrorMessage)" -Title 'Connection failed' -Icon Error)
        break
    }
    & $OnStatus "Not connected: $($share.Name)" 3000
}

function Show-FluentCredentialPrompt {
    <# .SYNOPSIS
        Asks for a username and password. Returns a PSCredential or $null. The password stays a SecureString.
    #>
    param([string]$Username = '', [string]$Message = 'Enter credentials', [switch]$ShowUsernameDropdown, [switch]$LockUsername)
    $body = @'
<StackPanel Style="{StaticResource Field}">
  <TextBlock Text="Username" Style="{StaticResource FieldLabel}"/>
  <ComboBox x:Name="UserBox" IsEditable="True"/>
</StackPanel>
<StackPanel Style="{StaticResource Field}">
  <TextBlock Text="Password" Style="{StaticResource FieldLabel}"/>
  <PasswordBox x:Name="PasswordBox"/>
  <TextBlock Text="Saved encrypted for your Windows account on this PC." Style="{StaticResource Hint}"/>
</StackPanel>
'@
    $footer = @'
<StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
  <Button x:Name="OkButton" Content="OK" Style="{StaticResource AccentButtonStyle}" IsDefault="True" MinWidth="96"/>
  <Button x:Name="CancelButton" Content="Cancel" IsCancel="True" MinWidth="96" Margin="8,0,0,0"/>
</StackPanel>
'@
    $window = New-FluentDialog -Title $Message -Body $body -Footer $footer -Width 440
    $userBox = $window.FindName('UserBox')
    $passwordBox = $window.FindName('PasswordBox')
    if ($ShowUsernameDropdown) { foreach ($user in @(Get-RecentUsernames)) { [void]$userBox.Items.Add([string]$user) } }
    $userBox.Text = $Username
    if ($LockUsername) { $userBox.IsEnabled = $false }
    $window.Tag = $null
    $window.FindName('OkButton').Add_Click({
        if ([string]::IsNullOrWhiteSpace($userBox.Text)) { Set-FluentDialogError -Window $window -Message 'Enter a username.' -Focus $userBox; return }
        if ($passwordBox.SecurePassword.Length -eq 0) { Set-FluentDialogError -Window $window -Message 'Enter the password.' -Focus $passwordBox; return }
        $secure = $passwordBox.SecurePassword.Copy()
        $secure.MakeReadOnly()
        $window.Tag = New-Object System.Management.Automation.PSCredential($userBox.Text.Trim(), $secure)
        $window.Close()
    })
    $window.Add_ContentRendered({ if ($Username -and -not $LockUsername) { [void]$passwordBox.Focus() } elseif ($LockUsername) { [void]$passwordBox.Focus() } else { [void]$userBox.Focus() } })
    [void](Show-FluentWindowDialog -Window $window)
    return $window.Tag
}

function Show-FluentShareEditor {
    <# .SYNOPSIS
        Add or edit a share. Returns Action (Added, Saved, Deleted) and ShareId, or $null when cancelled.
    #>
    param([string]$ShareId, [switch]$FromSetup)
    $editing = [bool]$ShareId
    $share = $null
    if ($editing) {
        $share = Get-ShareConfiguration -ShareId $ShareId
        if (-not $share) { [void](Show-GuiMessage -Message 'This share no longer exists.' -Title 'Share not found' -Icon Warning); return $null }
    }
    $body = @'
<StackPanel Style="{StaticResource Field}">
  <TextBlock Text="Name" Style="{StaticResource FieldLabel}"/>
  <TextBox x:Name="NameBox"/>
  <TextBlock x:Name="NameBoxError" Style="{StaticResource FieldError}"/>
  <TextBlock Text="A friendly name, such as Office files or Photos." Style="{StaticResource Hint}"/>
</StackPanel>
<StackPanel Style="{StaticResource Field}">
  <TextBlock Text="Network path" Style="{StaticResource FieldLabel}"/>
  <TextBox x:Name="PathBox"/>
  <TextBlock x:Name="PathBoxError" Style="{StaticResource FieldError}"/>
  <TextBlock Text="For example \\server\share or \\192.168.1.100\backup" Style="{StaticResource Hint}"/>
</StackPanel>
<Grid Margin="0,0,0,16">
  <Grid.ColumnDefinitions><ColumnDefinition Width="170"/><ColumnDefinition Width="16"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
  <StackPanel>
    <TextBlock Text="Drive letter" Style="{StaticResource FieldLabel}"/>
    <ComboBox x:Name="DriveBox" DisplayMemberPath="Label" MaxDropDownHeight="320"/>
    <TextBlock x:Name="DriveBoxError" Style="{StaticResource FieldError}"/>
  </StackPanel>
  <StackPanel Grid.Column="2">
    <TextBlock Text="Category" Style="{StaticResource FieldLabel}"/>
    <ComboBox x:Name="CategoryBox" IsEditable="True"/>
  </StackPanel>
</Grid>
<StackPanel Style="{StaticResource Field}">
  <TextBlock Text="Username" Style="{StaticResource FieldLabel}"/>
  <Grid>
    <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
    <ComboBox x:Name="UserBox" IsEditable="True"/>
    <Button x:Name="PasswordButton" Grid.Column="1" Content="Change password..." Margin="8,0,0,0" Visibility="Collapsed"/>
  </Grid>
  <TextBlock x:Name="UserBoxError" Style="{StaticResource FieldError}"/>
  <TextBlock Text="For example john, DOMAIN\john or john@example.com. Shares with the same username share one saved password." Style="{StaticResource Hint}"/>
</StackPanel>
<StackPanel Style="{StaticResource Field}">
  <TextBlock Text="Description (optional)" Style="{StaticResource FieldLabel}"/>
  <TextBox x:Name="DescriptionBox"/>
</StackPanel>
<CheckBox x:Name="EnabledBox" Content="Enabled"/>
<TextBlock Text="Disabled shares are skipped by Connect all and at sign-in." Style="{StaticResource Hint}" Margin="28,0,0,12"/>
'@
    $footer = @'
<Grid>
  <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
  <Button x:Name="DeleteButton" HorizontalAlignment="Left" Visibility="Collapsed">
    <StackPanel Orientation="Horizontal">
      <TextBlock Style="{StaticResource Icon}" Text="&#xE74D;" Margin="0,0,8,0" Foreground="{DynamicResource SystemFillColorCriticalBrush}"/>
      <TextBlock Text="Delete share"/>
    </StackPanel>
  </Button>
  <StackPanel Grid.Column="1" Orientation="Horizontal">
    <Button x:Name="SaveButton" Style="{StaticResource AccentButtonStyle}" IsDefault="True" MinWidth="110"/>
    <Button x:Name="CancelButton" Content="Cancel" IsCancel="True" MinWidth="96" Margin="8,0,0,0"/>
  </StackPanel>
</Grid>
'@
    $title = if ($editing) { "Edit $($share.Name)" } else { 'Add a network share' }
    $subtitle = if ($editing) { $null } else { 'Map a shared folder from a NAS or server to a drive letter.' }
    $window = New-FluentDialog -Title $title -Subtitle $subtitle -Body $body -Footer $footer -Width 560
    $f = @{}
    foreach ($name in 'NameBox', 'PathBox', 'DriveBox', 'CategoryBox', 'UserBox', 'PasswordButton', 'DescriptionBox', 'EnabledBox', 'DeleteButton', 'SaveButton') { $f[$name] = $window.FindName($name) }

    foreach ($category in @(Get-ShareCategories -IncludeSuggestions)) { [void]$f.CategoryBox.Items.Add([string]$category) }
    foreach ($user in @(Get-RecentUsernames)) { [void]$f.UserBox.Items.Add([string]$user) }
    $choices = @(Get-GuiDriveLetterChoices -ShareId $ShareId)
    foreach ($choice in $choices) { [void]$f.DriveBox.Items.Add($choice) }
    if ($editing) {
        $f.NameBox.Text = [string]$share.Name
        $f.PathBox.Text = [string]$share.SharePath
        $f.UserBox.Text = [string]$share.Username
        $f.DescriptionBox.Text = [string]$share.Description
        $f.CategoryBox.Text = if ($share.PSObject.Properties['Category'] -and $share.Category) { [string]$share.Category } else { 'General' }
        $f.EnabledBox.IsChecked = [bool]$share.Enabled
        $current = @($choices | Where-Object { $_.Letter -eq [string]$share.DriveLetter })[0]
        if (-not $current -and $share.DriveLetter) {
            $current = [PSCustomObject]@{ Letter = [string]$share.DriveLetter; Label = "$($share.DriveLetter):"; InUse = $false }
            [void]$f.DriveBox.Items.Insert(0, $current)
        }
        $f.DriveBox.SelectedItem = $current
        $f.SaveButton.Content = 'Save'
        $f.PasswordButton.Visibility = 'Visible'
        if (-not $FromSetup) { $f.DeleteButton.Visibility = 'Visible' }
    } else {
        $f.CategoryBox.Text = 'General'
        $f.EnabledBox.IsChecked = $true
        $f.DriveBox.SelectedItem = @($choices | Where-Object { -not $_.InUse } | Select-Object -Last 1)[0]
        $f.SaveButton.Content = 'Add share'
    }
    $window.Tag = $null

    $f.PasswordButton.Add_Click({
        if ([string]::IsNullOrWhiteSpace($f.UserBox.Text)) { Set-FluentDialogError -Window $window -Message 'Enter or choose a username first.' -Focus $f.UserBox; return }
        if (Confirm-ShareCredential -Username $f.UserBox.Text.Trim() -Gui -ReplaceExisting -ShareId $ShareId) {
            Set-FluentDialogError -Window $window -Message $null
            [void](Show-GuiMessage -Message 'Password saved. Other changes are saved when you choose Save.' -Title 'Password saved')
        }
    })
    $f.DeleteButton.Add_Click({
        $answer = Show-GuiMessage -Message "Delete '$($share.Name)'? The drive is not disconnected." -Title 'Delete share' -Buttons YesNo -Icon Warning -YesText 'Delete' -NoText 'Cancel' -DefaultButton Second
        if ($answer -ne 'Yes') { return }
        Remove-ShareConfiguration -ShareId $ShareId
        $window.Tag = [PSCustomObject]@{ Action = 'Deleted'; ShareId = $ShareId }
        $window.Close()
    })
    # A field's mark clears as soon as it is changed.
    $clearMark = [System.Windows.Controls.TextChangedEventHandler]{ param($source) Set-FluentFieldError -Window $window -Field $source }
    foreach ($box in $f.NameBox, $f.PathBox, $f.UserBox) { $box.AddHandler([System.Windows.Controls.Primitives.TextBoxBase]::TextChangedEvent, $clearMark) }
    $f.DriveBox.Add_SelectionChanged({ param($source) Set-FluentFieldError -Window $window -Field $source })
    $f.SaveButton.Add_Click({
        $drive = if ($f.DriveBox.SelectedItem) { [string]$f.DriveBox.SelectedItem.Letter } else { '' }
        Set-FluentDialogError -Window $window -Message $null
        # Mark every empty required field at once, then the first problem found by the full check.
        $marked = New-Object System.Collections.Generic.List[object]
        foreach ($required in @(
                @{ Box = $f.NameBox; Empty = [string]::IsNullOrWhiteSpace($f.NameBox.Text); Message = 'Enter a name for the share.' },
                @{ Box = $f.PathBox; Empty = [string]::IsNullOrWhiteSpace($f.PathBox.Text); Message = 'Enter the network path, for example \\server\share.' },
                @{ Box = $f.DriveBox; Empty = -not $drive; Message = 'Choose a drive letter.' },
                @{ Box = $f.UserBox; Empty = [string]::IsNullOrWhiteSpace($f.UserBox.Text); Message = 'Enter the username for this share.' })) {
            if ($required.Empty) { Set-FluentFieldError -Window $window -Field $required.Box -Message $required.Message; $marked.Add($required.Box) }
            else { Set-FluentFieldError -Window $window -Field $required.Box }
        }
        if ($marked.Count -eq 0) {
            $mode = if ($editing) { 'Edit' } else { 'Add' }
            $check = Test-GuiShareInput -Mode $mode -ShareId $ShareId -Name $f.NameBox.Text -Path $f.PathBox.Text -DriveLetter $drive -Username $f.UserBox.Text
            if ($check.Cancelled) { [void]$f.PathBox.Focus(); return }
            if ($check.Error) {
                $target = switch ($check.Field) { 'Name' { $f.NameBox } 'Path' { $f.PathBox } 'Drive' { $f.DriveBox } default { $f.UserBox } }
                Set-FluentFieldError -Window $window -Field $target -Message $check.Error
                $marked.Add($target)
            }
        }
        if ($marked.Count -gt 0) {
            $marked[0].BringIntoView()
            [void]$marked[0].Focus()
            return
        }
        $f.PathBox.Text = $check.Path
        $username = $f.UserBox.Text.Trim()
        $category = $f.CategoryBox.Text.Trim()
        $enabled = [bool]$f.EnabledBox.IsChecked
        if ($editing) {
            if (-not (Confirm-ShareCredential -Username $username -Gui -KeepExisting -ShareId $ShareId)) { return }
            $saved = Update-ShareConfiguration -ShareId $ShareId -Name $f.NameBox.Text.Trim() -SharePath $check.Path -DriveLetter $drive.ToUpperInvariant() `
                -Username $username -Description $f.DescriptionBox.Text -Enabled $enabled
            if (-not $saved) { return }
            if ($category) { [void](Set-ShareCategory -ShareId $ShareId -Category $category) }
            $window.Tag = [PSCustomObject]@{ Action = 'Saved'; ShareId = $ShareId }
        } else {
            if (-not (Confirm-ShareCredential -Username $username -Gui)) { return }
            $added = Add-ShareConfiguration -Name $f.NameBox.Text.Trim() -SharePath $check.Path -DriveLetter $drive.ToUpperInvariant() `
                -Username $username -Description $f.DescriptionBox.Text -Enabled $enabled
            if (-not $added) { return }
            if ($category) { [void](Set-ShareCategory -ShareId $added.Id -Category $category) }
            $window.Tag = [PSCustomObject]@{ Action = 'Added'; ShareId = [string]$added.Id }
        }
        $window.Close()
    })
    $window.Add_ContentRendered({ [void]$f.NameBox.Focus(); $f.NameBox.SelectAll() })
    [void](Show-FluentWindowDialog -Window $window)
    return $window.Tag
}

function Show-FluentPreferencesForm {
    <# .SYNOPSIS
        Fluent version of Show-PreferencesForm. Returns the preference object, or $null when cancelled.
    #>
    param([PSCustomObject]$CurrentPrefs, [bool]$IsInitial)
    $read = { param($Name, $Default) if ($CurrentPrefs -and $CurrentPrefs.PSObject.Properties[$Name] -and $null -ne $CurrentPrefs.$Name) { $CurrentPrefs.$Name } else { $Default } }
    $prefs = [PSCustomObject]@{
        UnmapOldMapping = [bool](& $read 'UnmapOldMapping' $false)
        PreferredMode = [string](& $read 'PreferredMode' 'Prompt')
        PersistentMapping = [bool](& $read 'PersistentMapping' $false)
        KeepConnected = [bool](& $read 'KeepConnected' $false)
        Theme = [string](& $read 'Theme' 'Classic')
        FluentStyle = [bool](& $read 'FluentStyle' $true)
        SyncShareNameToDriveLabel = [bool](& $read 'SyncShareNameToDriveLabel' $true)
        UncProbeTimeoutSeconds = [int](& $read 'UncProbeTimeoutSeconds' 3)
        NetUseTimeoutSeconds = [int](& $read 'NetUseTimeoutSeconds' 15)
    }
    $card = {
        param($Title, $Description, $Control)
        @"
<Border Style="{StaticResource Card}">
  <Grid>
    <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
    <StackPanel Margin="0,0,16,0" VerticalAlignment="Center">
      <TextBlock Text="$(ConvertTo-XmlText $Title)"/>
      <TextBlock Text="$(ConvertTo-XmlText $Description)" Style="{StaticResource Hint}" Margin="0,2,0,0"/>
    </StackPanel>
    <ContentControl Grid.Column="1" VerticalAlignment="Center">$Control</ContentControl>
  </Grid>
</Border>
"@
    }
    $body = '<TextBlock Text="Connections" Style="{StaticResource Section}" Margin="0,0,0,8"/>' +
        (& $card 'Reconnect at sign-in' 'Map drives persistently so Windows reconnects them when you sign in.' '<CheckBox x:Name="PersistBox" MinWidth="0"/>') +
        (& $card 'Reconnect dropped drives' 'While Share Manager is open, reconnect drives that drop, for example after sleep or a VPN change. Drives you disconnect here stay disconnected.' '<CheckBox x:Name="KeepBox" MinWidth="0"/>') +
        (& $card 'Replace an existing mapping' 'If the drive letter is already mapped, disconnect it before connecting.' '<CheckBox x:Name="UnmapBox" MinWidth="0"/>') +
        (& $card 'Show share names in Explorer' 'Label mapped drives with the share name.' '<CheckBox x:Name="SyncBox" MinWidth="0"/>') +
        (& $card 'Reachability check' 'Seconds to wait when checking whether a server responds (1-30).' '<TextBox x:Name="ProbeBox" Width="72" TextAlignment="Right"/>') +
        (& $card 'Connection timeout' 'Seconds to wait for Windows to map a drive (5-120).' '<TextBox x:Name="NetUseBox" Width="72" TextAlignment="Right"/>') +
        '<TextBlock Text="Startup" Style="{StaticResource Section}"/>' +
        (& $card 'Start Share Manager in' 'Used when Share Manager starts without a mode.' '<ComboBox x:Name="ModeBox" Width="170"><ComboBoxItem Content="Ask each time" Tag="Prompt"/><ComboBoxItem Content="Window (GUI)" Tag="GUI"/><ComboBoxItem Content="Terminal (CLI)" Tag="CLI"/></ComboBox>')
    if (-not $IsInitial) {
        $body += '<TextBlock Text="Appearance" Style="{StaticResource Section}"/>' +
            (& $card 'Theme' 'Changes apply after a restart.' '<ComboBox x:Name="ThemeBox" Width="170"><ComboBoxItem Content="Modern" Tag="Modern"/><ComboBoxItem Content="Classic" Tag="Classic"/></ComboBox>') +
            (& $card 'Windows 11 style' 'Modern uses this design when PowerShell 7.5 or later is available. Turn it off to keep Modern in the standard Windows style.' '<CheckBox x:Name="FluentBox" MinWidth="0"/>') +
            '<TextBlock x:Name="HostText" Style="{StaticResource Hint}" Margin="2,4,0,0"/>' +
            '<Button x:Name="PwshButton" HorizontalAlignment="Left" Margin="0,8,0,0" Visibility="Collapsed"/>'
    }
    $body += @"
<TextBlock Text="Shortcut" Style="{StaticResource Section}"/>
<Border Style="{StaticResource Card}">
  <Grid>
    <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
    <StackPanel Margin="0,0,16,0" VerticalAlignment="Center">
      <TextBlock Text="Desktop shortcut"/>
      <TextBlock x:Name="ShortcutText" Style="{StaticResource Hint}" TextWrapping="Wrap" Margin="0,2,0,0"/>
    </StackPanel>
    <Button x:Name="ShortcutButton" Grid.Column="1" VerticalAlignment="Center" MinWidth="96"/>
  </Grid>
</Border>
"@
    $footer = @'
<StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
  <Button x:Name="SaveButton" Content="Save" Style="{StaticResource AccentButtonStyle}" IsDefault="True" MinWidth="96"/>
  <Button x:Name="CancelButton" Content="Cancel" IsCancel="True" MinWidth="96" Margin="8,0,0,0"/>
</StackPanel>
'@
    $window = New-FluentDialog -Title 'Preferences' -Body $body -Footer $footer -Width 600 -MaxHeight 860
    $c = @{}
    foreach ($name in 'PersistBox', 'UnmapBox', 'SyncBox', 'KeepBox', 'ProbeBox', 'NetUseBox', 'ModeBox', 'ThemeBox', 'FluentBox', 'HostText', 'PwshButton', 'CancelButton', 'ShortcutText', 'ShortcutButton') { $c[$name] = $window.FindName($name) }
    $showShortcutState = {
        $view = Get-DesktopShortcutView -Status (Get-DesktopShortcutStatus)
        $c.ShortcutText.Text = $view.Text
        $c.ShortcutButton.Content = $view.ButtonText
        $c.ShortcutButton.Tag = $view.Action
    }
    & $showShortcutState
    $c.ShortcutButton.Add_Click({
        $message = Invoke-DesktopShortcutAction -Action ([string]$c.ShortcutButton.Tag)
        & $showShortcutState
        if ($message -match 'could not') { Set-FluentDialogError -Window $window -Message $message }
        else { $c.ShortcutText.Text = "$message $($c.ShortcutText.Text)" }
    })
    $c.PersistBox.IsChecked = $prefs.PersistentMapping
    $c.UnmapBox.IsChecked = $prefs.UnmapOldMapping
    $c.SyncBox.IsChecked = $prefs.SyncShareNameToDriveLabel
    $c.KeepBox.IsChecked = $prefs.KeepConnected
    $c.ProbeBox.Text = [string]$prefs.UncProbeTimeoutSeconds
    $c.NetUseBox.Text = [string]$prefs.NetUseTimeoutSeconds
    $c.ModeBox.SelectedItem = @($c.ModeBox.Items | Where-Object { $_.Tag -eq $prefs.PreferredMode })[0]
    if (-not $c.ModeBox.SelectedItem) { $c.ModeBox.SelectedIndex = 0 }
    if ($IsInitial) { $c.CancelButton.Visibility = 'Collapsed' }
    if ($c.ThemeBox) {
        $c.ThemeBox.SelectedIndex = if ($prefs.Theme -eq 'Modern') { 0 } else { 1 }
        $c.FluentBox.IsChecked = $prefs.FluentStyle
        # The Windows 11 style is part of Modern; with Classic the whole row is unavailable.
        $showFluentRow = {
            $c.FluentBox.IsEnabled = [string]$c.ThemeBox.SelectedItem.Tag -eq 'Modern'
            $c.FluentBox.Parent.Parent.Children[0].Opacity = if ($c.FluentBox.IsEnabled) { 1.0 } else { $script:FLUENT_DISABLED_OPACITY }
        }
        & $showFluentRow
        $c.ThemeBox.Add_SelectionChanged({ & $showFluentRow; & $showFluentChoice })
        $c.FluentBox.Add_Click({ & $showFluentChoice })
        $requirement = Get-FluentRequirement
        $pwsh = $null
        if ($script:GuiFlavor -eq 'Fluent') {
            $c.HostText.Text = "Running the Windows 11 interface on PowerShell $($PSVersionTable.PSVersion.Major).$($PSVersionTable.PSVersion.Minor)."
        } else {
            $pwsh = Get-PowerShell7Installation
            if ($pwsh -and $pwsh.Version -ge $requirement.PowerShell) {
                $c.HostText.Text = "Modern opens the Windows 11 interface (PowerShell $($pwsh.Version))."
            } else {
                $c.HostText.Text = if ($pwsh) { "The Windows 11 interface needs PowerShell 7.5 or later (found $($pwsh.Version))." } else { 'The Windows 11 interface needs PowerShell 7.5 or later.' }
                $c.PwshButton.Content = if ($pwsh) { 'Update PowerShell 7...' } else { 'Install PowerShell 7...' }
                $c.PwshButton.Tag = if ($pwsh) { 'Upgrade' } else { 'Install' }
                $c.PwshButton.Visibility = 'Visible'
            }
        }
        $hostState = @{ Text = $c.HostText.Text; ShowButton = ($c.PwshButton.Visibility -eq 'Visible') }
        $showFluentChoice = {
            $on = [bool]$c.FluentBox.IsChecked -or [string]$c.ThemeBox.SelectedItem.Tag -ne 'Modern'
            $c.HostText.Text = if ($on) { $hostState.Text } else { 'Modern uses the standard Windows style.' }
            $c.PwshButton.Visibility = if ($on -and $hostState.ShowButton) { 'Visible' } else { 'Collapsed' }
        }
        & $showFluentChoice
        $c.PwshButton.Add_Click({
            if (Invoke-PowerShell7Setup -Upgrade:($c.PwshButton.Tag -eq 'Upgrade')) {
                $script:PowerShell7InstalledThisSession = $true
                $hostState.Text = 'PowerShell 7 is ready. Save, then restart to use it.'
                $hostState.ShowButton = $false
                $c.FluentBox.IsChecked = $true
                $c.ThemeBox.SelectedIndex = 0
                & $showFluentChoice
            }
        })
    }
    $window.Tag = $null
    $window.FindName('SaveButton').Add_Click({
        $probe = 0; $netUse = 0
        if (-not [int]::TryParse($c.ProbeBox.Text.Trim(), [ref]$probe) -or $probe -lt 1 -or $probe -gt 30) {
            Set-FluentDialogError -Window $window -Message 'Reachability check: enter a whole number of seconds from 1 to 30.' -Focus $c.ProbeBox; return
        }
        if (-not [int]::TryParse($c.NetUseBox.Text.Trim(), [ref]$netUse) -or $netUse -lt 5 -or $netUse -gt 120) {
            Set-FluentDialogError -Window $window -Message 'Connection timeout: enter a whole number of seconds from 5 to 120.' -Focus $c.NetUseBox; return
        }
        $prefs.PersistentMapping = [bool]$c.PersistBox.IsChecked
        $prefs.UnmapOldMapping = [bool]$c.UnmapBox.IsChecked
        $prefs.SyncShareNameToDriveLabel = [bool]$c.SyncBox.IsChecked
        $prefs.KeepConnected = [bool]$c.KeepBox.IsChecked
        $prefs.UncProbeTimeoutSeconds = $probe
        $prefs.NetUseTimeoutSeconds = $netUse
        $prefs.PreferredMode = [string]$c.ModeBox.SelectedItem.Tag
        if ($c.ThemeBox) { $prefs.Theme = [string]$c.ThemeBox.SelectedItem.Tag; $prefs.FluentStyle = [bool]$c.FluentBox.IsChecked }
        $window.Tag = $prefs
        $window.Close()
    })
    [void](Show-FluentWindowDialog -Window $window)
    return $window.Tag
}

function New-FluentOptionButtonXaml {
    <# .SYNOPSIS
        XAML for a large button with an icon, a title and a description. Glyph is an XML character reference.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Glyph,
        [Parameter(Mandatory = $true)][string]$Title,
        [Parameter(Mandatory = $true)][string]$Description,
        [string]$Margin = '0,0,0,8'
    )
    return @"
<Button x:Name="$Name" HorizontalAlignment="Stretch" HorizontalContentAlignment="Stretch" VerticalContentAlignment="Top" Padding="16,12" Margin="$Margin">
  <Grid>
    <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
    <TextBlock Style="{StaticResource Icon}" Text="$Glyph" FontSize="20" Margin="0,0,16,0" VerticalAlignment="Top"/>
    <StackPanel Grid.Column="1">
      <TextBlock Text="$(ConvertTo-XmlText $Title)" FontWeight="SemiBold"/>
      <TextBlock Text="$(ConvertTo-XmlText $Description)" Style="{StaticResource Hint}" Margin="0,2,0,0"/>
    </StackPanel>
  </Grid>
</Button>
"@
}

function Show-FluentBackupDialog {
    <# .SYNOPSIS
        Export, merge or replace the share configuration. Returns $true when shares changed.
    #>
    $option = { param($Name, $Glyph, $Title, $Description) New-FluentOptionButtonXaml -Name $Name -Glyph $Glyph -Title $Title -Description $Description }
    $body = (& $option 'ExportButton' '&#xEDE1;' 'Export configuration' 'Save all shares and preferences to a file. Passwords are not included.') +
        (& $option 'MergeButton' '&#xE8B5;' 'Import and merge' 'Add shares from a backup file and update shares that already exist.') +
        (& $option 'ReplaceButton' '&#xE895;' 'Import and replace' 'Replace all current shares with the ones in a backup file.')
    $footer = '<Button x:Name="CloseButton" Content="Close" IsCancel="True" IsDefault="True" MinWidth="96" HorizontalAlignment="Right"/>'
    $window = New-FluentDialog -Title 'Backup and restore' -Subtitle 'Backups contain shares and preferences. Restored shares need their passwords again.' -Body $body -Footer $footer -Width 540
    $window.Tag = $false
    $pickFile = {
        param([switch]$Save)
        $dialog = if ($Save) { New-Object Microsoft.Win32.SaveFileDialog } else { New-Object Microsoft.Win32.OpenFileDialog }
        $dialog.Filter = 'JSON files (*.json)|*.json|All files (*.*)|*.*'
        if ($Save) { $dialog.DefaultExt = 'json'; $dialog.FileName = "ShareManager_Backup_$(Get-Date -Format 'yyyyMMdd_HHmmss').json" }
        if ($dialog.ShowDialog($window)) { return $dialog.FileName }
        return $null
    }
    $import = {
        param([bool]$Merge)
        $path = & $pickFile
        if (-not $path) { return }
        $result = Import-ShareConfiguration -ImportPath $path -Merge $Merge
        if (-not $result.Success) { return }
        Clear-ConfigCache
        $window.Tag = $true
        $message = if ($Merge) {
            $text = "Added $($result.Added) share(s)."
            if ($result.Skipped -gt 0) { $text += " Updated $($result.Skipped) existing share(s)." }
            $text
        } else { "Imported $($result.Added) share(s)." }
        [void](Show-GuiMessage -Message $message -Title $(if ($Merge) { 'Import complete' } else { 'Configuration replaced' }))
        $window.Close()
    }
    $window.FindName('ExportButton').Add_Click({
        $path = & $pickFile -Save
        if ($path -and (Export-ShareConfiguration -ExportPath $path)) {
            [void](Show-GuiMessage -Message "Configuration saved to:`n$path" -Title 'Export complete')
        }
    })
    $window.FindName('MergeButton').Add_Click({ & $import $true })
    $window.FindName('ReplaceButton').Add_Click({
        $answer = Show-GuiMessage -Message 'All current shares will be removed and replaced with the shares in the backup file.' -Title 'Replace all shares?' `
            -Buttons YesNo -Icon Warning -YesText 'Choose file...' -NoText 'Cancel' -DefaultButton Second
        if ($answer -eq 'Yes') { & $import $false }
    })
    [void](Show-FluentWindowDialog -Window $window)
    return [bool]$window.Tag
}

function Show-FluentFirstRunChoice {
    <# .SYNOPSIS
        Fluent version of the first-setup window. Returns Action (Add, Restore, Edit, Remove,
        Preferences, Finish or Cancel) and, for Edit and Remove, ShareId.
    #>
    param([PSCustomObject]$Preferences, [string]$PreferredShareId)
    $shares = @(Get-ShareConfiguration)
    $mode = if ($Preferences) { [string]$Preferences.PreferredMode } else { 'GUI' }
    $modeText = switch ($mode) { 'CLI' { 'Opens in the terminal (CLI)' } 'Prompt' { 'Asks for GUI or CLI at start' } default { 'Opens in a window (GUI)' } }
    $themeText = if ($Preferences -and $Preferences.Theme -eq 'Classic') { 'Classic theme' } else { 'Modern theme' }

    $body = '<UniformGrid Columns="2">' +
        (New-FluentOptionButtonXaml -Name 'AddButton' -Glyph '&#xE710;' -Title 'Add a share' -Description 'Map a network folder to a drive letter.' -Margin '0,0,4,0') +
        (New-FluentOptionButtonXaml -Name 'RestoreButton' -Glyph '&#xE777;' -Title 'Restore a backup' -Description 'Import shares from a Share Manager backup.' -Margin '4,0,0,0') +
        '</UniformGrid>' + @'
<Grid Margin="0,20,0,8">
  <TextBlock Text="Your shares" FontWeight="SemiBold"/>
  <TextBlock x:Name="CountText" HorizontalAlignment="Right" FontSize="12" VerticalAlignment="Center" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
</Grid>
'@
    if ($shares.Count -gt 0) {
        $body += @'
<Border Style="{StaticResource Card}" Padding="4">
  <ListView x:Name="ShareList" SelectionMode="Single" BorderThickness="0" Background="Transparent" MaxHeight="190">
    <ListView.View>
      <GridView>
        <GridViewColumn Header="Name" Width="170" DisplayMemberBinding="{Binding Name}"/>
        <GridViewColumn Header="Drive" Width="70" DisplayMemberBinding="{Binding Drive}"/>
        <GridViewColumn Header="Network path" Width="240" DisplayMemberBinding="{Binding Path}"/>
      </GridView>
    </ListView.View>
  </ListView>
</Border>
<StackPanel Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,8,0,0">
  <Button x:Name="EditButton" MinWidth="96">
    <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE70F;" Margin="0,0,8,0"/><TextBlock Text="Edit..."/></StackPanel>
  </Button>
  <Button x:Name="RemoveButton" MinWidth="96" Margin="8,0,0,0">
    <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE74D;" Margin="0,0,8,0"/><TextBlock Text="Remove"/></StackPanel>
  </Button>
</StackPanel>
'@
    } else {
        $body += @'
<Border Style="{StaticResource Card}" Padding="16,14">
  <StackPanel Orientation="Horizontal">
    <TextBlock Style="{StaticResource Icon}" Text="&#xE8B7;" FontSize="18" Margin="0,0,12,0" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
    <TextBlock Text="No shares yet. You can finish setup now and add them later." TextWrapping="Wrap" VerticalAlignment="Center" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
  </StackPanel>
</Border>
'@
    }
    $body += @'
<TextBlock Text="Preferences" Style="{StaticResource Section}" Margin="0,20,0,8"/>
<Border Style="{StaticResource Card}">
  <Grid>
    <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
    <StackPanel Margin="0,0,16,0" VerticalAlignment="Center">
      <TextBlock x:Name="ModeText"/>
      <TextBlock x:Name="ThemeText" Style="{StaticResource Hint}" Margin="0,2,0,0"/>
    </StackPanel>
    <Button x:Name="PrefButton" Grid.Column="1" Content="Change..." MinWidth="96" VerticalAlignment="Center"/>
  </Grid>
</Border>
'@
    $footer = @'
<StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
  <Button x:Name="FinishButton" Content="Finish setup" Style="{StaticResource AccentButtonStyle}" MinWidth="120"/>
  <Button x:Name="CancelButton" Content="Cancel" IsCancel="True" MinWidth="96" Margin="8,0,0,0"/>
</StackPanel>
'@
    $window = New-FluentDialog -Title 'Set up Share Manager' -Subtitle 'Add the network shares you use, or restore them from a backup. You can change everything later.' `
        -Body $body -Footer $footer -Width 580 -MaxHeight 820
    # First setup has no main window yet: keep it reachable from the taskbar.
    $window.ShowInTaskbar = $true
    $window.Title = "Share Manager v$version - First setup"
    $c = @{}
    foreach ($name in 'AddButton', 'RestoreButton', 'CountText', 'ShareList', 'EditButton', 'RemoveButton', 'ModeText', 'ThemeText', 'PrefButton', 'FinishButton') { $c[$name] = $window.FindName($name) }
    $c.CountText.Text = "$($shares.Count) configured"
    $c.ModeText.Text = $modeText
    $c.ThemeText.Text = $themeText
    # With nothing added yet, Enter adds a share; afterwards it finishes setup.
    if ($shares.Count -gt 0) { $c.FinishButton.IsDefault = $true } else { $c.AddButton.IsDefault = $true }

    $choose = { param([string]$Action, [string]$ShareId) $window.Tag = [PSCustomObject]@{ Action = $Action; ShareId = $ShareId }; $window.Close() }
    $c.AddButton.Add_Click({ & $choose 'Add' })
    $c.RestoreButton.Add_Click({ & $choose 'Restore' })
    $c.PrefButton.Add_Click({ & $choose 'Preferences' })
    $c.FinishButton.Add_Click({ & $choose 'Finish' })
    if ($c.ShareList) {
        $rows = @($shares | ForEach-Object { [PSCustomObject]@{ Id = [string]$_.Id; Name = [string]$_.Name; Drive = "$($_.DriveLetter):"; Path = [string]$_.SharePath } })
        $c.ShareList.ItemsSource = $rows
        $preferred = @($rows | Where-Object { $_.Id -eq $PreferredShareId })[0]
        $c.ShareList.SelectedItem = if ($preferred) { $preferred } else { $rows[-1] }
        $updateButtons = { $has = $null -ne $c.ShareList.SelectedItem; $c.EditButton.IsEnabled = $has; $c.RemoveButton.IsEnabled = $has }
        & $updateButtons
        $c.ShareList.Add_SelectionChanged({ & $updateButtons })
        $c.ShareList.Add_MouseDoubleClick({ if ($c.ShareList.SelectedItem) { & $choose 'Edit' $c.ShareList.SelectedItem.Id } })
        $c.EditButton.Add_Click({ if ($c.ShareList.SelectedItem) { & $choose 'Edit' $c.ShareList.SelectedItem.Id } })
        $c.RemoveButton.Add_Click({ if ($c.ShareList.SelectedItem) { & $choose 'Remove' $c.ShareList.SelectedItem.Id } })
    }
    $window.Add_Closing({
        param($closingWindow, $e)
        $null = $closingWindow
        if ((-not $window.Tag -or $window.Tag.Action -eq 'Cancel') -and $shares.Count -gt 0) {
            $answer = Show-GuiMessage -Message 'Shares you added are saved. Setup will resume the next time you open Share Manager.' -Title 'Close setup?' `
                -Buttons YesNo -Icon Question -YesText 'Close setup' -NoText 'Keep going'
            if ($answer -ne 'Yes') { $e.Cancel = $true; return }
        }
        if (-not $window.Tag) { $window.Tag = [PSCustomObject]@{ Action = 'Cancel'; ShareId = $null } }
    })
    $window.Add_ContentRendered({
        # The first window after the startup window: take the front, then close that one.
        $window.Activate() | Out-Null
        [void](Set-GuiForeground -Handle (New-Object System.Windows.Interop.WindowInteropHelper($window)).Handle)
        Complete-StartupSplash
    })
    [void](Show-FluentWindowDialog -Window $window)
    return $window.Tag
}


function Show-FluentCredentialCenter {
    <# .SYNOPSIS
        Manage saved credentials and credential backups.
    #>
    param([ValidateSet('Credentials', 'Backup')][string]$StartPage = 'Credentials')
    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Credential Center" Width="820" Height="580" MinWidth="420" MinHeight="460"
        ShowInTaskbar="False" ThemeMode="System" FontSize="14">
  <Window.Resources>
    <Style x:Key="Icon" TargetType="TextBlock">
      <Setter Property="FontFamily" Value="Segoe Fluent Icons, Segoe MDL2 Assets"/>
      <Setter Property="VerticalAlignment" Value="Center"/>
    </Style>
    <Style x:Key="Hint" TargetType="TextBlock">
      <Setter Property="FontSize" Value="12"/>
      <Setter Property="TextWrapping" Value="Wrap"/>
      <Setter Property="Foreground" Value="{DynamicResource TextFillColorSecondaryBrush}"/>
    </Style>
  </Window.Resources>
  <Grid Margin="24,20,24,16">
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <StackPanel>
      <TextBlock Text="Credential Center" FontSize="20" FontWeight="SemiBold"/>
      <TextBlock Text="Passwords are encrypted with Windows DPAPI for your account on this PC. Shares with the same username use one saved password."
                 Style="{StaticResource Hint}" FontSize="14" Margin="0,4,0,12"/>
    </StackPanel>
    <TabControl x:Name="Tabs" Grid.Row="1">
      <TabItem x:Name="CredentialsTab" Header="Saved credentials">
        <Grid Margin="0,12,0,0">
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
          <Grid x:Name="ToolbarGrid" Margin="0,0,0,8">
            <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
            <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
            <StackPanel x:Name="ToolbarButtons" Orientation="Horizontal">
              <Button x:Name="AddButton" Style="{StaticResource AccentButtonStyle}" Margin="0,0,8,0">
                <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE710;" Margin="0,0,8,0"/><TextBlock Text="Add"/></StackPanel>
              </Button>
              <Button x:Name="UpdateButton" Margin="0,0,8,0">
                <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8AC;" Margin="0,0,8,0"/><TextBlock Text="Change password"/></StackPanel>
              </Button>
              <Button x:Name="RemoveButton" Margin="0,0,8,0">
                <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE74D;" Margin="0,0,8,0"/><TextBlock Text="Remove"/></StackPanel>
              </Button>
              <Button x:Name="UnusedButton" ToolTip="Remove credentials that no share uses">
                <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE894;" Margin="0,0,8,0"/><TextBlock Text="Remove unused"/></StackPanel>
              </Button>
            </StackPanel>
            <Grid x:Name="SearchGrid" Grid.Column="1" Width="220" Margin="16,0,0,0">
              <TextBox x:Name="SearchBox" Padding="34,6,10,6" VerticalContentAlignment="Center" ToolTip="Search usernames"/>
              <TextBlock Style="{StaticResource Icon}" Text="&#xE721;" Margin="12,0,0,0" HorizontalAlignment="Left" IsHitTestVisible="False" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
              <TextBlock x:Name="SearchHint" Text="Search usernames" Margin="36,0,0,0" VerticalAlignment="Center" IsHitTestVisible="False" Foreground="{DynamicResource TextFillColorTertiaryBrush}"/>
            </Grid>
          </Grid>
          <Border Grid.Row="1" CornerRadius="8" BorderThickness="1"
                  Background="{DynamicResource CardBackgroundFillColorDefaultBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
            <Grid>
              <ListView x:Name="CredentialList" SelectionMode="Single" BorderThickness="0" Background="Transparent" Margin="4">
                <ListView.ContextMenu>
                  <ContextMenu>
                    <MenuItem x:Name="CtxUpdate" Header="Change password..."/>
                    <MenuItem x:Name="CtxRemove" Header="Remove"/>
                  </ContextMenu>
                </ListView.ContextMenu>
                <ListView.View>
                  <GridView>
                    <GridViewColumn Header="Username" Width="240">
                      <GridViewColumn.CellTemplate><DataTemplate><TextBlock Text="{Binding Username}" FontWeight="SemiBold" Opacity="{Binding RowOpacity}"/></DataTemplate></GridViewColumn.CellTemplate>
                    </GridViewColumn>
                    <GridViewColumn Header="Used by" Width="330">
                      <GridViewColumn.CellTemplate><DataTemplate><TextBlock Text="{Binding UsedBy}" TextTrimming="CharacterEllipsis" Opacity="{Binding RowOpacity}" ToolTip="{Binding UsedBy}"/></DataTemplate></GridViewColumn.CellTemplate>
                    </GridViewColumn>
                    <GridViewColumn Header="Encryption" Width="110">
                      <GridViewColumn.CellTemplate><DataTemplate><TextBlock Text="{Binding Encryption}" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/></DataTemplate></GridViewColumn.CellTemplate>
                    </GridViewColumn>
                  </GridView>
                </ListView.View>
              </ListView>
              <TextBlock x:Name="EmptyText" HorizontalAlignment="Center" VerticalAlignment="Center" Visibility="Collapsed"
                         Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
            </Grid>
          </Border>
          <TextBlock x:Name="DetailText" Grid.Row="2" Style="{StaticResource Hint}" FontSize="13" Margin="2,8,0,0"/>
        </Grid>
      </TabItem>
      <TabItem x:Name="BackupTab" Header="Backup">
        <StackPanel Margin="0,12,0,0">
          <TextBlock Text="Credential backups stay encrypted and can only be restored by this Windows account on this PC."
                     Style="{StaticResource Hint}" FontSize="14" Margin="0,0,0,12"/>
          <Button x:Name="ExportButton" HorizontalAlignment="Stretch" HorizontalContentAlignment="Stretch" Padding="16,12" Margin="0,0,0,8">
            <Grid>
              <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
              <TextBlock Style="{StaticResource Icon}" Text="&#xEDE1;" FontSize="20" Margin="0,0,16,0"/>
              <StackPanel Grid.Column="1"><TextBlock Text="Export credentials" FontWeight="SemiBold"/><TextBlock Text="Save a copy of the encrypted credential store." Style="{StaticResource Hint}"/></StackPanel>
            </Grid>
          </Button>
          <Button x:Name="MergeButton" HorizontalAlignment="Stretch" HorizontalContentAlignment="Stretch" Padding="16,12" Margin="0,0,0,8">
            <Grid>
              <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
              <TextBlock Style="{StaticResource Icon}" Text="&#xE8B5;" FontSize="20" Margin="0,0,16,0"/>
              <StackPanel Grid.Column="1"><TextBlock Text="Import and merge" FontWeight="SemiBold"/><TextBlock Text="Add usernames from a backup and keep the ones you have." Style="{StaticResource Hint}"/></StackPanel>
            </Grid>
          </Button>
          <Button x:Name="ReplaceButton" HorizontalAlignment="Stretch" HorizontalContentAlignment="Stretch" Padding="16,12" Margin="0,0,0,8">
            <Grid>
              <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
              <TextBlock Style="{StaticResource Icon}" Text="&#xE895;" FontSize="20" Margin="0,0,16,0"/>
              <StackPanel Grid.Column="1"><TextBlock Text="Import and replace" FontWeight="SemiBold"/><TextBlock Text="Replace every saved credential with the ones in a backup." Style="{StaticResource Hint}"/></StackPanel>
            </Grid>
          </Button>
          <Button x:Name="FolderButton" HorizontalAlignment="Left" Margin="0,8,0,0">
            <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE838;" Margin="0,0,8,0"/><TextBlock Text="Open data folder"/></StackPanel>
          </Button>
        </StackPanel>
      </TabItem>
    </TabControl>
    <Grid Grid.Row="2" Margin="0,16,0,0">
      <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
      <TextBlock x:Name="SummaryText" Style="{StaticResource Hint}" VerticalAlignment="Center"/>
      <Button x:Name="CloseButton" Grid.Column="1" Content="Close" IsCancel="True" MinWidth="96"/>
    </Grid>
  </Grid>
</Window>
'@
    $window = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $c = @{}
    foreach ($name in 'Tabs', 'BackupTab', 'SearchHint', 'AddButton', 'UpdateButton', 'RemoveButton', 'UnusedButton', 'SearchBox', 'CredentialList', 'CtxUpdate', 'CtxRemove',
            'EmptyText', 'DetailText', 'ExportButton', 'MergeButton', 'ReplaceButton', 'FolderButton', 'SummaryText', 'CloseButton') {
        $c[$name] = $window.FindName($name)
    }

    # Narrow windows (portrait screens): the search box moves below the buttons, the buttons drop
    # their labels when even they do not fit, and the columns share the width that is there.
    $toolbar = @{ Grid = $window.FindName('ToolbarGrid'); Buttons = $window.FindName('ToolbarButtons'); Search = $window.FindName('SearchGrid'); Width = 0 }
    foreach ($button in $toolbar.Buttons.Children) { if (-not $button.ToolTip) { $button.ToolTip = $button.Content.Children[1].Text } }
    $toolbar.Grid.Add_SizeChanged({
        if ($toolbar.Width -le 0) {
            $toolbar.Buttons.Measure((New-Object System.Windows.Size([double]::PositiveInfinity, [double]::PositiveInfinity)))
            $toolbar.Width = $toolbar.Buttons.DesiredSize.Width
        }
        $available = $toolbar.Grid.ActualWidth
        if ($available -lt $toolbar.Width + 236) {
            [System.Windows.Controls.Grid]::SetRow($toolbar.Search, 1); [System.Windows.Controls.Grid]::SetColumn($toolbar.Search, 0)
            [System.Windows.Controls.Grid]::SetColumnSpan($toolbar.Search, 2)
            $toolbar.Search.Width = [double]::NaN; $toolbar.Search.Margin = '0,8,0,0'
        } else {
            [System.Windows.Controls.Grid]::SetRow($toolbar.Search, 0); [System.Windows.Controls.Grid]::SetColumn($toolbar.Search, 1)
            [System.Windows.Controls.Grid]::SetColumnSpan($toolbar.Search, 1)
            $toolbar.Search.Width = 220; $toolbar.Search.Margin = '16,0,0,0'
        }
        $compact = $available -lt $toolbar.Width
        foreach ($button in $toolbar.Buttons.Children) {
            $button.Content.Children[1].Visibility = if ($compact) { 'Collapsed' } else { 'Visible' }
            $button.Content.Children[0].Margin = if ($compact) { '0' } else { '0,0,8,0' }
        }
    })
    $c.CredentialList.Add_SizeChanged({
        $columns = $c.CredentialList.View.Columns
        $available = [Math]::Max(0, $c.CredentialList.ActualWidth - 32)
        $encryption = if ($available -ge 520) { 110 } else { 0 }
        $user = [Math]::Max(120, [Math]::Min(240, ($available - $encryption) * 0.4))
        $columns[0].Width = $user
        $columns[1].Width = [Math]::Max(80, $available - $encryption - $user)
        $columns[2].Width = $encryption
    })

    function Get-FluentCredentialRows {
        $usage = @{}
        foreach ($share in @(Get-ShareConfiguration)) {
            if (-not $share -or [string]::IsNullOrWhiteSpace([string]$share.Username)) { continue }
            $key = ([string]$share.Username).ToLowerInvariant()
            if (-not $usage.ContainsKey($key)) { $usage[$key] = New-Object System.Collections.Generic.List[string] }
            $usage[$key].Add("$($share.Name) ($($share.DriveLetter):)")
        }
        $store = Import-CredentialStore
        $rows = foreach ($entry in @($store.Entries | Where-Object { $_ -and -not [string]::IsNullOrWhiteSpace([string]$_.Username) })) {
            $username = [string]$entry.Username
            $users = $usage[$username.ToLowerInvariant()]
            [PSCustomObject]@{
                Username = $username
                Encryption = if ($entry.PSObject.Properties['EncryptionType'] -and $entry.EncryptionType) { [string]$entry.EncryptionType } else { 'DPAPI' }
                ShareCount = if ($users) { $users.Count } else { 0 }
                UsedBy = if ($users) { ($users | Sort-Object) -join ', ' } else { 'Not used by any share' }
                RowOpacity = if ($users) { 1.0 } else { 0.6 }
            }
        }
        return @($rows | Sort-Object Username)
    }

    function Update-FluentCredentialList {
        param([string]$Select)
        $all = @(Get-FluentCredentialRows)
        $needle = $c.SearchBox.Text.Trim()
        $visible = @(if ($needle) { $all | Where-Object { $_.Username.IndexOf($needle, [StringComparison]::OrdinalIgnoreCase) -ge 0 } } else { $all })
        $previous = if ($Select) { $Select } elseif ($c.CredentialList.SelectedItem) { $c.CredentialList.SelectedItem.Username } else { $null }
        $c.CredentialList.ItemsSource = $visible
        if ($previous) { $c.CredentialList.SelectedItem = @($visible | Where-Object { $_.Username -eq $previous })[0] }
        $c.EmptyText.Text = if ($all.Count -eq 0) { 'No saved credentials yet.' } else { 'No usernames match the search.' }
        $c.EmptyText.Visibility = if ($visible.Count -eq 0) { 'Visible' } else { 'Collapsed' }
        $unused = @($all | Where-Object { $_.ShareCount -eq 0 }).Count
        $c.SummaryText.Text = "$($all.Count) saved credential(s)" + $(if ($unused) { ", $unused unused" } else { '' })
        $c.UnusedButton.IsEnabled = ($unused -gt 0)
        $c.ExportButton.IsEnabled = ($all.Count -gt 0)
        Update-FluentCredentialSelection
    }

    function Update-FluentCredentialSelection {
        $row = $c.CredentialList.SelectedItem
        foreach ($control in @($c.UpdateButton, $c.RemoveButton, $c.CtxUpdate, $c.CtxRemove)) { $control.IsEnabled = [bool]$row }
        $c.DetailText.Text = if (-not $row) { 'Select a credential to see which shares use it.' }
            elseif ($row.ShareCount -eq 0) { "$($row.Username) is not used by any share." }
            else { "$($row.Username) is used by $($row.ShareCount) share(s): $($row.UsedBy)" }
    }

    function Invoke-FluentCredentialCapture {
        param([string]$Username)
        $editing = [bool]$Username
        $message = if ($editing) { "Change password for $Username" } else { 'Add a credential' }
        $cred = Show-FluentCredentialPrompt -Username $Username -Message $message -ShowUsernameDropdown:(-not $editing) -LockUsername:$editing
        if (-not $cred) { return }
        if (Save-Credential -Credential $cred -PassThru) {
            Update-FluentCredentialList -Select $cred.UserName
            $c.SummaryText.Text = "Saved the password for $($cred.UserName)."
        }
    }

    function Invoke-FluentCredentialRemove {
        $row = $c.CredentialList.SelectedItem
        if (-not $row) { return }
        $note = if ($row.ShareCount -gt 0) { "`n`nStill used by: $($row.UsedBy). Those shares will ask for a password next time." } else { '' }
        $answer = Show-GuiMessage -Message "Remove the saved password for $($row.Username)?$note" -Title 'Remove credential' -Buttons YesNo -Icon Warning -YesText 'Remove' -NoText 'Cancel' -DefaultButton Second
        if ($answer -ne 'Yes') { return }
        [void](Remove-Credential -Username $row.Username)
        Update-FluentCredentialList
        $c.SummaryText.Text = "Removed the credential for $($row.Username)."
    }

    function Invoke-FluentCredentialImport {
        param([bool]$Merge)
        $dialog = New-Object Microsoft.Win32.OpenFileDialog
        $dialog.Title = 'Select a credentials backup'
        $dialog.Filter = 'JSON files (*.json)|*.json|All files (*.*)|*.*'
        $dialog.InitialDirectory = $baseFolder
        if (-not $dialog.ShowDialog($window)) { return }
        if (-not $Merge) {
            $answer = Show-GuiMessage -Message 'Every saved credential will be replaced with the ones in this backup. This cannot be undone.' -Title 'Replace all credentials?' `
                -Buttons YesNo -Icon Warning -YesText 'Replace' -NoText 'Cancel' -DefaultButton Second
            if ($answer -ne 'Yes') { return }
        }
        Import-Credentials -ImportPath $dialog.FileName -Merge:$Merge
        Update-FluentCredentialList
    }

    $c.AddButton.Add_Click({ Invoke-FluentCredentialCapture })
    $c.UpdateButton.Add_Click({ if ($c.CredentialList.SelectedItem) { Invoke-FluentCredentialCapture -Username $c.CredentialList.SelectedItem.Username } })
    $c.CtxUpdate.Add_Click({ if ($c.CredentialList.SelectedItem) { Invoke-FluentCredentialCapture -Username $c.CredentialList.SelectedItem.Username } })
    $c.RemoveButton.Add_Click({ Invoke-FluentCredentialRemove })
    $c.CtxRemove.Add_Click({ Invoke-FluentCredentialRemove })
    $c.CredentialList.Add_MouseDoubleClick({ if ($c.CredentialList.SelectedItem) { Invoke-FluentCredentialCapture -Username $c.CredentialList.SelectedItem.Username } })
    $c.CredentialList.Add_SelectionChanged({ Update-FluentCredentialSelection })
    $c.CredentialList.Add_KeyDown({
        param($eventSender, $e)
        $null = $eventSender
        if ($e.Key -eq [System.Windows.Input.Key]::Delete) { Invoke-FluentCredentialRemove; $e.Handled = $true }
    })
    $c.SearchBox.Add_TextChanged({
        $c.SearchHint.Visibility = if ($c.SearchBox.Text.Length -gt 0) { 'Collapsed' } else { 'Visible' }
        Update-FluentCredentialList
    })
    $c.UnusedButton.Add_Click({
        $unused = @(Get-FluentCredentialRows | Where-Object { $_.ShareCount -eq 0 } | ForEach-Object { $_.Username })
        if ($unused.Count -eq 0) { return }
        $answer = Show-GuiMessage -Message ("Remove $($unused.Count) credential(s) that no share uses?`n`n" + ($unused -join ', ')) -Title 'Remove unused credentials' `
            -Buttons YesNo -Icon Question -YesText 'Remove' -NoText 'Cancel'
        if ($answer -ne 'Yes') { return }
        foreach ($username in $unused) { [void](Remove-Credential -Username $username) }
        Update-FluentCredentialList
        $c.SummaryText.Text = "Removed $($unused.Count) unused credential(s)."
    })
    $c.ExportButton.Add_Click({
        $dialog = New-Object Microsoft.Win32.SaveFileDialog
        $dialog.Filter = 'JSON files (*.json)|*.json'
        $dialog.DefaultExt = 'json'
        $dialog.InitialDirectory = $baseFolder
        $dialog.FileName = "creds_backup_$((Get-Date).ToString('yyyy-MM-dd_HHmmss')).json"
        if ($dialog.ShowDialog($window)) { Export-Credentials -ExportPath $dialog.FileName }
    })
    $c.MergeButton.Add_Click({ Invoke-FluentCredentialImport -Merge $true })
    $c.ReplaceButton.Add_Click({ Invoke-FluentCredentialImport -Merge $false })
    $c.FolderButton.Add_Click({ Invoke-LogFileOpen -Target folder })
    $c.CloseButton.Add_Click({ $window.Close() })
    if ($StartPage -eq 'Backup') { $c.Tabs.SelectedItem = $c.BackupTab }
    Update-FluentCredentialList
    [void](Show-FluentWindowDialog -Window $window)
}

function Show-FluentProgress {
    <# .SYNOPSIS
        Shows a small progress window until the async result completes.
    #>
    param([string]$Title, [string]$Message, [Parameter(Mandatory = $true)][System.IAsyncResult]$AsyncResult)
    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        Width="420" SizeToContent="Height" ResizeMode="NoResize"
        ShowInTaskbar="False" ThemeMode="System" FontSize="14">
  <StackPanel Margin="24,20,24,24">
    <TextBlock Name="MessageText" TextWrapping="Wrap" Margin="0,0,0,16"/>
    <ProgressBar IsIndeterminate="True"/>
  </StackPanel>
</Window>
'@
    $window = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $window.Title = $Title
    $window.FindName('MessageText').Text = $Message
    $poll = New-Object System.Windows.Threading.DispatcherTimer
    $poll.Interval = [TimeSpan]::FromMilliseconds(100)
    $poll.Add_Tick({ if ($AsyncResult.IsCompleted) { $poll.Stop(); $window.Close() } })
    $window.Add_ContentRendered({ $poll.Start() })
    $window.Add_Closing({ param($eventSender, $e) $null = $eventSender; if (-not $AsyncResult.IsCompleted) { $e.Cancel = $true } })
    [void](Show-FluentWindowDialog -Window $window)
    $poll.Stop()
}

#endregion
