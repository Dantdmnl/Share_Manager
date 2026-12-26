#region Fluent Interface (WPF, PowerShell 7.5+)

# Windows 11 styling comes from WPF ThemeMode: Mica, accent color, rounded controls and
# automatic light/dark mode. XAML uses XML character references so this file stays ASCII.

function ConvertTo-GuiShareRow {
    <# .SYNOPSIS
        Builds the display row for one share. Pure function.
    #>
    param([Parameter(Mandatory = $true)]$Share, [Nullable[bool]]$IsConnected)
    $enabled = if ($Share.PSObject.Properties['Enabled']) { [bool]$Share.Enabled } else { $true }
    $category = if ($Share.PSObject.Properties['Category'] -and -not [string]::IsNullOrWhiteSpace($Share.Category)) { [string]$Share.Category } else { 'General' }
    $isFavorite = if ($Share.PSObject.Properties['IsFavorite']) { [bool]$Share.IsFavorite } else { $false }
    $description = if ($Share.PSObject.Properties['Description']) { [string]$Share.Description } else { '' }
    $lastConnected = if ($Share.PSObject.Properties['LastConnected'] -and $Share.LastConnected) { [string]$Share.LastConnected } else { 'Never' }
    $connectionCount = if ($Share.PSObject.Properties['ConnectionCount']) { [int]$Share.ConnectionCount } else { 0 }
    if (-not $enabled) {
        $state = 'Disabled'
        $statusText = if ($IsConnected) { 'Disabled, connected' } else { 'Disabled' }
    } elseif ($null -eq $IsConnected) {
        $state = 'Checking'; $statusText = 'Checking...'
    } elseif ($IsConnected) {
        $state = 'Connected'; $statusText = 'Connected'
    } else {
        $state = 'Disconnected'; $statusText = 'Not connected'
    }
    $tip = "Last connected: $lastConnected`nConnections: $connectionCount"
    if ($description) { $tip = "$description`n$tip" }
    return [PSCustomObject]@{
        Id = [string]$Share.Id
        Name = [string]$Share.Name
        Drive = "$($Share.DriveLetter):"
        DriveLetter = [string]$Share.DriveLetter
        Category = $category
        Path = [string]$Share.SharePath
        Description = $description
        State = $state
        StatusText = $statusText
        IsConnected = [bool]$IsConnected
        Enabled = $enabled
        IsFavorite = $isFavorite
        RowOpacity = if ($enabled) { 1.0 } else { 0.55 }
        ToolTip = $tip
    }
}

function Select-GuiShareRows {
    <# .SYNOPSIS
        Applies the category, favorites and search filters to share rows. Pure function.
    #>
    param([object[]]$Rows, [string]$Category, [bool]$FavoritesOnly, [string]$SearchText)
    $result = @($Rows | Where-Object { $_ })
    if ($Category) { $result = @($result | Where-Object { $_.Category -eq $Category }) }
    if ($FavoritesOnly) { $result = @($result | Where-Object { $_.IsFavorite }) }
    if (-not [string]::IsNullOrWhiteSpace($SearchText)) {
        $needle = $SearchText.Trim()
        $result = @($result | Where-Object {
            $_.Name.IndexOf($needle, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
            $_.Path.IndexOf($needle, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
            $_.Drive.IndexOf($needle, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
            $_.Description.IndexOf($needle, [StringComparison]::OrdinalIgnoreCase) -ge 0
        })
    }
    return $result
}

function Get-SortedGuiShareRows {
    <# .SYNOPSIS
        Sorts share rows by a column. Status orders connected, not connected, disabled. Pure function.
    #>
    param([object[]]$Rows, [string]$Column = 'Name', [bool]$Descending)
    $rank = @{ Connected = 0; Checking = 1; Disconnected = 1; Disabled = 2 }
    $primary = switch ($Column) {
        'State' { @{ Expression = { $rank[$_.State] }; Descending = $Descending } }
        'Drive' { @{ Expression = { $_.DriveLetter }; Descending = $Descending } }
        'Category' { @{ Expression = { $_.Category }; Descending = $Descending } }
        'Path' { @{ Expression = { $_.Path }; Descending = $Descending } }
        default { @{ Expression = { $_.Name }; Descending = $Descending } }
    }
    return @($Rows | Where-Object { $_ } | Sort-Object -Property $primary, @{ Expression = { $_.Name }; Descending = $false })
}

function Get-FluentMessageButtonSpec {
    <# .SYNOPSIS
        Lists the buttons of a Fluent message: Result (returned value) and Text (label). Pure function.
    #>
    param([string]$Buttons = 'OK', [string]$YesText, [string]$NoText)
    $yes = [PSCustomObject]@{ Result = 'Yes'; Text = $(if ($YesText) { $YesText } else { 'Yes' }) }
    $no = [PSCustomObject]@{ Result = 'No'; Text = $(if ($NoText) { $NoText } else { 'No' }) }
    switch ($Buttons) {
        'YesNo' { $yes; $no }
        'YesNoCancel' { $yes; $no; [PSCustomObject]@{ Result = 'Cancel'; Text = 'Cancel' } }
        'OKCancel' { [PSCustomObject]@{ Result = 'OK'; Text = $(if ($YesText) { $YesText } else { 'OK' }) }; [PSCustomObject]@{ Result = 'Cancel'; Text = 'Cancel' } }
        default { [PSCustomObject]@{ Result = 'OK'; Text = 'OK' } }
    }
}

function Show-FluentMessage {
    <# .SYNOPSIS
        Windows 11 style message dialog. Returns OK, Yes, No or Cancel.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [string]$Title = 'Share Manager',
        [ValidateSet('OK', 'OKCancel', 'YesNo', 'YesNoCancel')][string]$Buttons = 'OK',
        [ValidateSet('None', 'Information', 'Warning', 'Error', 'Question')][string]$Icon = 'Information',
        [ValidateSet('First', 'Second')][string]$DefaultButton = 'First',
        [string]$YesText,
        [string]$NoText
    )
    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Share Manager" Width="460" SizeToContent="Height" ResizeMode="NoResize"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <Grid Margin="24,20,24,24">
      <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
      <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
      <TextBlock x:Name="Glyph" FontFamily="Segoe Fluent Icons, Segoe MDL2 Assets" FontSize="24" Margin="0,4,16,0" VerticalAlignment="Top"/>
      <TextBlock x:Name="Heading" Grid.Column="1" FontSize="20" FontWeight="SemiBold" TextWrapping="Wrap"/>
      <ScrollViewer Grid.Row="1" Grid.Column="1" MaxHeight="360" Margin="0,10,0,0" VerticalScrollBarVisibility="Auto">
        <TextBlock x:Name="Body" TextWrapping="Wrap"/>
      </ScrollViewer>
    </Grid>
    <Border Grid.Row="1" Padding="24,20" BorderThickness="0,1,0,0"
            Background="{DynamicResource SolidBackgroundFillColorBaseBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
      <StackPanel x:Name="ButtonPanel" Orientation="Horizontal" HorizontalAlignment="Right"/>
    </Border>
  </Grid>
</Window>
'@
    $dialog = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $dialog.FindName('Heading').Text = $Title
    $dialog.FindName('Body').Text = $Message
    $glyph = $dialog.FindName('Glyph')
    $iconMap = @{
        Information = @([char]0xE946, 'AccentFillColorDefaultBrush')
        Question = @([char]0xE9CE, 'AccentFillColorDefaultBrush')
        Warning = @([char]0xE7BA, 'SystemFillColorCautionBrush')
        Error = @([char]0xEA39, 'SystemFillColorCriticalBrush')
    }
    if ($iconMap.ContainsKey($Icon)) {
        $glyph.Text = [string]$iconMap[$Icon][0]
        $glyph.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, $iconMap[$Icon][1])
    } else {
        $glyph.Visibility = [System.Windows.Visibility]::Collapsed
    }

    $specs = @(Get-FluentMessageButtonSpec -Buttons $Buttons -YesText $YesText -NoText $NoText)
    $defaultIndex = if ($DefaultButton -eq 'Second' -and $specs.Count -gt 1) { 1 } else { 0 }
    $cancelResult = switch ($Buttons) { 'YesNo' { 'No' } 'OK' { 'OK' } default { 'Cancel' } }
    $dialog.Tag = $cancelResult
    $panel = $dialog.FindName('ButtonPanel')
    for ($i = 0; $i -lt $specs.Count; $i++) {
        $button = New-Object System.Windows.Controls.Button
        $button.Content = $specs[$i].Text
        $button.Tag = $specs[$i].Result
        $button.MinWidth = 96
        $button.Margin = [System.Windows.Thickness]::new($(if ($i -gt 0) { 8 } else { 0 }), 0, 0, 0)
        if ($i -eq $defaultIndex) {
            $button.IsDefault = $true
            $button.SetResourceReference([System.Windows.FrameworkElement]::StyleProperty, 'AccentButtonStyle')
        }
        if ($specs[$i].Result -eq $cancelResult) { $button.IsCancel = $true }
        $button.Add_Click({ param($eventSender) $dialog.Tag = [string]$eventSender.Tag; $dialog.Close() })
        [void]$panel.Children.Add($button)
    }

    [void](Show-FluentWindowDialog -Window $dialog)
    return [string]$dialog.Tag
}

function Show-FluentShortcuts {
    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Keyboard shortcuts" Width="520" SizeToContent="Height" ResizeMode="NoResize"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <Grid Margin="24,20,24,24">
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <TextBlock Text="Keyboard shortcuts" FontSize="20" FontWeight="SemiBold" Margin="0,0,0,8"/>
    <ScrollViewer Grid.Row="1" VerticalScrollBarVisibility="Auto">
      <StackPanel x:Name="Groups"/>
    </ScrollViewer>
    <Button x:Name="CloseButton" Grid.Row="2" Content="Close" HorizontalAlignment="Right" MinWidth="96" Margin="0,16,0,0" IsDefault="True" IsCancel="True"/>
  </Grid>
</Window>
'@
    $window = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $groups = [ordered]@{
        'Navigation and filters' = @(@('Ctrl+N', 'Add a share'), @('Ctrl+F', 'Search'), @('Esc', 'Clear search'), @('F5 or Ctrl+R', 'Refresh'), @('Ctrl+Shift+F', 'Reset filters'))
        'Shares' = @(@('Enter or double-click', 'Connect or disconnect'), @('Ctrl+O', 'Open in Explorer'), @('Ctrl+C', 'Copy path'), @('Ctrl+A', 'Select all'), @('Ctrl+Shift+A', 'Connect all'), @('Ctrl+D', 'Disconnect all'), @('Delete', 'Delete selected shares'))
        'Other' = @(@('Ctrl+Shift+K', 'Credential Center'), @('Ctrl+L', 'Switch to CLI'), @('F1', 'Keyboard shortcuts'))
    }
    $groupPanel = $window.FindName('Groups')
    foreach ($groupName in $groups.Keys) {
        $header = New-Object System.Windows.Controls.TextBlock
        $header.Text = $groupName
        $header.FontWeight = [System.Windows.FontWeights]::SemiBold
        $header.Margin = [System.Windows.Thickness]::new(0, 12, 0, 6)
        [void]$groupPanel.Children.Add($header)
        foreach ($entry in $groups[$groupName]) {
            $row = New-Object System.Windows.Controls.Grid
            $row.Margin = [System.Windows.Thickness]::new(0, 2, 0, 2)
            $col = New-Object System.Windows.Controls.ColumnDefinition
            $col.Width = [System.Windows.GridLength]::new(190)
            $row.ColumnDefinitions.Add($col)
            $row.ColumnDefinitions.Add((New-Object System.Windows.Controls.ColumnDefinition))
            $keyCap = New-Object System.Windows.Controls.Border
            $keyCap.CornerRadius = [System.Windows.CornerRadius]::new(4)
            $keyCap.BorderThickness = [System.Windows.Thickness]::new(1)
            $keyCap.Padding = [System.Windows.Thickness]::new(8, 2, 8, 2)
            $keyCap.HorizontalAlignment = [System.Windows.HorizontalAlignment]::Left
            $keyCap.SetResourceReference([System.Windows.Controls.Border]::BackgroundProperty, 'ControlFillColorDefaultBrush')
            $keyCap.SetResourceReference([System.Windows.Controls.Border]::BorderBrushProperty, 'ControlStrokeColorDefaultBrush')
            $keyText = New-Object System.Windows.Controls.TextBlock
            $keyText.Text = $entry[0]
            $keyText.FontSize = 12
            $keyCap.Child = $keyText
            $action = New-Object System.Windows.Controls.TextBlock
            $action.Text = $entry[1]
            $action.VerticalAlignment = [System.Windows.VerticalAlignment]::Center
            $action.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, 'TextFillColorSecondaryBrush')
            [System.Windows.Controls.Grid]::SetColumn($action, 1)
            [void]$row.Children.Add($keyCap)
            [void]$row.Children.Add($action)
            [void]$groupPanel.Children.Add($row)
        }
    }
    $window.FindName('CloseButton').Add_Click({ $window.Close() })
    [void](Show-FluentWindowDialog -Window $window)
}



function Set-FluentDisabledLook {
    <# .SYNOPSIS
        Makes unavailable buttons, check boxes and menu items clearly faded, also when they become
        unavailable later. The Windows 11 theme only dims their text a little, and icons keep their
        color. Call it when the window is loaded.
    #>
    param([Parameter(Mandatory = $true)][System.Windows.DependencyObject]$Root)
    $fade = {
        param($item)
        # The theme already dims the text of a menu item; only its icon needs it.
        $target = if ($item -is [System.Windows.Controls.MenuItem]) { $item.Icon -as [System.Windows.UIElement] } else { $item }
        if ($target) { $target.Opacity = if ($item.IsEnabled) { 1.0 } else { $script:FLUENT_DISABLED_OPACITY } }
        # An unavailable accent button turns gray, but an icon and label in it keep the text color meant
        # for the accent color, unreadable on gray. Other buttons use this text color already.
        if ($item -is [System.Windows.Controls.Button] -and $item.Content -is [System.Windows.FrameworkElement]) {
            $textColor = [System.Windows.Documents.TextElement]::ForegroundProperty
            if ($item.IsEnabled) { $item.Content.ClearValue($textColor) } else { $item.Content.SetResourceReference($textColor, 'TextFillColorPrimaryBrush') }
        }
    }
    $pending = New-Object System.Collections.Stack
    $pending.Push($Root)
    while ($pending.Count -gt 0) {
        $node = $pending.Pop()
        if ($node -is [System.Windows.Controls.Primitives.ButtonBase] -or $node -is [System.Windows.Controls.MenuItem]) {
            & $fade $node
            $node.Add_IsEnabledChanged($fade)
        }
        # A context menu is not a child of the control it belongs to.
        if ($node -is [System.Windows.FrameworkElement] -and $node.ContextMenu) { $pending.Push($node.ContextMenu) }
        foreach ($child in [System.Windows.LogicalTreeHelper]::GetChildren($node)) {
            if ($child -is [System.Windows.DependencyObject]) { $pending.Push($child) }
        }
    }
}

function Set-FluentWindowFit {
    <# .SYNOPSIS
        Keeps a window inside the work area of its screen: no wider or taller than the screen (a
        portrait screen, high display scaling) and not past its edges, also when it is centred on a
        narrow owner. Call it when the window is loaded, before it is drawn.
    #>
    param([Parameter(Mandatory = $true)][System.Windows.Window]$Window)
    try {
        $handle = (New-Object System.Windows.Interop.WindowInteropHelper($Window)).Handle
        $screenArea = [System.Windows.Forms.Screen]::FromHandle($handle).WorkingArea
        $dpi = [System.Windows.Media.VisualTreeHelper]::GetDpi($Window)
        $areaLeft = $screenArea.X / $dpi.DpiScaleX; $areaTop = $screenArea.Y / $dpi.DpiScaleY
        $areaWidth = $screenArea.Width / $dpi.DpiScaleX; $areaHeight = $screenArea.Height / $dpi.DpiScaleY
        $width = $Window.ActualWidth; $height = $Window.ActualHeight
        # A minimum size larger than the screen would push the window past its edges.
        if ($Window.MinWidth -gt $areaWidth - 16) { $Window.MinWidth = [Math]::Max(0, $areaWidth - 16) }
        if ($Window.MinHeight -gt $areaHeight - 16) { $Window.MinHeight = [Math]::Max(0, $areaHeight - 16) }
        if ($width -gt $areaWidth - 16) {
            $width = [Math]::Max($Window.MinWidth, $areaWidth - 16)
            $Window.Width = $width
        }
        if ($height -gt $areaHeight - 16) {
            $height = [Math]::Max($Window.MinHeight, $areaHeight - 16)
            # Windows that size to their content keep doing so, up to the screen height.
            if ($Window.SizeToContent -eq 'Height' -or $Window.SizeToContent -eq 'WidthAndHeight') { $Window.MaxHeight = $height }
            else { $Window.Height = $height }
        }
        # Pull a window that sticks out back onto the screen. One placed wholly off screen on purpose
        # (screenshots, tests) stays where it is.
        $overlaps = $Window.Left -lt $areaLeft + $areaWidth -and $Window.Left + $width -gt $areaLeft -and
            $Window.Top -lt $areaTop + $areaHeight -and $Window.Top + $height -gt $areaTop
        if ($overlaps) {
            $Window.Left = [Math]::Min([Math]::Max($Window.Left, $areaLeft), $areaLeft + [Math]::Max(0, $areaWidth - $width))
            $Window.Top = [Math]::Min([Math]::Max($Window.Top, $areaTop), $areaTop + [Math]::Max(0, $areaHeight - $height))
        }
    } catch {
        Write-ActionLog -Message "Could not fit the window to the screen: $_" -Level DEBUG -Category 'GUI'
    }
}

function Show-FluentGUI {
    <# .SYNOPSIS
        Shows the Fluent main window. Returns $false, before showing anything, if it cannot be built.
    #>
    Write-ActionLog -Message "Entering GUI mode (Fluent)" -Level INFO -Category 'Startup'
    Write-StartupStep -Text 'Building the window'
    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Share Manager" Width="980" Height="640" MinWidth="480" MinHeight="480"
        WindowStartupLocation="CenterScreen" ThemeMode="System" FontSize="14">
  <Window.Resources>
    <FontFamily x:Key="IconFont">Segoe Fluent Icons, Segoe MDL2 Assets</FontFamily>
    <Style x:Key="Icon" TargetType="TextBlock">
      <Setter Property="FontFamily" Value="{StaticResource IconFont}"/>
      <Setter Property="FontSize" Value="14"/>
      <Setter Property="VerticalAlignment" Value="Center"/>
    </Style>
    <Style x:Key="MenuIcon" TargetType="TextBlock" BasedOn="{StaticResource Icon}">
      <Setter Property="FontSize" Value="16"/>
    </Style>
  </Window.Resources>
  <Grid>
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="*"/>
      <RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>

    <!-- Narrow windows (portrait screens) move the filters below the title; see Update-FluentLayout. -->
    <Grid x:Name="HeaderGrid" Grid.Row="0" Margin="24,16,24,16">
      <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
      <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
      <StackPanel x:Name="TitlePanel" VerticalAlignment="Center">
        <TextBlock Text="Network shares" FontSize="28" FontWeight="SemiBold"/>
        <TextBlock x:Name="SummaryText" Margin="0,2,0,0" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
      </StackPanel>
      <DockPanel x:Name="FilterPanel" Grid.Column="1" VerticalAlignment="Center" LastChildFill="True">
        <ComboBox x:Name="CategoryBox" DockPanel.Dock="Left" Width="170" Margin="0,0,8,0" ToolTip="Filter by category"/>
        <ToggleButton x:Name="FavoritesToggle" DockPanel.Dock="Right" ToolTip="Show favorites only">
          <StackPanel Orientation="Horizontal">
            <TextBlock Style="{StaticResource Icon}" Text="&#xE734;" Margin="0,0,8,0"/>
            <TextBlock x:Name="FavoritesLabel" Text="Favorites"/>
          </StackPanel>
        </ToggleButton>
        <Grid x:Name="SearchGrid" Width="240" Margin="0,0,8,0">
          <TextBox x:Name="SearchBox" Padding="34,6,10,6" VerticalContentAlignment="Center" ToolTip="Search names, paths, drives and descriptions (Ctrl+F)"/>
          <TextBlock Style="{StaticResource Icon}" Text="&#xE721;" Margin="12,0,0,0" HorizontalAlignment="Left" IsHitTestVisible="False" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
          <TextBlock x:Name="SearchPlaceholder" Text="Search shares" Margin="36,0,0,0" VerticalAlignment="Center" IsHitTestVisible="False" Foreground="{DynamicResource TextFillColorTertiaryBrush}"/>
        </Grid>
      </DockPanel>
    </Grid>

    <!-- Narrow windows show the command buttons as icons only, with their tooltips. -->
    <Grid x:Name="CommandGrid" Grid.Row="1" Margin="24,0,24,12">
      <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
      <StackPanel x:Name="CommandPanel" Orientation="Horizontal">
        <Button x:Name="AddButton" Style="{StaticResource AccentButtonStyle}" Margin="0,0,8,0" ToolTip="Add a share (Ctrl+N)">
          <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE710;" Margin="0,0,8,0"/><TextBlock x:Name="AddLabel" Text="Add share"/></StackPanel>
        </Button>
        <Button x:Name="ConnectAllButton" Margin="0,0,8,0" ToolTip="Connect all enabled shares (Ctrl+Shift+A)">
          <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8CE;" Margin="0,0,8,0"/><TextBlock x:Name="ConnectAllLabel" Text="Connect all"/></StackPanel>
        </Button>
        <Button x:Name="DisconnectAllButton" Margin="0,0,8,0" ToolTip="Disconnect all connected shares (Ctrl+D)">
          <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8CD;" Margin="0,0,8,0"/><TextBlock x:Name="DisconnectAllLabel" Text="Disconnect all"/></StackPanel>
        </Button>
        <Button x:Name="RefreshButton" ToolTip="Refresh (F5)">
          <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE72C;" Margin="0,0,8,0"/><TextBlock x:Name="RefreshLabel" Text="Refresh"/></StackPanel>
        </Button>
      </StackPanel>
      <StackPanel x:Name="CommandRightPanel" Grid.Column="1" Orientation="Horizontal">
        <Button x:Name="CredentialsButton" Margin="0,0,8,0" ToolTip="Credential Center (Ctrl+Shift+K)">
          <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8D7;" Margin="0,0,8,0"/><TextBlock x:Name="CredentialsLabel" Text="Credentials"/></StackPanel>
        </Button>
        <Button x:Name="MoreButton" ToolTip="More options">
          <TextBlock Style="{StaticResource Icon}" Text="&#xE712;" Margin="2,3,2,3"/>
          <Button.ContextMenu>
            <ContextMenu>
              <MenuItem x:Name="MoreCredentialCenter" Header="Credential Center" InputGestureText="Ctrl+Shift+K">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8D7;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MoreCredentialBackups" Header="Credential backups"/>
              <MenuItem x:Name="MoreCredentialTransfer" Header="Import or export credentials">
                <MenuItem x:Name="MoreExportCredentials" Header="Export credentials backup..."/>
                <MenuItem x:Name="MoreImportMerge" Header="Import and merge..."/>
                <MenuItem x:Name="MoreImportReplace" Header="Import and replace..."/>
              </MenuItem>
              <Separator/>
              <MenuItem x:Name="MorePreferences" Header="Preferences">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE713;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MoreBackup" Header="Backup and restore">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE81C;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem Header="Logs">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8A5;"/></MenuItem.Icon>
                <MenuItem x:Name="MoreLogText" Header="Open text log"/>
                <MenuItem x:Name="MoreLogEvents" Header="Open structured log"/>
                <MenuItem x:Name="MoreLogFolder" Header="Open logs folder"/>
              </MenuItem>
              <Separator/>
              <MenuItem x:Name="MoreDocs" Header="Documentation">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE897;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MoreShortcuts" Header="Keyboard shortcuts" InputGestureText="F1">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE765;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MoreUpdates" Header="Check for updates">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE896;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MoreAbout" Header="About Share Manager">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE946;"/></MenuItem.Icon>
              </MenuItem>
              <Separator/>
              <MenuItem x:Name="MoreSwitchCli" Header="Switch to CLI" InputGestureText="Ctrl+L">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE756;"/></MenuItem.Icon>
              </MenuItem>
            </ContextMenu>
          </Button.ContextMenu>
        </Button>
      </StackPanel>
    </Grid>

    <Border Grid.Row="2" Margin="24,0,24,0" CornerRadius="8" BorderThickness="1"
            Background="{DynamicResource CardBackgroundFillColorDefaultBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
      <Grid>
        <ListView x:Name="ShareList" SelectionMode="Extended" BorderThickness="0" Background="Transparent" Margin="4">
          <ListView.ContextMenu>
            <ContextMenu x:Name="ShareMenu">
              <MenuItem x:Name="CtxConnect" Header="Connect">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8CE;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="CtxDisconnect" Header="Disconnect">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8CD;"/></MenuItem.Icon>
              </MenuItem>
              <Separator/>
              <MenuItem x:Name="CtxOpen" Header="Open in Explorer" InputGestureText="Ctrl+O">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE838;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="CtxCopyPath" Header="Copy path" InputGestureText="Ctrl+C">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8C8;"/></MenuItem.Icon>
              </MenuItem>
              <Separator/>
              <MenuItem x:Name="CtxEdit" Header="Edit...">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE70F;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="CtxToggleEnabled" Header="Disable">
                <MenuItem.Icon><TextBlock x:Name="CtxToggleEnabledIcon" Style="{StaticResource MenuIcon}" Text="&#xE769;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="CtxFavorite" Header="Add to favorites">
                <MenuItem.Icon><TextBlock x:Name="CtxFavoriteIcon" Style="{StaticResource MenuIcon}" Text="&#xE734;"/></MenuItem.Icon>
              </MenuItem>
              <Separator/>
              <MenuItem x:Name="CtxDelete" Header="Delete..." InputGestureText="Del">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE74D;"/></MenuItem.Icon>
              </MenuItem>
            </ContextMenu>
          </ListView.ContextMenu>
          <ListView.View>
            <GridView>
              <GridViewColumn Width="160">
                <GridViewColumn.Header><GridViewColumnHeader Tag="State" Content="Status"/></GridViewColumn.Header>
                <GridViewColumn.CellTemplate>
                  <DataTemplate>
                    <StackPanel Orientation="Horizontal" Opacity="{Binding RowOpacity}">
                      <Ellipse Width="8" Height="8" Margin="0,0,10,0" VerticalAlignment="Center" StrokeThickness="1.5">
                        <Ellipse.Style>
                          <Style TargetType="Ellipse">
                            <Setter Property="Fill" Value="{DynamicResource TextFillColorDisabledBrush}"/>
                            <Style.Triggers>
                              <DataTrigger Binding="{Binding State}" Value="Connected">
                                <Setter Property="Fill" Value="{DynamicResource SystemFillColorSuccessBrush}"/>
                              </DataTrigger>
                              <DataTrigger Binding="{Binding State}" Value="Disconnected">
                                <Setter Property="Fill" Value="Transparent"/>
                                <Setter Property="Stroke" Value="{DynamicResource TextFillColorSecondaryBrush}"/>
                              </DataTrigger>
                            </Style.Triggers>
                          </Style>
                        </Ellipse.Style>
                      </Ellipse>
                      <TextBlock Text="{Binding StatusText}"/>
                    </StackPanel>
                  </DataTemplate>
                </GridViewColumn.CellTemplate>
              </GridViewColumn>
              <GridViewColumn Width="210">
                <GridViewColumn.Header><GridViewColumnHeader Tag="Name" Content="Name"/></GridViewColumn.Header>
                <GridViewColumn.CellTemplate>
                  <DataTemplate>
                    <StackPanel Orientation="Horizontal" Opacity="{Binding RowOpacity}" ToolTip="{Binding ToolTip}">
                      <TextBlock Text="{Binding Name}" FontWeight="SemiBold"/>
                      <TextBlock FontFamily="Segoe Fluent Icons, Segoe MDL2 Assets" Text="&#xE735;" FontSize="12" Margin="8,0,0,0"
                                 VerticalAlignment="Center" Foreground="{DynamicResource SystemFillColorCautionBrush}" ToolTip="Favorite">
                        <TextBlock.Style>
                          <Style TargetType="TextBlock">
                            <Setter Property="Visibility" Value="Collapsed"/>
                            <Style.Triggers>
                              <DataTrigger Binding="{Binding IsFavorite}" Value="True"><Setter Property="Visibility" Value="Visible"/></DataTrigger>
                            </Style.Triggers>
                          </Style>
                        </TextBlock.Style>
                      </TextBlock>
                    </StackPanel>
                  </DataTemplate>
                </GridViewColumn.CellTemplate>
              </GridViewColumn>
              <GridViewColumn Width="80">
                <GridViewColumn.Header><GridViewColumnHeader Tag="Drive" Content="Drive"/></GridViewColumn.Header>
                <GridViewColumn.CellTemplate>
                  <DataTemplate><TextBlock Text="{Binding Drive}" Opacity="{Binding RowOpacity}"/></DataTemplate>
                </GridViewColumn.CellTemplate>
              </GridViewColumn>
              <GridViewColumn Width="130">
                <GridViewColumn.Header><GridViewColumnHeader Tag="Category" Content="Category"/></GridViewColumn.Header>
                <GridViewColumn.CellTemplate>
                  <DataTemplate><TextBlock Text="{Binding Category}" Opacity="{Binding RowOpacity}"/></DataTemplate>
                </GridViewColumn.CellTemplate>
              </GridViewColumn>
              <GridViewColumn x:Name="PathColumn" Width="300">
                <GridViewColumn.Header><GridViewColumnHeader Tag="Path" Content="Path"/></GridViewColumn.Header>
                <GridViewColumn.CellTemplate>
                  <DataTemplate>
                    <TextBlock Text="{Binding Path}" Opacity="{Binding RowOpacity}" TextTrimming="CharacterEllipsis"
                               Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
                  </DataTemplate>
                </GridViewColumn.CellTemplate>
              </GridViewColumn>
            </GridView>
          </ListView.View>
        </ListView>
        <StackPanel x:Name="EmptyState" HorizontalAlignment="Center" VerticalAlignment="Center" MaxWidth="380" Visibility="Collapsed">
          <TextBlock x:Name="EmptyGlyph" Style="{StaticResource Icon}" Text="&#xE8CE;" FontSize="40" HorizontalAlignment="Center"
                     Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
          <TextBlock x:Name="EmptyTitle" FontSize="20" FontWeight="SemiBold" HorizontalAlignment="Center" Margin="0,12,0,4"/>
          <TextBlock x:Name="EmptyBody" TextWrapping="Wrap" TextAlignment="Center" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
          <Button x:Name="EmptyAction" Style="{StaticResource AccentButtonStyle}" HorizontalAlignment="Center" Margin="0,16,0,0" Padding="16,6"/>
        </StackPanel>
        <!-- Drawn over the top edge of the list: showing it never moves other content. -->
        <ProgressBar x:Name="BusyBar" IsIndeterminate="True" VerticalAlignment="Top" Height="3" MinHeight="0"
                     Margin="10,1,10,0" IsHitTestVisible="False" Visibility="Collapsed"/>
      </Grid>
    </Border>

    <Grid Grid.Row="3" Margin="24,8,24,12">
      <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
      <TextBlock x:Name="StatusText" FontSize="12" VerticalAlignment="Center" TextTrimming="CharacterEllipsis"
                 Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
      <TextBlock x:Name="VersionText" Grid.Column="1" FontSize="12" VerticalAlignment="Center"
                 Foreground="{DynamicResource TextFillColorTertiaryBrush}"/>
    </Grid>
  </Grid>
</Window>
'@
    try {
        Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
        $window = [System.Windows.Markup.XamlReader]::Parse($xaml)
        $ui = @{}
        foreach ($name in @('SummaryText', 'CategoryBox', 'SearchBox', 'SearchPlaceholder', 'FavoritesToggle', 'AddButton',
                'ConnectAllButton', 'DisconnectAllButton', 'RefreshButton', 'CredentialsButton', 'MoreButton', 'ShareList',
                'ShareMenu', 'CtxConnect', 'CtxDisconnect', 'CtxOpen', 'CtxCopyPath', 'CtxEdit', 'CtxToggleEnabled', 'CtxToggleEnabledIcon', 'CtxFavorite',
                'CtxFavoriteIcon', 'CtxDelete', 'PathColumn', 'EmptyState', 'EmptyGlyph', 'EmptyTitle', 'EmptyBody', 'EmptyAction',
                'BusyBar', 'StatusText', 'VersionText', 'MoreCredentialCenter', 'MoreCredentialBackups', 'MoreCredentialTransfer', 'MoreExportCredentials',
                'MoreImportMerge', 'MoreImportReplace', 'MorePreferences', 'MoreBackup', 'MoreLogText', 'MoreLogEvents',
                'MoreLogFolder', 'MoreDocs', 'MoreShortcuts', 'MoreUpdates', 'MoreAbout', 'MoreSwitchCli', 'HeaderGrid', 'TitlePanel',
                'FilterPanel', 'SearchGrid', 'FavoritesLabel', 'CommandGrid', 'CommandPanel', 'CommandRightPanel', 'AddLabel',
                'ConnectAllLabel', 'DisconnectAllLabel', 'RefreshLabel', 'CredentialsLabel')) {
            $ui[$name] = $window.FindName($name)
            if ($null -eq $ui[$name]) { throw "Fluent window element '$name' is missing." }
        }
        $window.Title = "Share Manager"
        $ui.VersionText.Text = "v$version  |  PowerShell $($PSVersionTable.PSVersion.Major).$($PSVersionTable.PSVersion.Minor)"
        $script:FluentMainWindow = $window
        $script:FluentSort = @{ Column = 'Name'; Descending = $false }
        $script:FluentListScroll = $null
        $script:FluentFiltersUpdating = $false
        $script:FluentStatusSummary = 'Ready'

        # ---- Status and busy state -------------------------------------------------------
        $statusTimer = New-Object System.Windows.Threading.DispatcherTimer
        $statusTimer.Add_Tick({
            $statusTimer.Stop()
            $ui.StatusText.Text = $script:FluentStatusSummary
        })
        function Show-FluentStatus {
            param([string]$Message, [int]$DurationMs = 3200)
            if ([string]::IsNullOrWhiteSpace($Message)) { return }
            $statusTimer.Stop()
            $ui.StatusText.Text = $Message
            if ($DurationMs -gt 0) {
                $statusTimer.Interval = [TimeSpan]::FromMilliseconds([Math]::Max(500, $DurationMs))
                $statusTimer.Start()
            }
        }
        $guiStatus = { param([string]$Message, [int]$DurationMs) Show-FluentStatus -Message $Message -DurationMs $DurationMs }
        $script:FluentRows = @()
        $script:FluentConnectionStates = @{}

        # Network work runs on the background runner. While it runs, the list stays usable
        # (scroll, search, filter, sort); commands that change shares wait until it finishes.
        function Update-FluentCommandState {
            $busy = Test-GuiBusy
            $can = Get-GuiCommandState -Rows $script:FluentRows -Busy $busy -HasCredentials (Test-GuiCredentialSaved)
            foreach ($name in 'AddButton', 'RefreshButton', 'CredentialsButton', 'EmptyAction', 'MoreCredentialCenter', 'MoreCredentialBackups',
                    'MoreCredentialTransfer', 'MoreImportMerge', 'MoreImportReplace', 'MorePreferences', 'MoreBackup', 'MoreUpdates', 'MoreSwitchCli') {
                $ui[$name].IsEnabled = $can.Change
            }
            $ui.ConnectAllButton.IsEnabled = $can.ConnectAll
            $ui.DisconnectAllButton.IsEnabled = $can.DisconnectAll
            $ui.MoreExportCredentials.IsEnabled = $can.ExportCredentials
            # A reconnect in the background can start while the share menu is open.
            if ($ui.ShareMenu.IsOpen) { Update-FluentShareMenu }
            $ui.BusyBar.Visibility = if ($busy) { 'Visible' } else { 'Collapsed' }
            [System.Windows.Input.Mouse]::OverrideCursor = if ($busy) { [System.Windows.Input.Cursors]::AppStarting } else { $null }
        }
        $script:GuiBusyChanged = { param([bool]$Busy) $null = $Busy; Update-FluentCommandState }
        $guiBusy = {
            param([bool]$InProgress, [string]$Message)
            $script:GuiBulkOperationInProgress = $InProgress
            Update-GuiBusyState
            if ($InProgress -and $Message) { Show-FluentStatus -Message $Message -DurationMs 0 }
        }
        function Invoke-FluentCommand {
            param([Parameter(Mandatory = $true)][scriptblock]$Action)
            # A command can wait on the runner while the window keeps handling input; don't start a second one.
            if ((Test-GuiBusy) -or $script:FluentCommandRunning) {
                Show-FluentStatus -Message 'Please wait until the current operation finishes.' -DurationMs 2500
                return
            }
            $script:FluentCommandRunning = $true
            try { & $Action } finally { $script:FluentCommandRunning = $false }
        }
        $script:FluentCommandRunning = $false

        # ---- Share list ---------------------------------------------------------------------
        function Get-FluentSelectedIds { return @($ui.ShareList.SelectedItems | ForEach-Object { $_.Id }) }
        function Get-FluentListScrollViewer {
            if ($script:FluentListScroll) { return $script:FluentListScroll }
            $queue = New-Object System.Collections.Generic.Queue[object]
            $queue.Enqueue($ui.ShareList)
            while ($queue.Count -gt 0) {
                $node = $queue.Dequeue()
                if ($node -is [System.Windows.Controls.ScrollViewer]) { $script:FluentListScroll = $node; return $node }
                $count = [System.Windows.Media.VisualTreeHelper]::GetChildrenCount($node)
                for ($i = 0; $i -lt $count; $i++) { $queue.Enqueue([System.Windows.Media.VisualTreeHelper]::GetChild($node, $i)) }
            }
            return $null
        }
        function Get-FluentPrimaryRow { if ($ui.ShareList.SelectedItems.Count -gt 0) { return $ui.ShareList.SelectedItems[0] } return $null }

        function Update-FluentShareList {
            <# Reloads shares and checks connections in the background. -Cached only reapplies filters. #>
            param([switch]$Cached)
            $selectedIds = @(Get-FluentSelectedIds)
            $allShares = @(Get-ShareConfiguration)
            if (-not $Cached) {
                $script:FluentConnectionStates = Get-GuiConnectionStates -DriveLetters @($allShares | ForEach-Object { [string]$_.DriveLetter })
            }

            # Rebuild the category list only when it changed, so the open filter does not flicker.
            $wantedCategories = @('All categories') + @(Get-ShareCategories | ForEach-Object { [string]$_ })
            if ((@($ui.CategoryBox.Items) -join "`n") -cne ($wantedCategories -join "`n")) {
                $script:FluentFiltersUpdating = $true
                try {
                    $currentCategory = [string]$ui.CategoryBox.SelectedItem
                    $ui.CategoryBox.Items.Clear()
                    foreach ($category in $wantedCategories) { [void]$ui.CategoryBox.Items.Add($category) }
                    if ($currentCategory -and $ui.CategoryBox.Items.Contains($currentCategory)) { $ui.CategoryBox.SelectedItem = $currentCategory }
                    else { $ui.CategoryBox.SelectedIndex = 0 }
                } finally { $script:FluentFiltersUpdating = $false }
            }

            $rows = @(foreach ($share in $allShares) {
                $letter = [string]$share.DriveLetter
                $known = $script:FluentConnectionStates.ContainsKey($letter)
                ConvertTo-GuiShareRow -Share $share -IsConnected $(if ($known) { [bool]$script:FluentConnectionStates[$letter] } else { $null })
            })
            $script:FluentRows = $rows
            $category = if ($ui.CategoryBox.SelectedIndex -gt 0) { [string]$ui.CategoryBox.SelectedItem } else { $null }
            $favoritesOnly = [bool]$ui.FavoritesToggle.IsChecked
            $searchText = $ui.SearchBox.Text
            $visible = @(Select-GuiShareRows -Rows $rows -Category $category -FavoritesOnly $favoritesOnly -SearchText $searchText)
            $visible = @(Get-SortedGuiShareRows -Rows $visible -Column $script:FluentSort.Column -Descending $script:FluentSort.Descending)

            $scroll = Get-FluentListScrollViewer
            $offset = if ($scroll) { $scroll.VerticalOffset } else { 0 }
            $ui.ShareList.ItemsSource = $visible
            foreach ($row in $visible) { if ($selectedIds -contains $row.Id) { [void]$ui.ShareList.SelectedItems.Add($row) } }
            if ($scroll -and $offset -gt 0) { $ui.ShareList.UpdateLayout(); $scroll.ScrollToVerticalOffset($offset) }

            $connected = @($rows | Where-Object { $_.IsConnected }).Count
            $checking = @($rows | Where-Object { $_.State -eq 'Checking' }).Count
            $ui.SummaryText.Text = if ($rows.Count -eq 0) { 'No shares configured' }
                elseif ($checking -gt 0) { "Checking $($rows.Count) share$(if ($rows.Count -ne 1) { 's' })..." }
                else { "$connected of $($rows.Count) connected" }
            $filters = @()
            if ($category) { $filters += 'category' }
            if ($favoritesOnly) { $filters += 'favorites' }
            if (-not [string]::IsNullOrWhiteSpace($searchText)) { $filters += 'search' }
            $script:FluentStatusSummary = if ($filters.Count -gt 0) { "Showing $($visible.Count) of $($rows.Count)  |  Filtered by " + ($filters -join ', ') } else { 'Ready' }
            if (-not $statusTimer.IsEnabled) { $ui.StatusText.Text = $script:FluentStatusSummary }

            Update-FluentCommandState

            if ($visible.Count -eq 0) {
                $ui.EmptyState.Visibility = 'Visible'
                if ($rows.Count -eq 0) {
                    $ui.EmptyGlyph.Text = [string][char]0xE8CE
                    $ui.EmptyTitle.Text = 'No shares yet'
                    $ui.EmptyBody.Text = 'Add a network share to map it to a drive letter.'
                    $ui.EmptyAction.Content = 'Add share'
                    $ui.EmptyAction.Tag = 'Add'
                } else {
                    $ui.EmptyGlyph.Text = [string][char]0xE71C
                    $ui.EmptyTitle.Text = 'No matching shares'
                    $ui.EmptyBody.Text = 'No shares match the current filters.'
                    $ui.EmptyAction.Content = 'Reset filters'
                    $ui.EmptyAction.Tag = 'Reset'
                }
            } else {
                $ui.EmptyState.Visibility = 'Collapsed'
            }
        }

        function Reset-FluentFilters {
            $script:FluentFiltersUpdating = $true
            try {
                $ui.CategoryBox.SelectedIndex = 0
                $ui.FavoritesToggle.IsChecked = $false
                $ui.SearchBox.Text = ''
            } finally { $script:FluentFiltersUpdating = $false }
            Update-FluentShareList -Cached
            Show-FluentStatus -Message 'Filters reset' -DurationMs 2200
        }

        function Invoke-FluentRefresh {
            Invoke-FluentCommand {
                Clear-ConfigCache
                Show-FluentStatus -Message 'Checking connections...' -DurationMs 0
                Update-FluentShareList
                Show-FluentStatus -Message 'Share list refreshed' -DurationMs 2200
            }
        }

        function Invoke-FluentAdd {
            Invoke-FluentCommand {
                $result = Show-FluentShareEditor
                if (-not $result) { return }
                Update-FluentShareList -Cached
                if ($result.Action -eq 'Added') { Complete-GuiShareAdd -ShareId $result.ShareId -OnStatus $guiStatus }
                Update-FluentShareList
            }
        }
        function Invoke-FluentEdit {
            $row = Get-FluentPrimaryRow
            if (-not $row) { return }
            Invoke-FluentCommand {
                $result = Show-FluentShareEditor -ShareId $row.Id
                if (-not $result) { return }
                if ($result.Action -eq 'Deleted') { Show-FluentStatus -Message "Deleted: $($row.Name)" -DurationMs 3000; Update-FluentShareList -Cached }
                else { Show-FluentStatus -Message 'Changes saved' -DurationMs 2500; Update-FluentShareList }
            }
        }
        function Invoke-FluentToggleConnection {
            $ids = @(Get-FluentSelectedIds)
            if ($ids.Count -eq 0) { return }
            Invoke-FluentCommand { Invoke-GuiToggleSelectedConnections -ShareIds $ids -OnStatus $guiStatus -OnBusy $guiBusy; Update-FluentShareList }
        }
        function Invoke-FluentOpenShare {
            $ids = @(Get-FluentSelectedIds)
            if ($ids.Count -ne 1) { return }
            Invoke-FluentCommand { Invoke-GuiOpenShare -ShareId $ids[0] -OnStatus $guiStatus }
        }
        function Invoke-FluentDelete {
            Invoke-FluentCommand { if (Invoke-GuiRemoveShares -ShareIds (Get-FluentSelectedIds)) { Update-FluentShareList -Cached } }
        }
        function Invoke-FluentSwitchToCli {
            if (Test-GuiBusy) { Show-FluentStatus -Message 'Please wait until the current operation finishes.' -DurationMs 2500; return }
            Start-ShareManagerProcess -Mode CLI
            $window.Close()
        }

        # ---- Filters and search -----------------------------------------------------------
        $searchDelay = New-Object System.Windows.Threading.DispatcherTimer
        $searchDelay.Interval = [TimeSpan]::FromMilliseconds(250)
        $searchDelay.Add_Tick({ $searchDelay.Stop(); Update-FluentShareList -Cached })
        $ui.SearchBox.Add_TextChanged({
            $ui.SearchPlaceholder.Visibility = if ($ui.SearchBox.Text.Length -gt 0) { 'Collapsed' } else { 'Visible' }
            if ($script:FluentFiltersUpdating) { return }
            $searchDelay.Stop()
            $searchDelay.Start()
        })
        $ui.CategoryBox.Add_SelectionChanged({ if (-not $script:FluentFiltersUpdating) { Update-FluentShareList -Cached } })
        $ui.FavoritesToggle.Add_Click({ Update-FluentShareList -Cached })

        # ---- Commands -----------------------------------------------------------------------
        $ui.AddButton.Add_Click({ Invoke-FluentAdd })
        $ui.ConnectAllButton.Add_Click({ Invoke-FluentCommand { Invoke-GuiConnectAllShares -OnStatus $guiStatus -OnBusy $guiBusy; Update-FluentShareList } })
        $ui.DisconnectAllButton.Add_Click({ Invoke-FluentCommand { Invoke-GuiDisconnectAllShares -OnStatus $guiStatus -OnBusy $guiBusy; Update-FluentShareList } })
        $ui.RefreshButton.Add_Click({ Invoke-FluentRefresh })
        $ui.CredentialsButton.Add_Click({ Invoke-FluentCommand { Show-CredentialsDialog -StartPage Credentials } })
        $ui.EmptyAction.Add_Click({ if ($ui.EmptyAction.Tag -eq 'Reset') { Reset-FluentFilters } else { Invoke-FluentAdd } })
        $ui.MoreButton.Add_Click({
            $menu = $ui.MoreButton.ContextMenu
            $menu.PlacementTarget = $ui.MoreButton
            $menu.Placement = [System.Windows.Controls.Primitives.PlacementMode]::Bottom
            $menu.IsOpen = $true
        })
        # Credentials can be saved or removed without the share list changing.
        $ui.MoreButton.ContextMenu.Add_Opened({ Update-FluentCommandState })
        $ui.MoreCredentialCenter.Add_Click({ Invoke-FluentCommand { Show-CredentialsDialog -StartPage Credentials } })
        $ui.MoreCredentialBackups.Add_Click({ Invoke-FluentCommand { Show-CredentialsDialog -StartPage Backup } })
        $ui.MoreExportCredentials.Add_Click({ Invoke-FluentCommand { Export-Credentials } })
        $ui.MoreImportMerge.Add_Click({ Invoke-FluentCommand { Invoke-GuiCredentialImport -MergeMode $true } })
        $ui.MoreImportReplace.Add_Click({ Invoke-FluentCommand { Invoke-GuiCredentialImport -MergeMode $false } })
        $ui.MorePreferences.Add_Click({ Invoke-FluentCommand { Show-PreferencesDialog; Update-FluentShareList -Cached } })
        $ui.MoreBackup.Add_Click({ Invoke-FluentCommand { Show-BackupDialog; Update-FluentShareList } })
        $ui.MoreLogText.Add_Click({ Invoke-LogFileOpen -Target text })
        $ui.MoreLogEvents.Add_Click({ Invoke-LogFileOpen -Target events })
        $ui.MoreLogFolder.Add_Click({ Invoke-LogFileOpen -Target folder })
        $ui.MoreShortcuts.Add_Click({ Show-FluentShortcuts })
        $ui.MoreDocs.Add_Click({ Invoke-GuiOpenDocumentation })
        $ui.MoreUpdates.Add_Click({ Invoke-FluentCommand { Update-ShareManager -UseGUI } })
        $ui.MoreAbout.Add_Click({ Show-GuiAbout })
        $ui.MoreSwitchCli.Add_Click({ Invoke-FluentSwitchToCli })

        # ---- Share context menu -------------------------------------------------------------
        # Every action works on all selected shares; with several, the labels say so.
        function Update-FluentShareMenu {
            $actions = Get-GuiSelectionActions -Rows @($ui.ShareList.SelectedItems)
            $many = $actions.Count -gt 1
            $busy = Test-GuiBusy
            $ui.CtxEdit.IsEnabled = $actions.Count -eq 1 -and -not $busy
            $ui.CtxToggleEnabled.IsEnabled = $actions.Count -gt 0 -and -not $busy
            $ui.CtxFavorite.IsEnabled = $actions.Count -gt 0 -and -not $busy
            $ui.CtxDelete.IsEnabled = $actions.Count -gt 0 -and -not $busy
            $ui.CtxConnect.IsEnabled = $actions.CanConnect -and -not $busy
            $ui.CtxDisconnect.IsEnabled = $actions.CanDisconnect -and -not $busy
            $ui.CtxOpen.IsEnabled = $actions.CanOpen -and -not $busy
            $ui.CtxCopyPath.IsEnabled = $actions.Count -gt 0
            $ui.CtxCopyPath.Header = if ($many) { "Copy $($actions.Count) paths" } else { 'Copy path' }
            $suffix = if ($many) { " $($actions.Count) shares" } else { '' }
            $ui.CtxConnect.Header = "Connect$suffix"
            $ui.CtxDisconnect.Header = "Disconnect$suffix"
            $ui.CtxDelete.Header = "Delete$suffix..."
            $ui.CtxToggleEnabled.Header = "$(if ($actions.Enable) { 'Enable' } else { 'Disable' })$suffix"
            $ui.CtxToggleEnabledIcon.Text = if ($actions.Enable) { [string][char]0xE768 } else { [string][char]0xE769 }
            $ui.CtxFavorite.Header = if ($actions.Favorite) { "Add$suffix to favorites" } else { "Remove$suffix from favorites" }
            $ui.CtxFavoriteIcon.Text = if ($actions.Favorite) { [string][char]0xE734 } else { [string][char]0xE735 }
        }
        $ui.ShareMenu.Add_Opened({ Update-FluentShareMenu })
        $ui.CtxConnect.Add_Click({
            $ids = @(Get-FluentSelectedIds)
            if ($ids.Count -eq 0) { return }
            Invoke-FluentCommand { Invoke-GuiConnectSelectedShares -ShareIds $ids -OnStatus $guiStatus -OnBusy $guiBusy; Update-FluentShareList }
        })
        $ui.CtxDisconnect.Add_Click({
            $ids = @(Get-FluentSelectedIds)
            if ($ids.Count -eq 0) { return }
            Invoke-FluentCommand { Invoke-GuiDisconnectSelectedShares -ShareIds $ids -OnStatus $guiStatus -OnBusy $guiBusy; Update-FluentShareList }
        })
        $ui.CtxOpen.Add_Click({ Invoke-FluentOpenShare })
        $ui.CtxCopyPath.Add_Click({ Copy-GuiSharePath -ShareIds (Get-FluentSelectedIds) -OnStatus $guiStatus })
        $ui.CtxEdit.Add_Click({ Invoke-FluentEdit })
        $ui.CtxToggleEnabled.Add_Click({
            $ids = @(Get-FluentSelectedIds)
            if ($ids.Count -eq 0) { return }
            $enable = (Get-GuiSelectionActions -Rows @($ui.ShareList.SelectedItems)).Enable
            Invoke-FluentCommand {
                $changed = Set-GuiSharesEnabled -ShareIds $ids -Enabled $enable
                if ($ids.Count -gt 1) { Show-FluentStatus -Message "$(if ($enable) { 'Enabled' } else { 'Disabled' }) $changed share(s)" -DurationMs 2500 }
                Update-FluentShareList -Cached
            }
        })
        $ui.CtxFavorite.Add_Click({
            $ids = @(Get-FluentSelectedIds)
            if ($ids.Count -eq 0) { return }
            $favorite = (Get-GuiSelectionActions -Rows @($ui.ShareList.SelectedItems)).Favorite
            Invoke-FluentCommand { [void](Set-GuiSharesFavorite -ShareIds $ids -IsFavorite $favorite); Update-FluentShareList -Cached }
        })
        $ui.CtxDelete.Add_Click({ Invoke-FluentDelete })

        # Double-click a row (not the header or empty space) to connect or disconnect.
        $ui.ShareList.Add_MouseDoubleClick({
            param($eventSender, $e)
            $null = $eventSender
            $node = $e.OriginalSource -as [System.Windows.DependencyObject]
            while ($node -and -not ($node -is [System.Windows.Controls.ListViewItem])) {
                $node = if ($node -is [System.Windows.Media.Visual] -or $node -is [System.Windows.Media.Media3D.Visual3D]) {
                    [System.Windows.Media.VisualTreeHelper]::GetParent($node)
                } else { [System.Windows.LogicalTreeHelper]::GetParent($node) }
            }
            if ($node) { Invoke-FluentToggleConnection }
        })

        # Sort by clicking a column header; the active column shows an arrow.
        $ui.ShareList.AddHandler([System.Windows.Controls.GridViewColumnHeader]::ClickEvent, [System.Windows.RoutedEventHandler]{
            param($eventSender, $e)
            $null = $eventSender
            $header = $e.OriginalSource -as [System.Windows.Controls.GridViewColumnHeader]
            if (-not $header -or -not $header.Tag) { return }
            $column = [string]$header.Tag
            if ($script:FluentSort.Column -eq $column) { $script:FluentSort.Descending = -not $script:FluentSort.Descending }
            else { $script:FluentSort = @{ Column = $column; Descending = $false } }
            $sortArrows = [char[]]@([char]0x2191, [char]0x2193)
            foreach ($gridColumn in $ui.ShareList.View.Columns) {
                $h = $gridColumn.Header
                $baseText = ([string]$h.Content).TrimEnd($sortArrows).TrimEnd()
                $h.Content = if ([string]$h.Tag -eq $column) { $baseText + $(if ($script:FluentSort.Descending) { " $([char]0x2193)" } else { " $([char]0x2191)" }) } else { $baseText }
            }
            Update-FluentShareList -Cached
        })

        # ---- Narrow windows (portrait screens) --------------------------------------------
        # The widths the title, filters and command buttons need at full size, measured once.
        $script:FluentNaturalWidth = $null
        $updateLayout = {
            if (-not $script:FluentNaturalWidth) {
                $infinite = New-Object System.Windows.Size([double]::PositiveInfinity, [double]::PositiveInfinity)
                $widths = @{}
                foreach ($part in @('TitlePanel', 'FilterPanel', 'CommandPanel', 'CommandRightPanel')) { $ui[$part].Measure($infinite); $widths[$part] = $ui[$part].DesiredSize.Width }
                $script:FluentNaturalWidth = @{ Header = $widths.TitlePanel + $widths.FilterPanel + 24; Command = $widths.CommandPanel + $widths.CommandRightPanel + 16; CommandPanel = $widths.CommandPanel }
            }
            $width = $ui.HeaderGrid.ActualWidth
            if ($width -le 0) { return }
            # Filters below the title, the search box filling the line.
            $stacked = $width -lt $script:FluentNaturalWidth.Header
            [System.Windows.Controls.Grid]::SetRow($ui.FilterPanel, [int]$stacked)
            [System.Windows.Controls.Grid]::SetColumn($ui.FilterPanel, $(if ($stacked) { 0 } else { 1 }))
            [System.Windows.Controls.Grid]::SetColumnSpan($ui.FilterPanel, $(if ($stacked) { 2 } else { 1 }))
            $ui.FilterPanel.Margin = if ($stacked) { New-Object System.Windows.Thickness(0, 12, 0, 0) } else { New-Object System.Windows.Thickness(0) }
            $ui.SearchGrid.Width = if ($stacked) { [double]::NaN } else { 240 }
            # Icon-only buttons; Add share keeps its text while it fits.
            $compact = $ui.CommandGrid.ActualWidth -lt $script:FluentNaturalWidth.Command
            foreach ($label in @($ui.ConnectAllLabel, $ui.DisconnectAllLabel, $ui.RefreshLabel, $ui.CredentialsLabel)) {
                $label.Visibility = if ($compact) { 'Collapsed' } else { 'Visible' }
                $label.Parent.Children[0].Margin = if ($compact) { New-Object System.Windows.Thickness(0) } else { New-Object System.Windows.Thickness(0, 0, 8, 0) }
            }
            $tight = $compact -and $ui.CommandGrid.ActualWidth -lt ($script:FluentNaturalWidth.CommandPanel * 0.6 + 120)
            $ui.AddLabel.Visibility = if ($tight) { 'Collapsed' } else { 'Visible' }
            $ui.AddLabel.Parent.Children[0].Margin = if ($tight) { New-Object System.Windows.Thickness(0) } else { New-Object System.Windows.Thickness(0, 0, 8, 0) }
        }
        $window.Add_SizeChanged({ & $updateLayout })
        # Open no larger than the screen it opens on (portrait screens, high scaling).
        $window.Add_Loaded({
            Set-FluentWindowFit -Window $window
            Set-FluentDisabledLook -Root $window
            & $updateLayout
        })

        # Path column fills the remaining width.
        # In a narrow window the Category column is hidden (the category filter stays) and the
        # other columns get narrower, so the list fits without scrolling sideways.
        $ui.ShareList.Add_SizeChanged({
            $columns = $ui.ShareList.View.Columns
            $available = $ui.ShareList.ActualWidth - 40
            $narrow = $available -lt 700
            $columns[0].Width = if ($narrow) { 136 } else { 160 }
            $columns[2].Width = if ($narrow) { 64 } else { 80 }
            $columns[3].Width = if ($narrow) { 0 } else { 130 }
            $columns[1].Width = if ($narrow) { [Math]::Max(110, [Math]::Floor(($available - 200) * 0.45)) } else { 210 }
            $fixed = 0
            foreach ($gridColumn in $columns) { if ($gridColumn -ne $ui.PathColumn) { $fixed += $gridColumn.Width } }
            $ui.PathColumn.Width = [Math]::Max(80, $available - $fixed)
        })

        # ---- Keyboard ---------------------------------------------------------------------
        $window.Add_PreviewKeyDown({
            param($eventSender, $e)
            $null = $eventSender
            $mods = [System.Windows.Input.Keyboard]::Modifiers
            $ctrl = ($mods -band [System.Windows.Input.ModifierKeys]::Control) -ne 0
            $shift = ($mods -band [System.Windows.Input.ModifierKeys]::Shift) -ne 0
            $key = if ($e.Key -eq [System.Windows.Input.Key]::System) { $e.SystemKey } else { $e.Key }
            $inText = [System.Windows.Input.Keyboard]::FocusedElement -is [System.Windows.Controls.Primitives.TextBoxBase]
            $handled = $true
            switch ($key) {
                'N' { if ($ctrl -and -not $shift) { Invoke-FluentAdd } else { $handled = $false } }
                'F' {
                    if ($ctrl -and $shift) { Reset-FluentFilters }
                    elseif ($ctrl) { [void]$ui.SearchBox.Focus(); $ui.SearchBox.SelectAll() }
                    else { $handled = $false }
                }
                'R' { if ($ctrl) { Invoke-FluentRefresh } else { $handled = $false } }
                'F5' { Invoke-FluentRefresh }
                'A' {
                    if ($ctrl -and $shift) { $ui.ConnectAllButton.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent))) }
                    elseif ($ctrl -and -not $inText) { $ui.ShareList.SelectAll(); [void]$ui.ShareList.Focus() }
                    else { $handled = $false }
                }
                'D' { if ($ctrl) { $ui.DisconnectAllButton.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent))) } else { $handled = $false } }
                'K' { if ($ctrl -and $shift) { Invoke-FluentCommand { Show-CredentialsDialog -StartPage Credentials } } else { $handled = $false } }
                'L' { if ($ctrl) { Invoke-FluentSwitchToCli } else { $handled = $false } }
                'O' { if ($ctrl -and -not $shift) { Invoke-FluentOpenShare } else { $handled = $false } }
                'C' {
                    if ($ctrl -and -not $shift -and -not $inText -and $ui.ShareList.SelectedItems.Count -gt 0) { Copy-GuiSharePath -ShareIds (Get-FluentSelectedIds) -OnStatus $guiStatus }
                    else { $handled = $false }
                }
                'F1' { Show-FluentShortcuts }
                'Delete' { if (-not $inText -and $ui.ShareList.SelectedItems.Count -gt 0) { Invoke-FluentDelete } else { $handled = $false } }
                'Return' { if (-not $inText -and $ui.ShareList.IsKeyboardFocusWithin -and $ui.ShareList.SelectedItems.Count -gt 0) { Invoke-FluentToggleConnection } else { $handled = $false } }
                'Escape' { if ($inText -and $ui.SearchBox.Text) { $ui.SearchBox.Text = '' } else { $handled = $false } }
                default { $handled = $false }
            }
            if ($handled) { $e.Handled = $true }
        })

        # ---- Lifecycle --------------------------------------------------------------------
        $window.Dispatcher.Add_UnhandledException({
            param($eventSender, $e)
            $null = $eventSender
            $e.Handled = $true
            [System.Windows.Input.Mouse]::OverrideCursor = $null
            Write-ActionLog -Message "Unhandled GUI error: $($e.Exception.Message)" -Level ERROR -Category 'GUI'
            [void](Show-GuiMessage -Message "Something went wrong: $($e.Exception.Message)" -Title 'Share Manager' -Icon Error)
        })
        $window.Add_Closing({
            param($eventSender, $e)
            $null = $eventSender
            if ((Test-GuiBusy) -or $script:FluentCommandRunning) {
                $e.Cancel = $true
                Show-FluentStatus -Message 'Wait for the current operation to finish, then close Share Manager.' -DurationMs 3500
                return
            }
            $script:GuiBusyChanged = $null
            Write-ActionLog -Message "User closed GUI" -Level INFO -Category 'Startup'
            $statusTimer.Stop()
            $searchDelay.Stop()
            $keepConnectedTimer.Stop()
        })
        # Reconnect dropped drives (opt-in): re-check now and then, quietly, while nothing else runs.
        $script:GuiKeepConnectedPending = @()
        $keepConnectedTimer = New-Object System.Windows.Threading.DispatcherTimer
        $keepConnectedTimer.Interval = [TimeSpan]::FromSeconds($script:KEEP_CONNECTED_INTERVAL_SECONDS)
        $keepConnectedTimer.Add_Tick({
            if ((Test-GuiBusy) -or $script:FluentCommandRunning) { return }
            if (-not (Get-PreferenceValue -Name 'KeepConnected' -Default $false -AsBoolean)) { return }
            Invoke-FluentCommand {
                $check = Invoke-GuiKeepConnectedCheck -Previous $script:FluentConnectionStates -OnStatus $guiStatus `
                    -Refresh { $null = Update-FluentShareList; $script:FluentConnectionStates }
                if ($check.Reconnected -gt 0) { Update-FluentShareList -Cached }
            }
        })
        $keepConnectedTimer.Start()
        # Open at once with "Checking..." rows, then check connections on the background runner.
        $window.Add_ContentRendered({
            # Take the front before the startup window closes, while Windows still allows it.
            $window.Activate() | Out-Null
            [void](Set-GuiForeground -Handle (New-Object System.Windows.Interop.WindowInteropHelper($window)).Handle)
            Complete-StartupSplash
            [void]$ui.ShareList.Focus()
            if ($script:FluentRows.Count -gt 0) {
                Show-FluentStatus -Message 'Checking connections...' -DurationMs 0
                Update-FluentShareList
                $ui.StatusText.Text = $script:FluentStatusSummary
            }
            $hint = Get-DesktopShortcutHint
            if ($hint) { Show-FluentStatus -Message $hint -DurationMs 8000 }
        })

        Write-StartupStep -Text 'Loading your shares'
        Update-FluentShareList -Cached
    } catch {
        Write-ActionLog -Message "Fluent interface could not be built: $_" -Level WARN -Category 'GUI'
        $script:FluentMainWindow = $null
        $script:GuiBusyChanged = $null
        return $false
    }

    Start-GuiRunner
    Write-StartupStep -Text 'Drawing the window'
    Hide-ConsoleWindow
    try {
        [void]$window.ShowDialog()
    } finally {
        [System.Windows.Input.Mouse]::OverrideCursor = $null
        $script:FluentMainWindow = $null
        $script:GuiBusyChanged = $null
        Stop-GuiRunner
    }
    return $true
}

#endregion
