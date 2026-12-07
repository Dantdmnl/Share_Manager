# Development

This page is for people who change Share Manager itself. To report a bug or suggest a feature,
open an [issue](https://github.com/Dantdmnl/Share_Manager/issues).

## Setup

- Windows with Windows PowerShell 5.1. PowerShell 7.5+ is needed to run the Windows 11 style
  window and its smoke test.
- [Pester](https://pester.dev/) 3.4 or 4.x and PSScriptAnalyzer:
  `Install-Module Pester -RequiredVersion 4.10.1 -Scope CurrentUser -SkipPublisherCheck` and
  `Install-Module PSScriptAnalyzer -Scope CurrentUser`.
- Recommended: VS Code with the PowerShell extension.

## Source layout

Share Manager ships as one file, `Share_Manager.ps1`, because users and the updater download a
single script. The source lives in `src/` as numbered parts; each part is one `#region`, and the
build joins them in file name order.

| Part | Contents |
| --- | --- |
| `00-header.ps1` | Help, parameters, version, paths and defaults |
| `01-updates-and-logging.ps1` | Updater, data cleanup, log rotation, `Write-ActionLog` |
| `02-share-config.ps1` | Shares and preferences (`Get-CachedConfig`, `Get-PreferenceValue`), import and export |
| `03-credentials.ps1` | DPAPI credential store, legacy migration, `Read-Password` |
| `04-desktop-shortcut.ps1` | Desktop shortcut status, create, update and remove |
| `05-network.ps1` | Share checks, mapping and Credential Manager through the Windows API, drive labels |
| `06-first-run.ps1` | First setup (CLI and Windows Forms) |
| `07-interface-host.ps1` | PowerShell 7 detection and install, choosing the GUI host |
| `08-credential-form.ps1` | Windows Forms password prompt |
| `09-cli.ps1` | CLI menus, Manage picker, AutoMap logon script |
| `10-winforms-dialogs.ps1` | Windows Forms dialogs and their layout helpers |
| `11-gui-actions.ps1` | Actions shared by both GUIs, background runner |
| `12-fluent.ps1`, `13-fluent-dialogs.ps1` | Windows 11 style (WPF) window and dialogs |
| `14-winforms.ps1` | Windows Forms main window |
| `15-entry-point.ps1` | Startup and mode selection |

Other folders: `Debug/` holds the Pester suite and smoke tests, `scripts/` the build and check
scripts, and `docs/` this documentation.

## Build

```powershell
.\scripts\build.ps1              # src/ -> Share_Manager.ps1
.\scripts\build.ps1 -FromScript  # Share_Manager.ps1 -> src/, after editing the built file
.\scripts\build.ps1 -Check       # fails when the two differ; CI runs this
```

Commit `src/` and the built `Share_Manager.ps1` together. The build refuses files that do not
parse or contain non-ASCII characters, and writes CRLF line endings: Windows PowerShell 5.1 reads
files without a byte order mark as ANSI. A new part needs a unique first line (`#region Title`)
and a number that puts it in the right place. Parts only define functions, apart from the
header, the log rotation call at the end of `01-updates-and-logging.ps1`, and the entry point.

## Checks

Run everything CI runs:

```powershell
.\scripts\check.ps1
.\scripts\check.ps1 -Only build,regression   # a subset
```

| Check | Runs |
| --- | --- |
| `build` | `scripts/build.ps1 -Check` and `scripts/set-version.ps1 -Check` |
| `syntax` | `Debug/test_syntax.ps1`: parser, AST, analyzer with `Debug/PSScriptAnalyzerSettings.psd1`, encoding |
| `regression` | `Debug/test_regression.ps1`: the Pester suite in Windows PowerShell 5.1, also when started from PowerShell 7 |
| `automap` | `Debug/test_automap.ps1`: AutoMap and its CMD launcher with test doubles; nothing is mapped and Credential Manager is not changed |
| `gui` | First-run and updater smoke tests in Windows Forms; `Debug/test_standard_gui.ps1` (the standard main window, Classic and Modern) in Windows PowerShell 5.1 and PowerShell 7; and `Debug/test_fluent_gui.ps1` in PowerShell 7.5+ when installed |

CI runs the same checks on every push; see [Releases and CI](releases.md).

## Guidelines

- **Both GUIs.** Windows Forms runs everywhere; the Windows 11 style (WPF) runs on PowerShell
  7.5+. Dialog functions hand over to their Fluent version when `$script:GuiFlavor -eq 'Fluent'`.
  Put shared behavior in `11-gui-actions.ps1` and change both interfaces together.
- **Keep the window responsive.** Network work in the GUI goes through `Invoke-GuiRunner`, which
  runs it in a background runspace that dot-sources the script with
  `$ShareManagerLibraryMode = $true`. Tests that replace functions set
  `$script:GuiRunnerMode = 'Inline'`.
- **Configuration.** Read with `Get-CachedConfig` (add `-Force` for fresh data) and save with
  `Save-AllShares -Config $config`, which also clears the cache. Read preferences with
  `Get-PreferenceValue -Name 'KeepConnected' -Default $false -AsBoolean` and write one with
  `Set-PreferenceValue -Name ... -Value ...`. Add a new preference to `New-DefaultSharesConfig`
  and to the backfill in `Import-AllShares`.
- **Windows Forms layout.** New dialogs use the layout helpers in `10-winforms-dialogs.ps1`
  (`New-GuiDialogLayout`, `New-GuiGroupBox`, `New-GuiFlowPanel`, `New-GuiDialogButton`) instead of
  pixel positions, and call `Enable-GuiFormScaling` before `ShowDialog()`.
- **Passwords** stay `SecureString` until they are passed to Windows, and are stored with DPAPI
  (`ConvertFrom-SecureString` without `-Key`).
- **Logging.** Use `Write-ActionLog`. Never log usernames, paths or computer names above `DEBUG`;
  log the event at `INFO` and the details at `DEBUG`:

  ```powershell
  Write-ActionLog -Message 'Removed a saved credential' -Category 'Credentials'
  Write-ActionLog -Message "Removed credential for $username" -Level DEBUG -Category 'Credentials'
  ```

- **Imports** detect duplicates by drive letter or path; merging must not create duplicates.
- **Text boxes** support `Ctrl+A`, and `Enter` moves on or submits.

## Pull requests

1. Fork the repository and create a branch.
2. Edit `src/`, run `.\scripts\build.ps1` and `.\scripts\check.ps1`.
3. Test the CLI and both GUIs where your change applies.
4. Record the change under `Unreleased` in `CHANGELOG.md`, and update these docs when behavior
   changes.

Please follow the [Code of Conduct](https://github.com/Dantdmnl/Share_Manager/blob/main/CODE_OF_CONDUCT.md).
