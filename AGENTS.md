# Working on Share Manager

These instructions apply to the entire repository.

## Repository map

- `src/` holds the source as numbered parts, one `#region` each. `scripts/build.ps1` joins them into `Share_Manager.ps1`. Edit `src/`, then build; after an edit to `Share_Manager.ps1`, run `scripts/build.ps1 -FromScript`. Commit both.
- `Share_Manager.ps1` is the shipped file. Users download it and the updater installs it from the release asset, so it stays a single self-contained script with embedded XAML.
- `Debug/` contains the Pester suite (`Share_Manager.Tests.ps1`), the runners and the GUI smoke tests. `scripts/check.ps1` runs them like CI does.
- `docs/` is the user and contributor documentation, built with Zensical (`zensical.toml`, `.github/workflows/docs.yml`). `docs/development.md` lists the parts and coding guidelines. Update the matching page when behavior or labels change; the strict build rejects broken links and anchors.
- `CHANGELOG.md` records changes under `Unreleased`.
- Change the version only with `scripts/set-version.ps1 -Version x.y.z`; it updates the header, `README.md` and `CHANGELOG.md` together. Releases are published by CI from a pushed `V<version>` tag (see `docs/releases.md`); never move a published tag.

## Constraints

- Windows PowerShell 5.1 is the baseline: scripts must be ASCII-only with CRLF line endings (5.1 reads files without a BOM as ANSI). PowerShell 7 must keep working too; the Fluent GUI needs 7.5+.
- Two GUIs share one set of actions (`src/11-gui-actions.ps1`): WinForms everywhere, Fluent (WPF) on PowerShell 7.5+. Dialog functions hand over to their Fluent versions when `$script:GuiFlavor -eq 'Fluent'`. Change both when behavior changes.
- Network work in the GUI goes through the background runner (`Invoke-GuiRunner`) so the window stays responsive. Tests that replace functions set `$script:GuiRunnerMode = 'Inline'`.
- Passwords stay `SecureString` and are stored with DPAPI (`ConvertFrom-SecureString` without `-Key`). Never log usernames or paths above `DEBUG`.
- Read config through `Get-CachedConfig` and preferences through `Get-PreferenceValue`; add new preferences to the defaults and the import backfill.

## Verify

- Run `.\scripts\check.ps1`. Regression tests run in Windows PowerShell 5.1 with Pester 3.4 or 4.x; the Fluent smoke test needs PowerShell 7.5+.
- For GUI changes, check both interfaces and both 100% and higher display scaling. For CLI changes, check Windows Terminal and the classic console.
