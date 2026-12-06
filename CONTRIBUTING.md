# Contributing to Share Manager

Thank you for helping. Bug reports and feature ideas are welcome as
[issues](https://github.com/Dantdmnl/Share_Manager/issues); include the steps to reproduce,
your Share Manager version and, if useful, a screenshot. Never include passwords or real server
names.

## Changing the code

The full guide is [Development](docs/development.md). In short:

1. Fork the repository and create a branch.
2. Edit the parts in `src/`, not `Share_Manager.ps1`, then build:

   ```powershell
   .\scripts\build.ps1
   ```

   Edited `Share_Manager.ps1` directly? `.\scripts\build.ps1 -FromScript` copies the change back
   to `src/`.
3. Run the same checks as CI:

   ```powershell
   .\scripts\check.ps1
   ```

4. Test the CLI and both GUIs where your change applies.
5. Record the change under `Unreleased` in `CHANGELOG.md` and update `docs/` when behavior
   changes.
6. Open a pull request that explains what changed and why.

## Pull request checklist

- [ ] Changed `src/` and committed the rebuilt `Share_Manager.ps1`
- [ ] `.\scripts\check.ps1` passes, with no new analyzer warnings
- [ ] CLI, Windows Forms and Windows 11 style tested where affected
- [ ] New preferences added to the defaults and the `Import-AllShares` backfill
- [ ] No usernames, paths or computer names logged above `DEBUG`
- [ ] `CHANGELOG.md` and `docs/` updated

## Code of Conduct

Please follow the [Code of Conduct](CODE_OF_CONDUCT.md) in all interactions.
