# Share Manager

Map and manage network shares on Windows from a window or the command line. Share Manager keeps
your shares and passwords in one place, reconnects them when you sign in, and needs no
administrator rights. It is a single PowerShell script.

![The Share Manager window](docs/assets/gui.png)
![The Share Manager CLI](docs/assets/cli.png)

- **Script version:** 2.7.1
- **Documentation:** [dantdmnl.github.io/Share_Manager](https://dantdmnl.github.io/Share_Manager/)
  (also readable in [`docs/`](docs/index.md))
- **Release history:** [CHANGELOG.md](CHANGELOG.md)

## Features

- **Many shares**, each with its own drive letter, username, category and favorite star.
- **Passwords encrypted by Windows** (DPAPI) and shared per username, so one change updates every
  share that uses it.
- **Reconnect at logon**, with retries for networks and VPNs that start late, and optional
  reconnection of drives that drop while Share Manager is open.
- **Two interfaces with the same actions**: a window (Windows 11 style on PowerShell 7.5+, or
  Windows Forms) and a keyboard-driven CLI.
- **Backups** of your configuration without passwords, with merge or replace on import.
- **Verified updates** from GitHub releases, only when you ask, with a rollback copy.
- **Private by default**: no telemetry, logs without personal data unless you enable debugging.

## Quick start

1. Download `Share_Manager.ps1` from the [latest release](https://github.com/Dantdmnl/Share_Manager/releases/latest).
2. Right-click it and choose **Run with PowerShell**.
3. Add your first share in the setup window, then create a desktop shortcut from **Preferences**.

Needs Windows 10 or 11 with Windows PowerShell 5.1; PowerShell 7.5+ is optional for the
Windows 11 style. If scripts are blocked, see
[Getting started](docs/getting-started.md#2-run-it).

## Documentation

| Topic | Page |
| --- | --- |
| Install and first setup | [Getting started](docs/getting-started.md) |
| Add, connect and organize shares | [Working with shares](docs/shares.md) |
| Passwords | [Credentials](docs/credentials.md) |
| Window and CLI | [The window (GUI)](docs/gui.md), [Using the CLI](docs/cli.md) |
| Every option | [Preferences](docs/preferences.md) |
| Backups, updates, problems | [Backup and restore](docs/backup-and-restore.md), [Updates](docs/updates.md), [Troubleshooting](docs/troubleshooting.md) |
| What is stored and where | [Privacy and data](docs/privacy.md) |
| Coming from an old version | [Upgrading from older versions](docs/migration.md) |

## Contributing

The source lives in `src/` and is built into `Share_Manager.ps1` with `scripts/build.ps1`;
`scripts/check.ps1` runs the same checks as CI. See [CONTRIBUTING.md](CONTRIBUTING.md) and
[Development](docs/development.md).

## License

MIT. See [LICENSE](LICENSE). Developed by **Dantdmnl**.
