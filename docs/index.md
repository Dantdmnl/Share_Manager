# Share Manager

Share Manager maps the network shares you use every day, such as folders on a NAS or file
server, to drive letters. It keeps your shares and passwords in one place, reconnects them
when you sign in, and works from a window or from the command line. It is a single
PowerShell script and needs no administrator rights.

![The Share Manager window with a list of shares and their connection status](assets/gui.png#only-light){ loading=lazy }
![The Share Manager window with a list of shares and their connection status](assets/gui-dark.png#only-dark){ loading=lazy }

## What do you want to do?

| Your situation | Start with |
| --- | --- |
| I want to install Share Manager and add my first share | [Getting started](getting-started.md) |
| I want to add, edit, connect or organize shares | [Working with shares](shares.md) |
| I want to change or remove a saved password | [Credentials](credentials.md) |
| I prefer the keyboard and a terminal | [Using the CLI](cli.md) |
| I want to know what an option does | [Preferences](preferences.md) |
| I want drives back after a restart | [Reconnect at logon](shares.md#reconnect-at-logon) |
| I am moving to another PC or want a backup | [Backup and restore](backup-and-restore.md) |
| Something does not work | [Troubleshooting](troubleshooting.md) |
| I want to check that my PC is supported | [Requirements](requirements.md) |
| I do not recognize a term | [Terms explained](glossary.md) |

## How it works

- **Shares** are saved in your profile, under `%APPDATA%\Share_Manager`. Nothing is sent
  anywhere except to your own file servers, and to GitHub when you check for updates.
- **Passwords** are encrypted with Windows (DPAPI), so only your Windows account on this PC
  can read them. Several shares can use the same username and password.
- **Two interfaces** offer the same actions: a window (GUI) and a menu in the terminal (CLI).
  You choose which one opens at startup, and you can switch at any time.

## Which version?

These pages follow the `main` branch, so a feature can appear here shortly before it is
released. The [changelog](https://github.com/Dantdmnl/Share_Manager/blob/main/CHANGELOG.md)
lists what changed in each version. Your version is shown in the title bar and the CLI header.
