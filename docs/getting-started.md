# Getting started

This page takes you from download to a connected drive. It takes about five minutes.

## Requirements

- Windows 10 or 11 with Windows PowerShell 5.1 (included in Windows).
- A share you can reach, such as `\\nas\photos` or `\\192.168.1.100\share`, and its username and password.
- Optional: PowerShell 7.5 or later for the Windows 11 style window. Share Manager offers to
  install it for you; see [The window (GUI)](gui.md#windows-11-style-and-powershell-7).

[Requirements](requirements.md) has the details, including the network access Share Manager
needs.

## 1. Download

1. Open the [latest release](https://github.com/Dantdmnl/Share_Manager/releases/latest).
2. Download `Share_Manager.ps1` and save it in a folder where it can stay, for example
   `Documents\Share Manager`. Moving it later is fine; see [Add a desktop shortcut](#4-add-a-desktop-shortcut).

## 2. Run it

Right-click `Share_Manager.ps1` and choose **Run with PowerShell**.

If Windows refuses to run scripts, allow scripts for your account once. Open PowerShell and run:

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
Unblock-File -Path "$env:USERPROFILE\Documents\Share Manager\Share_Manager.ps1"
```

Adjust the path to where you saved the script. `Unblock-File` removes the "downloaded from the
internet" mark that `RemoteSigned` would otherwise block.

The first time, Share Manager asks whether to start in the **CLI** (terminal menu) or the
**GUI** (window). You can change this later under [Preferences](preferences.md#startup).

## 3. First setup

The setup window lists what you can do. You can do these in any order and as often as you like:

- **Add a share**: enter the path (for example `\\nas\photos`), a drive letter and the
  username. Share Manager asks for the password and tries to connect.
- **Restore a backup** from an earlier export. Backups do not contain passwords, so you are
  asked for them when a restored share first connects.
- **Preferences**: change options such as [reconnect at logon](shares.md#reconnect-at-logon)
  before you start.

Choose **Finish Setup** when you are done. You can finish without any shares. If you close the
window early, the shares you added are kept and setup opens again next time.

In the CLI the steps are the same: add a share, restore a backup, or start empty.

## 4. Add a desktop shortcut

Open **Preferences** and choose **Create** under **Desktop shortcut**. The shortcut opens
Share Manager in the mode you chose. If you move the script later, the button changes to
**Update** and the window reminds you at startup.

## Next steps

- [Working with shares](shares.md): connect, edit, organize and search.
- [Reconnect at logon](shares.md#reconnect-at-logon): get your drives back after a restart.
- [Using the CLI](cli.md) if you prefer the keyboard.
