# Preferences

Open Preferences from the window (**Tools > Preferences**, or **More options > Preferences** in the Windows 11 style) or with `P` in the CLI. The window
and the CLI show the same options in the same order. The Windows 11 style window uses shorter
names: **Reconnect at sign-in**, **Reconnect dropped drives**, **Replace an existing mapping**,
**Show share names in Explorer**, **Reachability check** and **Connection timeout**.

## Connections

| Option | Default | What it does |
| --- | --- | --- |
| Map drive persistently (reconnect at logon) | Off | Installs AutoMap, which connects your enabled shares each time you sign in. See [Reconnect at logon](shares.md#reconnect-at-logon). |
| Reconnect dropped drives while open | Off | While Share Manager is open, checks every two minutes and reconnects drives that dropped, for example after sleep or a VPN change. Drives you disconnect yourself stay disconnected. |
| Auto-unmap on letter change | On | If the drive letter is already mapped when you connect, disconnects that mapping first. When you give a share a new letter, also disconnects the old one. When off, connecting to a letter in use stops with a message. |
| Sync share name to drive label | On | Shows the share name in Explorer instead of the server path. |

## Network timeouts

| Option | Default | Range | What it does |
| --- | --- | --- | --- |
| UNC probe timeout | 3 s | 1-30 s | How long to wait for a server to accept a file sharing connection before reporting it unreachable. Raise it for slow VPNs. |
| Net use timeout | 15 s | 5-120 s | How long a connection attempt may take. Raise it for slow VPNs. |

## Startup

| Option | What it does |
| --- | --- |
| Startup mode | **CLI**, **GUI**, or **Prompt** to ask each time (**Ask each time** in the CLI). |
| Desktop shortcut | Creates a `Share Manager` shortcut on your desktop. The button shows what is needed: **Create**, **Update** when the script has moved, **Use this copy** when the shortcut opens another copy, or **Remove**. The CLI shows the state instead, such as **Another copy** with the copy it opens, and what key `8` does. The shortcut uses PowerShell 7.5+ when it is installed, otherwise Windows PowerShell; after removing PowerShell 7, choose **Update**. On Windows 10 version 2004 and later it starts without a terminal window; with **Start in** set to CLI or **Ask each time**, Share Manager opens one itself. Shortcuts made by earlier versions are updated when the GUI opens. |

## Theme

**Classic** or **Modern**; with Modern, **Windows 11 style** uses the Fluent window when
PowerShell 7.5 or later is available. In the CLI, **Style** under **Window** cycles through Classic,
Modern and Windows 11. See [Themes](gui.md#themes). A theme change applies
after a restart; Share Manager offers to restart straight away.

## Where preferences are stored

Preferences are saved with your shares in `%APPDATA%\Share_Manager\shares.json`, so a
[configuration backup](backup-and-restore.md) includes them.
