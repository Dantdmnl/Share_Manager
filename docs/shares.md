# Working with shares

A share is a folder on another computer, written as `\\server\folder`. Share Manager saves
each share with a name, a drive letter and a username, and maps it to that letter when you
connect.

## Add a share

In the window choose **Add** (or press `Ctrl+N`). In the CLI press `1`.

| Field | What to enter |
| --- | --- |
| Name | How the share appears in the list and, by default, in Explorer, for example `Photos`. |
| Path | `\\server\folder`, for example `\\nas\photos` or `\\192.168.1.100\share`. Other forms are corrected for you: `192.168.1.100\share`, forward slashes, `smb://` and `file://` links, and extra or missing backslashes. |
| Drive letter | A free letter. The list shows which letters are in use and by what. |
| Username | The account on the server, for example `nas\anna` or `anna`. Saved usernames are offered. |
| Category, description | Optional, to organize the list. |

Share Manager cleans up common typing mistakes in the path: surrounding spaces and quotes are
removed, and a missing `\\` or an extra dot in an IP address is offered as a correction that
you confirm. When you save, it asks for the password if none is saved yet for that username,
and then tries to connect. If the connection fails, the share stays saved so you can try again.

## Connect and disconnect

- **One share**: double-click it or press `Enter` in the window. In the CLI open
  **Manage shares** (`2`), move to the share, press `Enter` and choose the connect action.
- **All shares**: **Connect all** (`Ctrl+Shift+A`), **Disconnect all** (`Ctrl+D`), or in the
  CLI `C`, `D` and `N` (reconnect all).

Connecting runs in the background, so the window stays usable. A thin progress bar shows while
it works, and actions that would conflict are disabled until it is done.

Disabled shares are skipped by bulk actions and at logon. Enable or disable a share from its
context menu (right-click) or in the CLI **Manage shares** screen.

## Edit or remove

Right-click a share and choose **Edit** or **Remove**, or use **Manage shares** in the CLI.
Ordinary edits keep the saved password. To change the password, choose **Change password...**
in the edit dialog, or type `/password` at the username prompt in the CLI. See
[Credentials](credentials.md) for what happens when several shares use the same username.

Removing a share from Share Manager does not delete anything on the server.

## Organize and search

- **Favorites**: star the shares you use most, then filter on favorites.
- **Categories**: General, Home, Work, Backups, Media and Projects are suggested; you can type
  your own.
- **Search** (`Ctrl+F`) matches name, path and drive letter. Search, category and favorites
  filters combine; `Ctrl+Shift+F` resets them.
- **Drive labels**: with **Sync share name to drive label** on, Explorer shows the share name
  instead of the server path.

## Reconnect at logon

Turn on **Map drive persistently (reconnect at logon)** in [Preferences](preferences.md). Share
Manager then installs a small startup script (AutoMap) for your account. At each logon it:

- connects every enabled share with its saved password;
- retries a share that is not reachable yet up to three times, 30 seconds apart, for example
  while Wi-Fi or a VPN starts;
- checks that the drive can actually be opened before it reports success.

AutoMap writes its progress to `%APPDATA%\Share_Manager\LogonScript.log`. If a share still
fails, see [Troubleshooting](troubleshooting.md#drives-do-not-come-back-after-a-restart).

AutoMap runs once at logon. For connections that drop later, for example after sleep or when a
VPN reconnects, also turn on **Reconnect dropped drives while open**: while Share Manager is
open, it checks every two minutes and quietly reconnects drives that dropped. Drives you
disconnect yourself stay disconnected.

## Connection history

Each share remembers when it last connected and how often. In the window, hover over a share to
see it. The log keeps every attempt; see [Troubleshooting](troubleshooting.md#logs).
