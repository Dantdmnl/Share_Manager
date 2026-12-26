# The window (GUI)

The window lists your shares with their drive letter, path and connection state. Right-click a
share for its actions, or use the menus and keyboard shortcuts below.

![The Share Manager window in the Windows 11 style](assets/gui.png#only-light){ loading=lazy }
![The Share Manager window in the Windows 11 style](assets/gui-dark.png#only-dark){ loading=lazy }

## Themes

Choose a theme in [Preferences](preferences.md#theme):

| Theme | Look |
| --- | --- |
| **Modern** with **Windows 11 style** (default) | The Windows 11 (Fluent) window. It follows your light or dark mode and accent colour, and adds instant search, a favorites filter, sortable columns and an empty state. Needs PowerShell 7.5 or later. |
| **Modern** without Windows 11 style | Explorer-style lists in the standard Windows look. Works without PowerShell 7. |
| **Classic** | The original Share Manager look. |

All themes offer the same actions. Without PowerShell 7.5, Modern automatically uses the
standard look:

![The Share Manager window in the standard Windows look](assets/gui-standard.png){ loading=lazy }

## Windows 11 style and PowerShell 7

The Windows 11 style needs PowerShell 7.5 or later on Windows 10 (1809) or later. Windows
includes only Windows PowerShell 5.1, so:

- **If PowerShell 7.5+ is installed**, Share Manager opens the window in it automatically, even
  when you started it from Windows PowerShell.
- **If it is missing or older**, Share Manager asks once, after first setup, whether to install
  or update it with `winget`. If you decline, **Windows 11 style** is turned off in Preferences;
  turning it back on asks again. You can also install it later with **Install PowerShell 7...**
  in Preferences. If `winget` is not available or the install fails, Share Manager offers to
  open Microsoft's download page.

After installing, restart Share Manager to use the new window. If an install is reported as
failed while PowerShell 7 does open, see
[Troubleshooting](troubleshooting.md#powershell-7-install-reported-as-failed).

## Keyboard shortcuts

Press `F1` in the window for this list.

| Keys | Action |
| --- | --- |
| `Ctrl+N` | Add a share |
| `Ctrl+F` | Search (`Esc` clears it in the Windows 11 style) |
| `F5` or `Ctrl+R` | Refresh connection states |
| `Ctrl+Shift+F` | Reset filters |
| `Enter` or double-click | Connect or disconnect the selected shares |
| `Ctrl+O` | Open the selected connected share in Explorer |
| `Ctrl+C` | Copy the paths of the selected shares |
| `Ctrl+A` | Select all visible shares |
| `Ctrl+Shift+A` | Connect all |
| `Ctrl+D` | Disconnect all |
| `Delete` | Remove the selected shares (after confirmation) |
| `Ctrl+Shift+K` | Credential Center |
| `Ctrl+L` | Switch to the CLI |

## Open a share or copy its path

Right-click a connected share and choose **Open in Explorer**, or press `Ctrl+O`, to open its
drive. **Copy path** (`Ctrl+C`) copies the network path, such as `\\nas\photos`, to paste in a
message or another program. With several shares selected it copies all paths, one per line. In the
standard look both are also in the **Shares** menu.

## Several shares at once

Select several shares with `Ctrl` or `Shift` and a click, or `Ctrl+A`. Right-click, or use the
**Shares** menu in the standard look, to connect, disconnect, enable, disable, add to or remove
from the favorites, or delete all of them at once. The menu shows how many shares an action
affects. Connect and disconnect skip disabled shares and end with a summary. `Enter` connects
the selected shares, or disconnects them when all of them are connected already.

## Greyed-out options

An option that cannot be used right now is greyed out:

- **Connect all** when every enabled share is connected, **Disconnect all** when none is.
- Actions in the share menu that do not fit the selection. **Edit** and **Open in Explorer** need
  exactly one share, and **Open in Explorer** a connected one.
- Actions that change shares, credentials or settings while Share Manager is connecting or checking
  shares. They come back when it is done. You can still search, filter, copy paths and open the logs.
- **Export credentials backup** when no credentials are saved.

## Help and documentation

To open this documentation in your web browser, choose **Documentation** in the **More options**
menu of the Windows 11 style, or **Open Docs** (also **Help > Documentation**) in the standard
look. If no browser opens, Share Manager shows the address.

## Switching to the CLI

Choose **File > Switch to CLI** or press `Ctrl+L`. The CLI opens in a console window, and its
`G` command brings you back. To change which one opens at startup, see
[Preferences](preferences.md#startup).
