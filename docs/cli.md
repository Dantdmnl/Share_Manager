# Using the CLI

The CLI is a menu in the terminal. It offers the same actions as the window and works well over
remote sessions and on PCs without PowerShell 7.

When the window cannot open, as in a remote PowerShell session, over SSH, in a scheduled task
without a desktop or on Windows Server Core, Share Manager says why and starts the CLI instead. It
also saves CLI as the startup mode; change it back with **Start in** in
[Preferences](preferences.md#startup).

![The Share Manager CLI main menu](assets/cli.png){ loading=lazy }

## Main menu

Press the key shown next to an action, then `Enter`. `Esc` at the main menu quits.

| Key | Action |
| --- | --- |
| `1` | Add a share |
| `2` | Manage shares: browse, connect, edit, remove, enable or disable |
| `3` | Status of all shares |
| `C` / `D` / `N` | Connect all / Disconnect all / Reconnect all |
| `P` | [Preferences](preferences.md) |
| `K` | [Credentials](credentials.md) |
| `B` | [Backup and restore](backup-and-restore.md) |
| `L` | Logs: open the log file or search events |
| `U` | [Check for updates](updates.md) |
| `G` | Switch to the window |
| `H` | Help |
| `O` | Open this documentation in your web browser |
| `Q` | Quit |

You can also type command names, or the start of one: `status`, `stat`, `pref`. Commands that
act on all shares need the word `all`, such as `connect-all`, `disconnect-all`,
`reconnect-all`, or short forms like `con a`. Type `help` to list them, or `docs` to open this documentation.

## Manage shares

| Keys | Action |
| --- | --- |
| Arrow keys | Move between shares |
| `Enter` | Open the share's details and actions |
| `Space` | Select or unselect a share for a bulk action |
| `/` | Search |
| `?` | Show more keys |
| `:` | Switch to the numbered menu |
| `Esc` | Back |

Actions for selected shares appear once you select one. Actions that affect several shares, or
that enable or disable shares, show the list and ask for confirmation. Search matches text
literally. Disabled shares cannot be connected until you enable them.

If the console cannot read single key presses (for example when input is redirected), the
numbered menu is used automatically.

## Preferences and Credentials

**Preferences** (`P`) lists every option with its current value. Press its number to change it:
on/off options switch at once, timeouts ask for a number, **Start in** cycles through CLI,
GUI and Ask each time, and **Style** sets the look of the GUI window. `Esc` goes back.

**Credentials** (`K`) lists the saved usernames and how many shares use each. Press `A` to add
or change a password, `R` to remove one (after confirmation), `E` to export a backup and `I` to
import one.

## Prompts

- `Esc` cancels a text or password prompt and goes back.
- Passwords are shown as `*` while you type.
- When adding a share, `Enter` or `Esc` at the password prompt returns to the review screen
  with what you entered so far.
