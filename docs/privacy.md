# Privacy and data

Share Manager stores everything locally in your Windows profile. It has no telemetry and no
account. This page lists what it keeps, where, and how to remove it.

## What is stored

| File in `%APPDATA%\Share_Manager` | Contents |
| --- | --- |
| `shares.json` | Your shares (name, path, drive letter, username, category, description, enabled, favorite), connection statistics, and preferences |
| `creds.json` | One entry per username with its password, encrypted with Windows DPAPI |
| `Share_Manager.log`, `Share_Manager.events.jsonl` | What Share Manager did; see [Logs](#logs) |
| `LogonScript.log`, `LogonScript.events.jsonl` | AutoMap results at logon |
| `Share_Manager_AutoMap.ps1` | The AutoMap logon script, when reconnect at logon is on |
| `creds_backup_<date>.json` | Password backups you exported (still DPAPI-encrypted) |
| `shares_preimport_<date>.json` | Copy of your configuration made before a replacing import |

When reconnect at logon is on, `Share_Manager_AutoMap.cmd` in your Startup folder
(`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`) starts AutoMap. A desktop shortcut is
only created when you ask for it.

## Passwords

- Passwords are encrypted with the Windows Data Protection API (DPAPI). Only your Windows account
  on this PC can decrypt them.
- They are never written to a log, a configuration export or a message, at any log level.
- When you connect, Windows uses them to sign in to the file server. For reconnect at logon they
  are also saved in Windows Credential Manager for that server.
- They are handed to Windows directly, never on a command line where other programs could read
  them.
- Remove them at any time in the [Credential Center](credentials.md#remove-a-password).

## Logs

At the default level (`INFO`) logs record what happened (startup, adding or connecting a share,
results and errors) without usernames, share paths or computer names. Each run gets a random
session ID so events can be grouped without identifying you. Where a message would still contain
such details, for example in an error from Windows, they are replaced by placeholders such as
`<network path>`, `%USERPROFILE%`, `<user>` and `<computer>`.

The `DEBUG` level adds usernames, paths, computer names and connection details. It is off unless
you set `$MANUAL_LOG_LEVEL = 'DEBUG'` in the script; use it only while troubleshooting.

Logs rotate after 30 days or 5 MB. Old archives are cleaned up as described in
[Updates](updates.md#cleanup-of-old-files).

## Network traffic

- **Your file servers**: connecting sends your username and password to the server, as any drive
  mapping does.
- **GitHub**: only when you check for updates or install one. No shares, usernames, passwords or
  logs are sent; GitHub sees ordinary connection details such as your IP address.

Nothing else leaves your PC.

## Your control over the data

| You want to | How |
| --- | --- |
| See what is stored | Open the files above; passwords stay encrypted. |
| Correct something | Edit the share in Share Manager. |
| Take your data elsewhere | Export a [configuration backup](backup-and-restore.md); it contains no passwords. |
| Stop reconnecting at logon | Turn off reconnect at logon in [Preferences](preferences.md); the logon script is removed. |
| Avoid contact with GitHub | Do not use **Check for Updates**. |
| Delete everything | See [Start over](troubleshooting.md#start-over). |

Share Manager processes this data only to map network drives for the signed-in user. Questions
can be raised as an [issue on GitHub](https://github.com/Dantdmnl/Share_Manager/issues) with
"Privacy" in the title. Never include passwords or other secrets in an issue.
