# Troubleshooting

Find your problem below. If it is not listed, the [logs](#logs) usually say what went wrong.

## The script does not start

- **"running scripts is disabled on this system"**: allow scripts for your account once; see
  [Getting started](getting-started.md#2-run-it).
- **The window closes straight away**: open PowerShell, go to the script folder and run
  `.\Share_Manager.ps1`. The error then stays visible.
- **"The GUI is not available" and the CLI opens**: the window cannot be shown in this session
  (remote PowerShell, SSH, a scheduled task, or Windows Server Core). Share Manager then starts in
  the CLI from now on; at a normal desktop, set **Start in** back to GUI in
  [Preferences](preferences.md#startup).

## A share does not connect

| Message or symptom | What to do |
| --- | --- |
| Wrong username or password | Change the password (edit the share, **Change password...**). Check the username format the server expects, such as `nas\anna`. Share Manager tries a wrong password only once, so repeated attempts do not lock the account. |
| The server refused this account (locked out, disabled, password expired) | Sign in to the server or ask its administrator to unlock or renew the account, then connect again. |
| Access denied | The username and password are right, but this account has no permission for the share. Ask the server's administrator. |
| The server name was not found | Check the spelling of the server in the path, and that you are on the right network or VPN. Try the server's IP address: if that works, the network cannot look up the name. |
| The server does not answer | Check that the server is on, that you are on the right network or VPN, and that `\\server` opens in Explorer. On a slow VPN, raise the [network timeouts](preferences.md#network-timeouts). |
| The server is on, but does not accept file sharing connections | Turn on file sharing (SMB) on the server or NAS, and allow TCP port 445 in its firewall and in any firewall or VPN between you and the server. |
| Drive letter already in use | Turn on **Auto-unmap on letter change** to replace the existing mapping, or pick another letter. |
| Multiple connections to a server with different usernames | Windows allows one username per server. Use the same username for all shares on that server, or use the server's IP address for one of them. |

## My shares are gone and first setup starts

Share Manager could not read `shares.json`, for example after a typing error while editing it by
hand. It says so when it starts, and keeps your file as `shares.json.unreadable-<date>-<time>` in
`%APPDATA%\Share_Manager`; it does not overwrite it. To get your shares back:

- Restore a [backup](backup-and-restore.md), or
- close Share Manager, repair the kept file in a text editor (a JSON checker helps find the
  error), and rename it to `shares.json`.

If another program (antivirus, a sync client) holds the file, Share Manager does not save
changes until it can read the file again. Close Share Manager and start it again.

## Drives do not come back after a restart

1. Check that **Map drive persistently (reconnect at logon)** is on in
   [Preferences](preferences.md).
2. Open `%APPDATA%\Share_Manager\LogonScript.log`. Each logon adds a block that shows each drive
   and share name with the result. Server names, paths and usernames are left out of this log.
3. If the network starts late (VPN, Wi-Fi), AutoMap retries three times, 30 seconds apart. A VPN
   that connects later than that is not waited for; turn on **Reconnect dropped drives while
   open** and keep Share Manager open, or connect from Share Manager.
4. After an update, open Share Manager once normally (not as administrator) so the AutoMap script
   is regenerated.

AutoMap uses the passwords of the account that signs in. Copying `creds.json` from another
account or PC does not work.

## PowerShell 7 install reported as failed

Sometimes the installer finishes after Share Manager stops waiting, or PowerShell 7 is installed
in a folder that is not yet on your `PATH`. If PowerShell 7 opens normally, start Share Manager
again: it finds PowerShell 7 through the registry and switches to the Windows 11 style. If it
still reports a problem, the log line starting with `PowerShell 7 install finished` shows
winget's exit code and where Share Manager looked.

winget installs PowerShell 7.7 and later as an app package (MSIX), the way the Microsoft Store
does. Share Manager 2.7.0 and earlier did not recognize that kind of install: they reported the
install as failed (also with "no newer version was available" when you tried again) and kept the
standard window. Update Share Manager; nothing needs to be reinstalled.

## Logs

All logs are in `%APPDATA%\Share_Manager`:

| File | Contains |
| --- | --- |
| `Share_Manager.log` | What Share Manager did, readable as text |
| `Share_Manager.events.jsonl` | The same events in structured form, for searching |
| `LogonScript.log` | AutoMap progress and failures at logon |
| `LogonScript.events.jsonl` | Detailed AutoMap events |

In the CLI, `L` opens the log or searches events by category, level and count. Logs rotate
after 30 days or 5 MB.

By default the logs contain no usernames, share paths or computer names. To include them while
you troubleshoot, set `$MANUAL_LOG_LEVEL = 'DEBUG'` near the top of `Share_Manager.ps1`, reproduce
the problem, and set it back to `'INFO'`. See [Privacy and data](privacy.md).

## Start over

To remove all shares, passwords, logs and the AutoMap logon script, close Share Manager and run:

```powershell
Remove-Item -Path "$env:APPDATA\Share_Manager" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -Path "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup\Share_Manager_AutoMap.*" -Force -ErrorAction SilentlyContinue
```

This cannot be undone. Export a [backup](backup-and-restore.md) first if you may need your shares
again. The script itself stays, and first setup runs on the next start. Drives that are still
connected stay connected until you disconnect them or sign out.
