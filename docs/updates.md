# Updates

Share Manager does not check for updates on its own. Check when you want to: **Help > Check for
Updates** in the window, or `U` in the CLI.

## What happens

1. Share Manager asks GitHub for the latest stable release and compares versions. Older or equal
   versions are never installed.
2. If there is a newer version, it shows the version and asks whether to install it.
3. It downloads `Share_Manager.ps1` from the release and checks it before using it: GitHub's
   SHA-256 checksum, the file size, that it is valid PowerShell with the expected functions, and
   that its version matches the release.
4. It replaces the script and keeps the previous one beside it as
   `Share_Manager.ps1.<date>.<id>.bak`.
5. The new version runs once in the background to refresh the files it generates, such as the
   AutoMap logon script, and Share Manager offers to restart.

If anything fails, the current script stays in place. The folder that holds the script must be
writable. Your shares, passwords and logs in `%APPDATA%\Share_Manager` are not touched.

The checksum protects against a damaged or altered download from GitHub; it is not an
independent signature. A release without a checksum must be downloaded by hand.

## Roll back

Close Share Manager, then rename the `.bak` file back to `Share_Manager.ps1` (replace the newer
one). Backups older than 90 days are cleaned up, keeping at least the newest two, so copy a
backup elsewhere if you want to keep it.

## Privacy

An update check sends one request to GitHub, and installing downloads the file from GitHub. No
shares, usernames, passwords or logs are sent. GitHub sees normal connection details such as
your IP address.

## Cleanup of old files

At normal startup Share Manager removes old log archives and updater backups. It keeps the
newest two of each kind and everything less than 90 days old. Only files Share Manager created
itself are considered; your configuration, passwords, exports and unknown files are never
removed.

To see what would be removed without removing anything:

```powershell
.\Share_Manager.ps1 -CleanupData
```

To remove those files now, add `-ApplyCleanup`. Both commands exit without opening a window or
menu.
