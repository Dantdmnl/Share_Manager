# Backup and restore

A configuration backup contains your shares and preferences. It does not contain passwords, so
it is safe to keep on a USB stick or another PC. Open **Backup & Restore** in the window, or `B`
in the CLI.

## Export

Choose **Export** and pick a location. The file is plain JSON with your share names, paths,
drive letters, usernames and preferences.

## Import

Choose **Import** and select a backup. You then choose how to combine it with what you have:

| Mode | Result |
| --- | --- |
| **Merge** | Adds the shares from the backup. A share with the same drive letter or path as an existing one updates that share instead of creating a duplicate. |
| **Replace** | Replaces all your shares and preferences with the backup. |

Before a **Replace**, Share Manager saves a copy of the current configuration as
`%APPDATA%\Share_Manager\shares_preimport_<date>.json`, so you can go back by importing that
file. A merge keeps your existing preferences.

Imported shares ask for their password the first time they connect, unless a password for that
username is already saved.

## Moving to a new PC

1. On the old PC, export a configuration backup.
2. On the new PC, [install Share Manager](getting-started.md) and choose **Restore a backup** in
   first setup (or import it later).
3. Connect each share once and enter its password. Passwords cannot be moved, because Windows
   encrypts them for one account on one PC; see [Credentials](credentials.md#back-up-passwords).
