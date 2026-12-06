# Credentials

Share Manager saves passwords per username, not per share. When two shares on the same NAS use
the account `nas\anna`, they share one saved password, and changing it once updates both.

## Where passwords are kept

Passwords are stored in `%APPDATA%\Share_Manager\creds.json`, encrypted with the Windows Data
Protection API (DPAPI). Only your Windows account on this PC can decrypt them: another user, or
the same file copied to another PC, cannot. Passwords are never written to logs or to
configuration backups.

## Add or change a password

- **While adding or editing a share**, Share Manager asks for a password when the username has
  none saved yet. If one is saved, you choose **Use saved password** or **Replace password**.
- **Change password...** in the edit dialog (or `/password` at the username prompt in the CLI)
  replaces it straight away. This change is saved even if you then cancel the share dialog.
- **Credential Center** (window: `Ctrl+Shift+K`; CLI: `K`) lists all saved usernames. From
  there you can add, change or remove passwords. The CLI also shows how many shares use each.

Replacing a password used by several shares asks for confirmation first and lists those shares.
They use the new password from their next connection; drives that are already connected stay
connected.

## Remove a password

Remove it in the Credential Center. Shares that use that username stay saved and ask for the
password again on their next connection.

## Back up passwords

The Credential Center can export the encrypted passwords to
`%APPDATA%\Share_Manager\creds_backup_<date>.json` and import them again, either merged with the
saved ones or replacing them. Because of DPAPI, such a backup only works for the same Windows
account on the same PC. On a new PC, restore your [share configuration](backup-and-restore.md)
and enter the passwords again.

## Older versions

Versions before 2.0 used a different encryption with a key file (`key.bin`). Share Manager
converts those passwords automatically and then deletes the old files; see
[Upgrading from older versions](migration.md).
