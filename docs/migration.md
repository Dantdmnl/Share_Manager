# Upgrading from older versions

Share Manager upgrades your data automatically. This page explains what changes, in case you
want to check or you still use a very old version.

## From version 1.x

Version 1 managed one share with one password. Version 2.0 introduced several shares and
Windows (DPAPI) encryption.

| Old file | What happens |
| --- | --- |
| `config.json` (one share) | Converted to `shares.json`. The original is kept as `config.json.v1.backup`. |
| `cred.txt` (one password, AES) | The password is moved to `creds.json` with DPAPI, then the file is removed. |
| `key.bin` (AES key) | Used to read old passwords, then deleted once every password uses DPAPI. |

At startup Share Manager also converts AES-encrypted entries left in `creds.json` and in
password backups (`creds_backup_*.json`) in the data folder. `key.bin`, `cred.txt` and
`cred.txt.v1.backup` are deleted only when nothing needs them anymore. If an entry cannot be
read, nothing is deleted and the log (category `Migration`) says so.

Importing an old password backup later converts what it can and tells you which passwords to
enter again.

### Why DPAPI

| | Before 2.0 (AES + `key.bin`) | Since 2.0 (DPAPI) |
| --- | --- | --- |
| Key | A file next to the passwords | Managed by Windows for your account |
| Someone with a copy of both files | Can read the passwords | Cannot read them without your Windows sign-in |
| Another user on the same PC | Same key | Cannot read them |

## Newer settings

When Share Manager loads a configuration from an older version, it adds new settings with their
defaults, such as **Enabled** for each share or **Sync share name to drive label**. Settings that
never had an effect (`AutoReconnect`, `ReconnectInterval`) are removed; use
**Reconnect dropped drives while open** instead.

## Check the result

Open `%APPDATA%\Share_Manager\creds.json`. Every entry should have `"EncryptionType": "DPAPI"`:

```json
{
  "Entries": [
    { "Username": "nas\\anna", "Encrypted": "01000000d08c9ddf...", "EncryptionType": "DPAPI" }
  ]
}
```

## Using several PCs

Passwords cannot be copied between PCs or accounts. Export your
[configuration](backup-and-restore.md#moving-to-a-new-pc) on one PC, import it on the other and
enter the passwords there.
