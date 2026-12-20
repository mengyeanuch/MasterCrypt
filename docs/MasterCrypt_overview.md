# MasterCrypt Feature Overview

MasterCrypt is a local-first desktop password manager built with Python and PySide6.
It keeps credentials, groups, and settings in one encrypted `.mcvault` file. The app does
not use cloud sync, telemetry, favicon downloads, breach checks, or automatic updates.

This document describes the current features and their behavior. Installation and quick
start instructions are in the [README](../README.md).

## Vault Management

- Create a new vault with a master password.
- Open an existing vault or encrypted backup.
- Change the master password from **Settings → Security settings**.
- No password reset or recovery service exists.

Native v2 vaults use a random data key. The data key is wrapped with a key derived from
the master password using Argon2id. The vault payload is encrypted with AES-256-GCM.
Changing the master password re-wraps the same data key.

Legacy v1 vaults remain readable. They are upgraded to v2 when the master password is
changed, after an authenticated pre-migration backup is written beside the vault.

### Saving and Conflicts

- Saves use a restricted temporary file, `fsync`, validation, and atomic replacement.
- A writer lock and revision check prevent overwriting a vault that changed on disk.
- On a conflict, the app offers **Retry**, **Save encrypted copy**, or **Discard changes**.
- New vaults and new backups use hard links so they do not overwrite an existing file.

### Backups

- Create an encrypted backup manually from **Vault → Back up vault…**.
- Schedule encrypted backups to another folder from **Settings → Backup settings**.
- Scheduled backups keep the configured number of timestamped copies.
- Backups are validated by opening them before they are accepted.

## Credentials and Groups

- Add, edit, delete, and search credentials.
- Fields include title, username, password, URL, group, notes, and favorite state.
- Organize entries into nested groups and Favorites.
- Search matches title, username, URL, and tags.
- Selecting a group shows entries in that group and its descendants.
- The detail view provides **Copy**, **Open**, **Edit**, a favorite star, and a **⋯** menu.
- The **⋯** menu includes Copy website URL, Open website, Save attachment, and Delete.
- Shortcuts: `Ctrl+F` search, `Ctrl+N` new entry, `Ctrl+L` lock.

Deleting a group moves its direct entries to Ungrouped and promotes subfolders one level.
If a promoted folder name already exists, a suffix is added.

Deleted credentials and prior versions are kept in encrypted history/trash fields, but
this version does not expose a Trash or Restore screen. Tags, custom fields, and
attachments from older data or imports are preserved when editing, though the entry form
does not provide editors for them. Existing attachments can be saved to disk.

## Password Generator

The generator is available inside the password row and from the header.

- Length: 12–64 characters, default 20.
- Character classes: `a–z`, `A–Z`, `0–9`, and Symbols.
- Optional extended Unicode characters.
- Shows the available character pool.
- Guarantees at least one character from each enabled class.
- Uses `secrets` and `SystemRandom`.
- Six-word passphrase mode uses a local UTF-8 word list.

The word list must contain one word per line, 1,024–100,000 unique words, with no
whitespace inside a word. Words are joined with hyphens.

The backend supports custom and exclusion options for older generator rules, but the
current UI does not expose those controls. Passwords are stored without normalization.

## Clipboard and Capture Protection

- Copy usernames, passwords, or URLs from the entry view.
- Clipboard expiry is 30 seconds by default and configurable from 5 to 300 seconds.
- Locking clears clipboard values placed there by MasterCrypt.
- A private clipboard marker prevents the app from clearing someone else's value.
- **Settings → Protection and privacy** changes the clipboard expiry.
- On Windows, the app requests screen-capture exclusion with `SetWindowDisplayAffinity`.
- Capture tools that bypass display affinity can still capture the screen.
- Other platforms report capture protection as unavailable.

## Locking and Unlock

### Automatic Lock

- Default inactivity timeout: 2 minutes.
- Available choices: 1, 2, 5, 10, or 15 minutes.
- Windows session-lock and suspend messages also lock the vault.
- Unfinished forms are discarded when locking.

### Session PIN

- Optional 6–12 digit PIN, set during vault creation or in Security settings.
- A separate Argon2id key is derived from the PIN and a fresh salt.
- The vault data key is encrypted in memory with AES-GCM.
- Wrong PINs impose increasing delays: 2, 4, 8, and 16 seconds.
- Five failures clear session quick unlock and require the master password.
- The PIN is session-only and is erased when the vault is closed or fully locked.
- An ordinary lock keeps the PIN available for the current session.
- After a full lock or restart, configure a new PIN after unlocking with the master
  password or remembered Windows Hello.

### Windows Hello

- **This session:** verifies user presence and holds the key in memory protected with
  Windows `CryptProtectMemory`.
- **Remember on this Windows account:** stores a DPAPI-protected copy of the vault key in
  local settings. MasterCrypt still asks Windows Hello to verify before retrieving it.
- Enabling remembered Hello requires explicit risk acceptance because software running as
  the same Windows user may access the DPAPI key without the app's prompt.
- PIN and Windows Hello are alternative quick-unlock methods.
- Changing the master password clears remembered Hello and resets quick unlock.
- Older backups keep the password and key they were created with.

### Lock vs Fully Lock

| Action | Behavior |
|---|---|
| **Lock** | Keeps session quick unlock available. |
| **Fully lock** | Clears session PIN/Hello access and requires the master password. |

## Import and Export

| Format | Import or open | Export |
|---|---|---|
| Native `.mcvault` | Open v2 vaults, legacy v1 vaults, or encrypted backups | Full encrypted backup or scheduled backup |
| MasterCrypt portable JSON | Password-protected v1 envelope with active entries and groups | All active entries or selected entries |
| Generic CSV | UTF-8 with delimiter detection, column mapping, nested folders, timestamps, tags, favorites, and duplicate handling | Explicit plaintext export with selected columns and scope |
| Bitwarden JSON | Plaintext or compatible password-protected export using PBKDF2-SHA256 or Argon2id | — |
| Proton Pass | JSON, ZIP, or password-protected OpenPGP data through GnuPG on PATH | — |
| 1Password `.1pux` | Login, secure-note, and password categories | — |
| KeePass `.kdbx` | 3.1, 4.0, and 4.1 through the KeePassXC CLI with password, key file, or both | — |
| 1Password `.opvault`, KeePass 1 `.kdb` | Not supported | — |

### Portable JSON

- Uses the format marker `MasterCrypt portable export`.
- Envelope version is `1`.
- Uses Argon2id and AES-256-GCM with its own salt and password.
- Includes active entries, groups, custom fields, and attachments.
- Omits history, trash, and browser settings.

### CSV

- Recognizes common aliases for title, username, password, URL, group/folder, notes, tags,
  favorite, created time, and modified time.
- Uses `/` or `\` for nested folders.
- Supports up to 10,000 records.
- Preserves timestamps as supplied.
- During replacement, unmapped columns and blank password, username, URL, or timestamp
  values keep their saved values.
- Ambiguous matches are skipped and reported.
- Plaintext CSV remains readable after export and may leave copies on disk.
- Treat CSV files opened in a spreadsheet as untrusted because formulas may execute.

### KeePass

- Validates KDBX headers before processing.
- Calls `keepassxc-cli export --format xml` in a temporary folder.
- Uses a 30-second timeout and a 16 MiB output cap.
- Supports Argon2 limits up to 1,024 MiB memory, 256 iterations, and 64 lanes.
- Cipher support follows KeePassXC.

### Import Previews and Duplicates

Import previews report new, replaced, password-replaced, unchanged, skipped, ambiguous,
failed, and unsupported counts, plus any omitted features.

Duplicate policies:

- **Skip duplicates**
- **Keep both**
- **Replace matching entries**

## Browser Integration

The `browser/` folder contains a Manifest V3 extension for Chrome and Edge. It talks to
the native host `com.mastercrypt.browser` through Chromium native messaging. The host
relays requests through a user-scoped local socket to the running desktop app.

Basic setup:

1. Load the `browser/` folder as an unpacked extension.
2. Copy the extension ID.
3. Open MasterCrypt and click the browser badge.
4. Choose **Set up Chrome or Edge…**, select the browser, and paste the extension ID.
5. Enable **Allow browser connections** and save.
6. Open the extension popup and connect.

Command-line host setup:

```powershell
python src/install_browser_host.py EXTENSION_ID --browser chrome
```

Security behavior:

- Pairing stores a SHA-256 token digest in the vault and local settings.
- The token itself stays in browser storage.
- Requests require enabled connections, an unlocked vault, a matching token, and an
  allowed HTTPS hostname.
- The vault can store a blocked list and an optional allowlist.
- Fill and search match entries by exact normalized scheme and hostname.
- Optional `match_port` also requires a matching port.
- The extension injects only after confirming a top-level HTTPS document and an eligible
  form on the same origin.
- Desktop disconnect revokes local authorization even if an older vault copy contains the
  digest.
- Browser access never unlocks the desktop vault.
- Browser integration still needs a manual browser/platform smoke test.

## Release Verification

`src/update_verify.py` is an offline CLI for checking a release artifact.

It checks:

- An Ed25519 signature over the exact release metadata bytes.
- The metadata format, version, filename, size, and SHA-256 fields.
- That the package is newer than the installed version.
- That the package filename, size, and SHA-256 digest match.
- That the package was not changed during verification.

Example:

```powershell
python src/update_verify.py METADATA SIGNATURE PACKAGE `
  --trusted-key-hex KEY `
  --installed-version VERSION
```

On success it prints:

```json
{"verified_version": "0.2.0"}
```

It does not download or install updates. The trusted public key must come from a separate
trusted source, not from the same download folder as the package.

## Security and Limitations

- The master password cannot be recovered.
- MasterCrypt cannot defend against a compromised operating system, malware, keyloggers,
  or captured process memory.
- Python cannot guarantee complete memory erasure.
- Clipboard history or other applications may retain copied values.
- There is no rollback protection. An attacker who can replace the vault file can restore
  an older valid snapshot.
- Backups remain decryptable with the password they were created with.
- Remembered Windows Hello trades some local-account protection for convenience.
- Plaintext CSV exports are readable and may leave copies on disk.
- This version has no Trash or Restore screen.
- Automatic downloading and installing of updates is not implemented.
- Browser integration and Windows Hello need manual testing on a configured environment.
- The project has not received an independent security audit.
