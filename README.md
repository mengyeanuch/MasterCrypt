# MasterCrypt

MasterCrypt is a local-first desktop password manager built with Python and PySide6.
It stores credentials and groups in one encrypted `.mcvault` file using Argon2id and
AES-256-GCM. The app does not use cloud sync, telemetry, favicon downloads, breach
checks, or automatic updates.

> **Educational prototype:** automated tests cover the main workflows, but the project
> has not received an independent security audit. There is no password recovery.

## Installation

### Requirements

- Python 3.11 or newer.
- A desktop session.
- Windows 11 with Windows Hello configured for Hello unlock.
- A filesystem that supports same-directory atomic replacement and hard links.

The project has been manually checked on Windows with Python 3.13. Linux and macOS
should run the core UI but have not been manually verified here.

### Windows

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python src/main.py
```

### Linux or macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python src/main.py
```

Dependencies are pinned in `requirements.txt`: PySide6, `cryptography`, `argon2-cffi`,
and pytest.

## Quick Start

1. Choose **Create vault…** and select a new `.mcvault` file.
2. Use a strong, unique master password. It must be at least 12 characters; 16+ or a
   passphrase is recommended. It cannot be reset.
3. Choose **New entry** and enter a title, username, password, and optional URL.
4. Press **Save**.
5. Use **Lock** or `Ctrl+L` when finished.

## Features

### Vault

- Create and open encrypted vaults with a master password.
- Enforce a strong master password policy: at least 12 characters, or 16+ characters /
  a passphrase for lowercase-only choices, with common and repetitive passwords rejected.
- Native v2 vaults wrap a random data key with an Argon2id-derived key.
- Older v1 vaults remain readable and upgrade after a verified backup when the master
  password is changed.
- Change the master password in **Settings → Security settings**.
- Save atomically with revision checks and conflict recovery.

### Credentials

- Add, edit, delete, and search entries.
- Search title, username, URL, and tags.
- Organize entries into nested groups and Favorites.
- Copy usernames, passwords, and URLs with automatic clipboard expiry.
- Generate passwords or six-word passphrases.
- Save existing attachments from the entry menu.

### Security and locking

- AES-256-GCM encryption with Argon2id key derivation.
- Automatic lock after inactivity: 2 minutes by default, with 1–15 minute choices.
- Windows session lock and suspend also lock the vault.
- Optional 6–12 digit session PIN after master-password or Hello authentication.
- Optional Windows Hello quick unlock for the session or remembered on the Windows account.
- **Lock** keeps session quick unlock available. **Fully lock** clears it and requires the
  master password.

### Backups and import/export

- Create encrypted backups manually or on a schedule.
- Import from:
  - MasterCrypt portable JSON
  - CSV
  - Bitwarden JSON
  - Proton Pass JSON/ZIP
  - 1Password 1PUX
  - KeePass KDBX through the KeePassXC CLI
- Export encrypted portable JSON or explicitly confirmed plaintext CSV.
- Preview imports and choose how to handle duplicates.

### Optional extras

- Chrome/Edge browser integration through the `browser/` extension.
- Offline release verification with Ed25519 signatures.

See [MasterCrypt feature overview](docs/MasterCrypt_overview.md) for more detail.

## Optional Setup

### Browser integration

1. Open Chrome/Edge's Extensions page and enable **Developer mode**.
2. Choose **Load unpacked** and select the `browser/` folder.
3. Copy the extension ID.
4. Unlock the vault and click the browser badge in MasterCrypt.
5. Choose **Set up Chrome or Edge…**, select the browser, and paste the extension ID.
6. Enable **Allow browser connections**, save, then connect from the extension popup.

Command-line host setup:

```powershell
python src/install_browser_host.py EXTENSION_ID --browser chrome
```

### KeePass import

Install `keepassxc-cli`, then use **Vault → Import records…**. KeePass import supports
KDBX 3.1, 4.0, and 4.1 with a password, key file, or both.

### Release verification

```powershell
python src/update_verify.py METADATA SIGNATURE PACKAGE `
  --trusted-key-hex KEY `
  --installed-version VERSION
```

This checks an Ed25519 signature over release metadata, the package version, size, and
SHA-256 digest. It does not download or install updates.

## Security Notes

- The master password cannot be recovered.
- MasterCrypt cannot protect against malware, keyloggers, a compromised operating
  system, or captured process memory.
- Clipboard history and other applications may keep copied values.
- Plaintext CSV exports are readable and may leave copies on disk.
- Deleted entries and prior versions are kept in encrypted history fields, but this
  version has no Trash or Restore screen.
- Browser integration and Windows Hello still need manual smoke tests on a configured
  Windows/browser environment.
- The project has not received an independent security audit.

## Testing

```powershell
python -m pytest
```

The suite currently has 145 tests. CI also runs the JavaScript syntax check, `pip-audit`,
and `gitleaks` through `.github/workflows/verify.yml`.

If pytest cannot access its temporary or cache directory:

```powershell
New-Item -ItemType Directory -Force .test-tmp
python -m pytest --basetemp=.test-tmp/local-run -p no:cacheprovider
```

## Documentation

- [MasterCrypt feature overview](docs/MasterCrypt_overview.md)
