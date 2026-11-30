# MasterCrypt

**A local-first password manager that encrypts your credentials with Argon2id and AES-256-GCM.**

MasterCrypt stores website logins, usernames, passwords, and notes inside a single
encrypted vault file on your computer. You unlock it with one master password. No
cloud, no account, no plaintext credentials on disk.

<p>
  <img alt="Python" src="https://img.shields.io/badge/python-3.11%2B-blue">
  <img alt="GUI" src="https://img.shields.io/badge/gui-PySide6-41cd52">
  <img alt="Crypto" src="https://img.shields.io/badge/crypto-AES--256--GCM%20%2B%20Argon2id-orange">
  <img alt="Status" src="https://img.shields.io/badge/status-in%20development-yellow">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-lightgrey">
</p>

> **Status:** educational project under active development. Features are being
> implemented in the order listed in [Roadmap](#roadmap). It is a learning
> prototype, **not** a production password manager.



---

## Contents

- [Why this project](#why-this-project)
- [Features](#features)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
- [Project structure](#project-structure)
- [Vault file format](#vault-file-format)
- [Security design](#security-design)
- [Testing](#testing)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [Authors](#authors)
- [License](#license)
- [References](#references)

---

## Why this project

People reuse passwords, or keep them in notes, spreadsheets, and text files that
offer no protection at all. If that file or device is exposed, every credential in
it is exposed.

MasterCrypt explores the practical side of cryptography: how a password becomes an
encryption key, how authenticated encryption detects tampering, and what a local
vault can and cannot protect against.

**Goal:** a small, working, local-first password manager that stores, retrieves,
and manages credentials using established cryptographic primitives.

**Course context:** Cryptography project (2-person team). The focus is
understanding and defending the cryptography, not reimplementing KeePassXC.

---

## Features

**Included in this version**

| Feature | Description |
|---|---|
| Create vault | Set a master password and generate an encrypted vault file |
| Unlock vault | Derive the key from your password and decrypt only after authentication |
| Credential CRUD | Add, view, edit, and delete entries |
| Password generator | Strong random passwords with configurable length and character sets |
| Lock vault | Manual lock, plus inactivity lock if time allows |
| Encrypted storage | Vault contents are never written as plaintext |
| Backup and restore | Export or restore the encrypted vault file |
| Tamper detection | Wrong passwords and modified vault files are rejected |

**Deliberately out of scope**

<details>
<summary>Cloud sync, browser autofill, mobile app, multi-user sharing, biometrics, custom crypto algorithms</summary>

These are real password-manager features, but they add scope that would prevent a
finished, well-tested submission. Cloud synchronization is documented as
[future work](#roadmap) instead of being promised now.

</details>

---

## How it works

**Creating a vault**

```
master password ──► Argon2id(password, random salt) ──► 256-bit key
                                                          │
entries (JSON, in memory only) ──► AES-256-GCM encrypt ───┴──► vault file
                                    (fresh nonce, auth tag)
```

**Unlocking a vault**

1. Read the vault header: format version, KDF name and parameters, salt, nonce.
2. Re-derive the key from the entered password and the stored salt.
3. AES-256-GCM checks the authentication tag and decrypts.
4. On success, entries are shown. On failure, the vault stays locked and the file
   is left untouched.

Only the salt, KDF parameters, nonce, and ciphertext are stored. The master
password and derived key are never written to disk.

---

## Requirements

- **Python 3.11+**
- pip and `venv`
- A desktop session for the GUI (Linux, macOS, or Windows)

> The GUI uses PySide6. If Qt cannot run on your machine, the core modules and test
> suite still work from a terminal.

---

## Installation

```bash
# 1. Clone the repository
git clone https://github.com/<your-username>/MasterCrypt.git
cd MasterCrypt

# 2. Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate          # Linux / macOS
# .venv\Scripts\activate           # Windows

# 3. Install dependencies (versions are pinned)
pip install -r requirements.txt
```

**Dependencies**

| Package | Purpose |
|---|---|
| `PySide6` | Desktop GUI |
| `cryptography` | AES-256-GCM encryption and decryption |
| `argon2-cffi` | Argon2id password-based key derivation |
| `pytest` | Automated tests |

Randomness comes from Python's `secrets` module and the OS CSPRNG. No extra package
is needed for that.

---

## Usage

```bash
python src/main.py
```

**First run**

1. Choose **Create Vault** and pick where to save the vault file.
2. Enter and confirm a strong master password.
3. The vault opens empty and ready for entries.

**Daily use**

1. Open the app and select your vault file.
2. Enter the master password to unlock.
3. Add or edit entries: title, username, password, optional URL, optional notes.
4. Use the generator to create a strong password, then copy it.
5. Press **Lock** when you are done, or let the inactivity timer lock it.

**Backup**

1. Use **Export Backup** to copy the encrypted vault file elsewhere.
2. To restore, open the copy in MasterCrypt and unlock it with the same master
   password.

> Keep a backup before editing vault files by hand. Tampering tests should always
> run on copies, never on your only vault.

---

## Project structure

```text
MasterCrypt/
├── README.md
├── requirements.txt
├── .gitignore
├── src/
│   ├── main.py                  # application entry point
│   ├── crypto.py                # key derivation, encrypt/decrypt
│   ├── vault.py                 # vault logic and credential operations
│   ├── storage.py               # read/write vault files and backups
│   ├── password_generator.py    # secure password generation
│   └── ui/
│       ├── main_window.py       # main interface
│       └── dialogs.py           # create / unlock / entry / generator dialogs
├── tests/
│   ├── test_crypto.py
│   ├── test_vault.py
│   └── test_tampering.py
└── docs/
    └── DECISIONS.md             # design decisions and rationale
```

| Module                  | Responsibility                                                               |
| ----------------------- | ---------------------------------------------------------------------------- |
| `crypto.py`             | Argon2id key derivation and AES-256-GCM encrypt/decrypt. No UI, no file I/O. |
| `vault.py`              | Entry model, CRUD operations, lock state.                                    |
| `storage.py`            | Serialize, encrypt, save, load, back up, and validate vault files.           |
| `password_generator.py` | CSPRNG-based generation with rule validation.                                |
| `ui/`                   | Presentation only. Calls into the modules above.                             |

---

## Vault file format

The vault is a JSON document holding metadata plus Base64-encoded binary values.
The `entries` are never present in plaintext; they live inside `ciphertext`.

```json
{
  "format_version": 1,
  "kdf": "Argon2id",
  "kdf_parameters": {
    "memory": "<selected>",
    "iterations": "<selected>",
    "parallelism": "<selected>"
  },
  "salt": "<base64>",
  "cipher": "AES-256-GCM",
  "nonce": "<base64>",
  "ciphertext": "<base64 ciphertext + auth tag>"
}
```

Decrypted payload (memory only, before encryption):

```json
{
  "entries": [
    {
      "id": "example-id",
      "title": "Example Website",
      "username": "example-user",
      "password": "example-password",
      "url": "https://example.com",
      "notes": ""
    }
  ]
}
```

Base64 is an encoding, not encryption. Metadata is not secret, but it is validated
before use.

---

## Security design

| Concern | Approach |
|---|---|
| Key derivation | Argon2id over the master password with a random per-vault salt. Parameters are benchmarked and stored in the header, so they can be raised later without breaking old vaults. |
| Confidentiality | AES-256-GCM with a 256-bit derived key. |
| Nonce handling | A fresh 96-bit nonce from the OS CSPRNG for every save. Never reused under the same key. |
| Integrity | GCM authentication tag. Header fields are passed as associated data (AAD) so metadata tampering is also detected. |
| Randomness | `secrets` / OS CSPRNG for salts, nonces, and generated passwords. |
| File safety | Atomic save (temp file, flush, `os.replace`) so a crash cannot leave a half-written vault. Vault and backups are created with `0600` permissions. |
| Failure handling | Fail closed. Authentication failure keeps the vault locked and never overwrites or recreates the file. |
| Known gaps | No memory-erasure guarantee; locking hides and discards references but Python cannot wipe every copy. No protection against malware, keyloggers, compromised OS, or a weak master password. |

Every algorithm comes from a maintained library. Nothing here is hand-rolled
cryptography.

---

## Testing

```bash
pytest -q
```

**Security test cases**

| ID | Test | Expected result |
|---|---|---|
| TC-01 | Correct master password | Vault unlocks; entries match |
| TC-02 | Incorrect master password | Authentication fails; vault stays locked; file unchanged |
| TC-03 | Modified ciphertext | Authentication fails; no data exposed |
| TC-04 | Modified nonce | Authentication fails |
| TC-05 | Modified auth tag | Authentication fails |
| TC-06 | Backup restoration | Backup opens independently; entries match |
| TC-07 | Malformed metadata | Clear error; no crash; no data exposed |
| TC-08 | Empty or truncated vault file | Clear error; vault not overwritten |
| TC-09 | Plaintext scan of the vault file | Known test password and title not found |
| TC-10 | Interrupted save | Previous vault still opens |

Each test is recorded with setup, procedure, expected result, actual result,
pass/fail, and evidence. Passing these tests shows specific properties hold. It
does not prove the whole application is secure.

---

## Limitations

MasterCrypt is an educational prototype. It does **not** protect against:

- Malware, keyloggers, or screen capture on the host machine
- Memory inspection while the vault is unlocked
- A compromised operating system
- Weak or reused master passwords
- Insecure storage or sharing of backup files
- Bugs in Python, Qt, or the underlying crypto libraries
- Denial of service or maliciously crafted vault files

Locking clears the application's references to vault data, but no guarantee of
complete memory erasure is made.

---

## Roadmap

- [ ] Project setup: repository, environment, dependencies
- [ ] Argon2id key derivation with benchmarked parameters
- [ ] AES-256-GCM encryption and decryption
- [ ] Vault creation and unlocking
- [ ] Credential CRUD
- [ ] Secure password generator
- [ ] Desktop UI (PySide6)
- [ ] Lock and inactivity lock
- [ ] Encrypted backup and restore
- [ ] Security tests TC-01 to TC-10
- [ ] Report, diagrams, and demo
- [ ] Release `v1.0-final`

**Future work: cloud synchronization**

Synchronizing an encrypted vault raises harder questions than local storage:
keeping plaintext away from the server, managing keys across devices without
shipping the master password, resolving offline conflicts, separating service
authentication from vault encryption, and handling recovery after device loss.
These are documented as future work rather than promised features.

---

## Authors

- `<Person A>` - cryptographic core, vault, storage, cryptographic tests
- `<Person B>` - UI, application features, generator interface, backup/restore

Both authors can explain the full encryption flow end to end.

---

## License

MIT License. See `LICENSE` for details.

---

## References

- Python documentation - <https://docs.python.org/3/>
- Python `secrets` module - <https://docs.python.org/3/library/secrets.html>
- `cryptography` library - <https://cryptography.io/>
- Argon2 specification (RFC 9106) - <https://www.rfc-editor.org/rfc/rfc9106>
- PySide6 / Qt for Python - <https://doc.qt.io/qtforpython/>
- pytest - <https://docs.pytest.org/>
