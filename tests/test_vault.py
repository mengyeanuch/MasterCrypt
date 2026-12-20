from __future__ import annotations

from pathlib import Path

import pytest

from crypto import AuthenticationFailed
from vault import Entry, Vault

PASSWORD = "correct horse battery staple"


@pytest.fixture
def vault_path(tmp_path: Path) -> Path:
    return tmp_path / "test.mcvault"


def test_create_writes_encrypted_file(vault_path: Path):
    Vault.create(vault_path, PASSWORD)
    assert vault_path.exists()
    raw = vault_path.read_text()
    assert "ciphertext" in raw
    assert "entries" not in raw
    assert "correct horse" not in raw, "master password must never be in the file"


def test_create_then_open(vault_path: Path):
    Vault.create(vault_path, PASSWORD)
    vault = Vault.open(vault_path, PASSWORD)
    assert vault.is_unlocked
    assert vault.entries == []


def test_change_password_and_key_rotation_are_distinct(vault_path, monkeypatch):
    import storage

    vault = Vault.create(vault_path, PASSWORD)
    entry = vault.add_entry(Entry("Portal"))
    vault.save()
    original_key = vault.session_key()
    original_file = vault_path.read_bytes()
    new_password = "a different master passphrase"

    def fail(*args, **kwargs):
        raise OSError("Disk unavailable")

    with monkeypatch.context() as patch:
        patch.setattr(storage, "write_vault_atomic", fail)
        with pytest.raises(OSError):
            vault.change_password(PASSWORD, new_password)
    assert vault.session_key() == original_key
    assert vault_path.read_bytes() == original_file
    vault.change_password(PASSWORD, new_password)
    assert vault.session_key() == original_key
    assert Vault.open_with_key(vault_path, original_key).get_entry(entry.id).title == "Portal"
    vault.rotate_key(new_password)
    with pytest.raises(AuthenticationFailed):
        Vault.open_with_key(vault_path, original_key)
    with pytest.raises(AuthenticationFailed):
        Vault.open(vault_path, PASSWORD)
    assert Vault.open(vault_path, new_password).get_entry(entry.id).title == "Portal"


def test_wrong_password_fails_closed(vault_path: Path):
    Vault.create(vault_path, PASSWORD)
    before = vault_path.read_bytes()
    with pytest.raises(AuthenticationFailed):
        Vault.open(vault_path, "wrong password")
    assert vault_path.read_bytes() == before, "failed unlock must not modify the file"


def test_entries_persist(vault_path: Path):
    vault = Vault.create(vault_path, PASSWORD)
    vault.add_entry(Entry(title="GitHub", username="me", password="s3cret!"))
    vault.save()

    reopened = Vault.open(vault_path, PASSWORD)
    assert len(reopened.entries) == 1
    assert reopened.entries[0].title == "GitHub"
    assert reopened.entries[0].password == "s3cret!"


def test_no_plaintext_credentials_on_disk(vault_path: Path):
    vault = Vault.create(vault_path, PASSWORD)
    vault.add_entry(Entry(title="UNIQUE_TITLE_XYZ", username="u", password="UNIQUE_PW_XYZ"))
    vault.save()
    raw = vault_path.read_bytes()
    assert b"UNIQUE_TITLE_XYZ" not in raw
    assert b"UNIQUE_PW_XYZ" not in raw


def test_crud(vault_path: Path):
    vault = Vault.create(vault_path, PASSWORD)
    entry = vault.add_entry(Entry(title="A", username="u1"))
    vault.update_entry(entry.id, username="u2", notes="edited")
    assert vault.get_entry(entry.id).username == "u2"
    vault.delete_entry(entry.id)
    assert vault.entries == []


def test_search(vault_path: Path):
    vault = Vault.create(vault_path, PASSWORD)
    vault.add_entry(Entry(title="GitHub", url="https://github.com"))
    vault.add_entry(Entry(title="GitLab", url="https://gitlab.com"))
    assert len(vault.search("github")) == 1


def test_lock_requires_password_again(vault_path: Path):
    vault = Vault.create(vault_path, PASSWORD)
    vault.add_entry(Entry(title="A"))
    vault.lock()
    assert not vault.is_unlocked
    assert vault.entries == [] or vault.entries is None
