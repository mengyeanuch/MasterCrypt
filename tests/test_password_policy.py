from __future__ import annotations

import pytest

from password_policy import validate_master_password
from vault import Entry, Vault

STRONG_PASSWORD = "correct horse battery staple"
NEW_PASSWORD = "a different strong master passphrase"


@pytest.mark.parametrize("password", [
    "a long master passphrase",
    STRONG_PASSWORD,
    "Vault#Master-2026!",
    "Tr0ub4dor&3xample",
    "c0ffee-table-mountain",
    "abcdefghijklmnop",
])
def test_strong_master_passwords_are_accepted(password):
    assert validate_master_password(password) == password


@pytest.mark.parametrize("password", [
    "",
    "   ",
    "short1!A",
    "password",
    "Password123!",
    "mastercrypt",
    "123456789012345",
    "aaaaaaaaaaaa",
    "abcdefghijkl",
    "a long master password\n",
    "a" * 1100,
])
def test_weak_master_passwords_are_rejected(password):
    with pytest.raises(ValueError):
        validate_master_password(password)


def test_create_rejects_weak_master_password_without_writing_file(tmp_path):
    path = tmp_path / "weak.mcvault"
    with pytest.raises(ValueError, match="at least 12 characters"):
        Vault.create(path, "short")
    assert not path.exists()
    with pytest.raises(ValueError, match="too common"):
        Vault.create(path, "Password123!")
    assert not path.exists()


def test_change_password_rejects_weak_password_and_preserves_vault(tmp_path):
    path = tmp_path / "vault.mcvault"
    vault = Vault.create(path, STRONG_PASSWORD)
    vault.add_entry(Entry("Portal", username="student"))
    vault.save()
    before = path.read_bytes()

    with pytest.raises(ValueError, match="at least 12 characters"):
        vault.change_password(STRONG_PASSWORD, "weak")
    assert path.read_bytes() == before
    assert Vault.open(path, STRONG_PASSWORD).entries[0].title == "Portal"

    vault.change_password(STRONG_PASSWORD, NEW_PASSWORD)
    assert Vault.open(path, NEW_PASSWORD).entries[0].title == "Portal"
