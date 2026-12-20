from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from crypto import AuthenticationFailed
from storage import VaultFormatError
from vault import Entry, Vault

PASSWORD = "correct horse battery staple"


@pytest.fixture
def vault_file(tmp_path: Path) -> Path:
    path = tmp_path / "v.mcvault"
    vault = Vault.create(path, PASSWORD)
    vault.add_entry(Entry(title="Site", username="user", password="P@ssw0rd!"))
    vault.save()
    return path


def _copy(src: Path, tmp_path: Path, name: str = "copy.mcvault") -> Path:
    dst = tmp_path / name
    dst.write_bytes(src.read_bytes())
    return dst


def _mutate_field(path: Path, field: str, transform) -> None:
    doc = json.loads(path.read_text())
    doc[field] = transform(doc[field])
    path.write_text(json.dumps(doc))


def test_tc01_correct_password_opens(vault_file: Path):
    vault = Vault.open(vault_file, PASSWORD)
    assert vault.entries[0].title == "Site"


def test_tc02_wrong_password_rejected(vault_file: Path):
    original = vault_file.read_bytes()
    with pytest.raises(AuthenticationFailed):
        Vault.open(vault_file, "not the password")
    assert vault_file.read_bytes() == original


def test_tc03_ciphertext_tampering_detected(vault_file: Path, tmp_path: Path):
    copy = _copy(vault_file, tmp_path)

    def flip(b64: str) -> str:
        import base64

        raw = bytearray(base64.b64decode(b64))
        raw[0] ^= 0x01
        return base64.b64encode(bytes(raw)).decode()

    _mutate_field(copy, "ciphertext", flip)
    with pytest.raises(AuthenticationFailed):
        Vault.open(copy, PASSWORD)


def test_tc04_nonce_tampering_detected(vault_file: Path, tmp_path: Path):
    copy = _copy(vault_file, tmp_path)

    def flip(b64: str) -> str:
        import base64

        raw = bytearray(base64.b64decode(b64))
        raw[0] ^= 0x01
        return base64.b64encode(bytes(raw)).decode()

    _mutate_field(copy, "nonce", flip)
    with pytest.raises(AuthenticationFailed):
        Vault.open(copy, PASSWORD)


def test_tc05_tag_tampering_detected(vault_file: Path, tmp_path: Path):
    copy = _copy(vault_file, tmp_path)

    def flip(b64: str) -> str:
        import base64

        raw = bytearray(base64.b64decode(b64))
        raw[-1] ^= 0x01  # tag is the tail of ciphertext+tag
        return base64.b64encode(bytes(raw)).decode()

    _mutate_field(copy, "ciphertext", flip)
    with pytest.raises(AuthenticationFailed):
        Vault.open(copy, PASSWORD)


def test_tc06_backup_opens_independently(vault_file: Path, tmp_path: Path):
    from storage import backup_vault

    backup = tmp_path / "backup.mcvault"
    backup_vault(vault_file, backup)
    vault_file.unlink()
    restored = Vault.open(backup, PASSWORD)
    assert restored.entries[0].title == "Site"


@pytest.mark.parametrize("field", ["salt", "kdf_parameters", "format_version", "nonce"])
def test_tc07_malformed_metadata_rejected(vault_file: Path, tmp_path: Path, field: str):
    copy = _copy(vault_file, tmp_path)
    doc = json.loads(copy.read_text())
    doc.pop(field, None)
    copy.write_text(json.dumps(doc))
    with pytest.raises(VaultFormatError):
        Vault.open(copy, PASSWORD)


def test_tc08_empty_file_rejected(tmp_path: Path):
    empty = tmp_path / "empty.mcvault"
    empty.write_bytes(b"")
    with pytest.raises(VaultFormatError):
        Vault.open(empty, PASSWORD)


def test_tc08_truncated_file_rejected(vault_file: Path, tmp_path: Path):
    truncated = tmp_path / "trunc.mcvault"
    truncated.write_bytes(vault_file.read_bytes()[:40])
    with pytest.raises(VaultFormatError):
        Vault.open(truncated, PASSWORD)


def test_tc09_no_plaintext_in_file(vault_file: Path):
    raw = vault_file.read_bytes()
    assert b"Site" not in raw
    assert b"P@ssw0rd!" not in raw


def test_tc10_interrupted_save_leaves_original_intact(vault_file: Path, monkeypatch):
    from storage import read_vault, write_vault_atomic

    original = vault_file.read_bytes()

    def boom(*args, **kwargs):
        raise OSError("simulated disk failure")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError):
        write_vault_atomic(vault_file, read_vault(vault_file))

    assert vault_file.read_bytes() == original
    assert Vault.open(vault_file, PASSWORD).entries[0].title == "Site"
