import json

import pytest

import crypto
import storage
from vault import Vault


@pytest.mark.parametrize("value", [True, -1, 1.5, "65536", None])
def test_kdf_rejects_invalid_memory(value):
    with pytest.raises(ValueError):
        crypto.KdfParams.from_dict({"memory": value, "iterations": 3, "parallelism": 1})


def test_kdf_combined_cost_is_bounded():
    with pytest.raises(ValueError, match="resource budget"):
        crypto.KdfParams.from_dict({"memory": 262144, "iterations": 64, "parallelism": 1})


def test_create_and_backup_do_not_overwrite(tmp_path):
    path = tmp_path / "vault.mcvault"
    Vault.create(path, "a long master password")
    before = path.read_bytes()
    with pytest.raises(FileExistsError):
        Vault.create(path, "different password")
    assert path.read_bytes() == before
    with pytest.raises(FileExistsError):
        storage.backup_vault(path, path)
    assert not list(tmp_path.glob("*.tmp"))


@pytest.mark.parametrize("raw", [b'{"entries":[],"entries":[]}', b'[]', b'null'])
def test_invalid_json_objects_rejected(raw):
    with pytest.raises(storage.VaultFormatError):
        storage.parse_json(raw)


def test_oversized_file_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "MAX_FILE_SIZE", 32)
    path = tmp_path / "large.mcvault"
    path.write_bytes(b" " * 33)
    with pytest.raises(storage.VaultFormatError, match="file limit"):
        storage.read_vault(path)


def test_failed_replace_cleans_up_and_preserves_vault(tmp_path, monkeypatch):
    path = tmp_path / "vault.mcvault"
    vault = Vault.create(path, "a long master password")
    before = path.read_bytes()

    def fail(*args):
        raise OSError("Disk full")

    monkeypatch.setattr(storage.os, "replace", fail)
    with pytest.raises(OSError):
        vault.save()
    assert path.read_bytes() == before
    assert not list(tmp_path.glob("*.tmp"))


@pytest.mark.parametrize("field,value", [
    ("format_version", True), ("format_version", 99), ("salt", "not base64!"),
    ("nonce", "YQ=="), ("cipher", "AES-CBC"), ("ciphertext", "YQ=="),
])
def test_bad_metadata_rejected(tmp_path, field, value):
    path = tmp_path / "vault.mcvault"
    Vault.create(path, "a long master password")
    document = json.loads(path.read_bytes())
    document[field] = value
    path.write_text(json.dumps(document))
    with pytest.raises(storage.VaultFormatError):
        Vault.open(path, "a long master password")


def test_valid_cost_metadata_tampering_fails_authentication(tmp_path):
    path = tmp_path / "vault.mcvault"
    Vault.create(path, "a long master password")
    document = json.loads(path.read_bytes())
    document["kdf_parameters"]["iterations"] = 2
    path.write_text(json.dumps(document))
    with pytest.raises(crypto.AuthenticationFailed):
        Vault.open(path, "a long master password")
