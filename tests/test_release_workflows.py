import hashlib
import io
import json
import struct
import zipfile

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import crypto
import storage
import transfer
from browser_bridge import pair, request
from keepass_import import MAGIC, _validate_header
from update_verify import verify_release
from vault import Entry, Vault

PASSWORD = "a synthetic local test passphrase"


def test_stale_editor_preserves_disk_and_can_save_copy(tmp_path):
    path = tmp_path / "current.mcvault"
    first = Vault.create(path, PASSWORD)
    stale = Vault.open(path, PASSWORD)
    first.add_entry(Entry("First"))
    first.save()
    stale.add_entry(Entry("Stale edit"))
    with pytest.raises(storage.VaultConflictError):
        stale.save()
    destination = tmp_path / "copy.mcvault"
    stale.save_copy(destination)
    assert [entry.title for entry in Vault.open(path, PASSWORD).entries] == ["First"]
    assert [entry.title for entry in Vault.open(destination, PASSWORD).entries] == ["Stale edit"]


def test_legacy_upgrade_retains_restorable_v1_backup(tmp_path):
    path = tmp_path / "legacy.mcvault"
    salt = crypto.generate_salt()
    params = crypto.KdfParams()
    key = crypto.derive_key(PASSWORD, salt, params)
    header = storage.build_header(salt, params.to_dict(), bytes(crypto.NONCE_LEN))
    legacy = Vault(path, header, [Entry("Legacy")], key)
    legacy.save(overwrite=False)
    vault = Vault.open(path, PASSWORD)
    vault.rotate_key(PASSWORD)
    backup, = tmp_path.glob("*.before-v2-*.mcvault")
    assert storage.read_vault(path)["format_version"] == 2
    assert storage.read_vault(backup)["format_version"] == 1
    assert Vault.open(backup, PASSWORD).entries[0].title == "Legacy"


def test_portable_preserves_exact_password_and_attachments(tmp_path):
    source = Vault.create(tmp_path / "source.mcvault", PASSWORD)
    folder = source.add_group("Work")
    password = " ée\u0301 🦉 "
    original = source.add_entry(Entry("Example", password=password, group_id=folder.id,
                                      tags=["work"], attachments={"note.txt": "YQ=="}))
    source.update_entry(original.id, notes="edited")
    source.save()
    destination = tmp_path / "portable.json"
    transfer.portable_export(source, destination, "independent export password")
    with pytest.raises(crypto.AuthenticationFailed):
        transfer.portable_preview(destination.read_bytes(), PASSWORD)
    preview = transfer.portable_preview(destination.read_bytes(), "independent export password")
    restored = Vault.create(tmp_path / "restored.mcvault", PASSWORD)
    assert transfer.commit_preview(restored, preview, "skip")["imported"] == 1
    assert transfer.commit_preview(restored, preview, "skip")["skipped"] == 1
    assert restored.entries[0].password == password
    assert restored.entries[0].attachments == original.attachments
    assert restored.groups[0].name == "Work"


def test_archive_rejects_parent_paths():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("../untrusted", "test")
    with pytest.raises(ValueError, match="unsafe"):
        transfer.archive_contents(buffer.getvalue())


def argon_kdbx_header(memory_mib, iterations, lanes):
    def parameter(kind, name, value):
        return struct.pack("<BI", kind, len(name)) + name + struct.pack("<I", len(value)) + value

    params = (
        b"\x00\x01"
        + parameter(0x42, b"$UUID", bytes.fromhex("9e298b1956db4773b23dfc3ec6f0a1e6"))
        + parameter(5, b"M", struct.pack("<Q", memory_mib * 1024**2))
        + parameter(5, b"I", struct.pack("<Q", iterations))
        + parameter(4, b"P", struct.pack("<I", lanes))
        + b"\x00"
    )
    return (MAGIC + struct.pack("<HHBI", 1, 4, 11, len(params)) + params
            + struct.pack("<BI", 0, 4) + b"\r\n\r\n")


@pytest.mark.parametrize(("cost", "accepted"), [
    ((1024, 2, 8), True),
    ((64, 128, 32), True),
    ((1024, 16, 64), True),
    ((1025, 2, 8), False),
    ((1024, 17, 8), False),
    ((32, 257, 8), False),
    ((64, 2, 65), False),
])
def test_kdbx_argon2_import_resource_limits(cost, accepted):
    header = argon_kdbx_header(*cost)
    if accepted:
        _validate_header(header)
    else:
        with pytest.raises(ValueError, match="outside MasterCrypt's import limits"):
            _validate_header(header)


def test_csv_bitwarden_proton_and_onepassword_previews():
    password = " é e\u0301 "
    csv_data = ('Name,Secret\r\n"Quoted, site","' + password + '"\r\n').encode()
    csv = transfer.csv_preview(csv_data, {"title": "Name", "password": "Secret"})
    assert csv.entries[0].title == "Quoted, site"
    assert csv.entries[0].password == password
    bitwarden = {"encrypted": False, "folders": [], "items": [
        {"type": 1, "name": "Example", "login": {"password": password}},
        {"type": 3, "name": "Unsupported"},
    ]}
    preview = transfer.bitwarden_preview(json.dumps(bitwarden).encode(), "")
    assert preview.entries[0].password == password
    assert preview.unsupported == 1
    with pytest.raises(ValueError, match="Account-restricted"):
        transfer.bitwarden_preview(b'{"encrypted":true,"passwordProtected":false}', "")
    proton = {"vaults": {"sample": {"name": "Work", "items": [
        {"data": {"type": "login", "metadata": {"name": "Example"},
                  "content": {"itemUsername": "user", "password": password}}},
    ]}}}
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as output:
        output.writestr("data.json", json.dumps(proton))
    assert transfer.proton_preview(archive.getvalue()).entries[0].password == password
    onepassword = {"accounts": [{"vaults": [{"attrs": {"name": "Work"}, "items": [
        {"categoryUuid": "001", "overview": {"title": "Example"},
         "details": {"loginFields": [{"designation": "password", "value": password}]}},
    ]}]}]}
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as output:
        output.writestr("export.attributes", '{"version":3}')
        output.writestr("export.data", json.dumps(onepassword))
    assert transfer.onepassword_preview(archive.getvalue()).entries[0].password == password


def test_csv_mapping_replaces_password_and_preserves_dates_and_folder(tmp_path):
    vault = Vault.create(tmp_path / "mapped.mcvault", PASSWORD)
    old = vault.add_entry(Entry("School login", username="student", password="old",
                                url="https://school.example.test/login/", notes="keep these notes"))
    raw = (
        "Name;Login Username;Login Password;Login URI;Folder;Creation Time;Last Modified\r\n"
        '"School login";student;" new, é password ";https://SCHOOL.example.test/sign-in;'
        '"School / Accounts";2020-01-02T12:00:00Z;2025-03-04T15:20:00Z\r\n'
    ).encode()
    mapping = transfer.suggest_csv_mapping(transfer.csv_columns(raw))
    assert mapping["group"] == "Folder"
    assert mapping["modified_at"] == "Last Modified"
    preview = transfer.csv_preview(raw, mapping)
    expected = transfer.commit_preview(vault, preview, "replace", apply=False)
    assert expected["imported"] == 0 and expected["replaced"] == 1
    assert not vault.groups
    assert transfer.commit_preview(vault, preview, "replace") == expected
    vault.save()
    reopened = Vault.open(vault.path, PASSWORD)
    updated = reopened.get_entry(old.id)
    assert len(reopened.entries) == 1
    assert updated.password == " new, é password "
    assert updated.notes == old.notes
    assert updated.created_at == "2020-01-02T12:00:00Z"
    assert updated.modified_at == "2025-03-04T15:20:00Z"
    assert reopened.group_path(updated.group_id) == "School / Accounts"

    exported = tmp_path / "export.csv"
    transfer.csv_export(reopened, exported, ["title", "group", "modified_at"])
    copied = transfer.csv_preview(exported.read_bytes(),
                                  {"title": "title", "group": "group", "modified_at": "modified_at"})
    assert copied.folders[copied.entries[0].group_id] == ("School", "Accounts")
    assert copied.entries[0].modified_at == updated.modified_at


def test_csv_replace_skips_ambiguous_accounts_and_preserves_blank_password(tmp_path):
    vault = Vault.create(tmp_path / "duplicates.mcvault", PASSWORD)
    first = vault.add_entry(Entry("Portal", username="student", password="first",
                                  url="https://first.example.test"))
    second = vault.add_entry(Entry("Portal", username="student", password="second",
                                   url="https://second.example.test"))
    preview = transfer.csv_preview(b"Title,Password\nPortal,new", {"title": "Title", "password": "Password"})
    assert transfer.commit_preview(vault, preview, "replace")["ambiguous"] == 1
    raw = b"Title,Username,URL,Password\nPortal,student,https://second.example.test/,"
    preview = transfer.csv_preview(raw, transfer.suggest_csv_mapping(transfer.csv_columns(raw)))
    assert transfer.commit_preview(vault, preview, "replace")["replaced"] == 1
    assert vault.get_entry(first.id).password == "first"
    assert vault.get_entry(second.id).password == "second"


def test_browser_checks_token_hostname_revocation_and_lock(tmp_path):
    vault = Vault.create(tmp_path / "paired.mcvault", PASSWORD)
    entry = vault.add_entry(Entry("Example", username="test", password=" é ",
                                  url="https://example.test"))
    token = pair(vault)
    message = {"action": "fill", "id": entry.id, "url": entry.url}
    assert request(vault, message, enabled=True)["state"] == "unauthorized"
    message["token"] = token
    assert request(vault, message, enabled=True)["password"] == " é "
    assert request(vault, dict(message, url="https://example.test.evil.test"), enabled=True) == {
        "state": "blocked"}
    pair(vault)
    assert request(vault, message, enabled=True)["state"] == "unauthorized"
    vault.lock()
    assert request(vault, message, enabled=True)["state"] == "locked"


def test_update_requires_signed_metadata_and_newer_untampered_package(tmp_path):
    artifact = tmp_path / "mastercrypt.zip"
    artifact.write_bytes(b"release bytes")
    metadata = json.dumps({"format": "mastercrypt-release-v1", "version": "0.2.0",
                           "filename": artifact.name, "size": 13,
                           "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest()}).encode()
    signer = Ed25519PrivateKey.generate()
    signature = signer.sign(metadata)
    key = signer.public_key().public_bytes_raw()
    assert verify_release(metadata, signature, key, artifact, "0.1.0") == "0.2.0"
    with pytest.raises(ValueError, match="newer"):
        verify_release(metadata, signature, key, artifact, "0.3.0")
    artifact.write_bytes(b"damaged bytes")
    with pytest.raises(ValueError, match="digest"):
        verify_release(metadata, signature, key, artifact, "0.1.0")
