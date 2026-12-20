import json

import pytest

import crypto
import storage
from vault import Entry, Vault, VaultLockedError

PASSWORD = "a long master passphrase"


def test_groups_and_favorites_persist_encrypted(tmp_path):
    path = tmp_path / "vault.mcvault"
    vault = Vault.create(path, PASSWORD)
    group = vault.add_group("PRIVATE_GROUP_NAME")
    entry = vault.add_entry(Entry("Portal", username="STUDENT", group_id=group.id, favorite=True))
    vault.save()
    assert b"PRIVATE_GROUP_NAME" not in path.read_bytes()
    reopened = Vault.open(path, PASSWORD)
    assert reopened.get_entry(entry.id).favorite
    assert reopened.get_entry(entry.id).group_id == group.id
    assert reopened.search("student")[0].id == entry.id
    reopened.rename_group(group.id, "School")
    reopened.delete_group(group.id)
    reopened.save()
    assert Vault.open(path, PASSWORD).get_entry(entry.id).group_id is None


def test_group_names_and_membership_are_validated(tmp_path):
    vault = Vault.create(tmp_path / "vault.mcvault", PASSWORD)
    vault.add_group("Work")
    for name in (" ", "work"):
        with pytest.raises(ValueError):
            vault.add_group(name)
    with pytest.raises(ValueError):
        vault.add_entry(Entry("Title", group_id="missing"))


def test_locked_operations_cannot_mutate_or_save(tmp_path):
    vault = Vault.create(tmp_path / "vault.mcvault", PASSWORD)
    entry = vault.add_entry(Entry("Example"))
    vault.lock()
    for operation in (vault.save, vault.session_key, lambda: vault.add_group("A"),
                      lambda: vault.get_entry(entry.id), lambda: vault.search("")):
        with pytest.raises(VaultLockedError):
            operation()
    assert vault.entries == []
    assert vault.groups == []


def test_save_uses_a_fresh_nonce(tmp_path):
    path = tmp_path / "vault.mcvault"
    vault = Vault.create(path, PASSWORD)
    before = json.loads(path.read_bytes())
    vault.save()
    after = json.loads(path.read_bytes())
    assert before["nonce"] != after["nonce"]
    assert before["ciphertext"] != after["ciphertext"]


def test_legacy_payload_defaults_and_invalid_payloads(tmp_path):
    path = tmp_path / "vault.mcvault"
    vault = Vault.create(path, PASSWORD)
    document = storage.read_vault(path)
    header = storage.aad_header(document)

    def write(payload):
        nonce, ciphertext = crypto.encrypt(vault.session_key(), json.dumps(payload).encode(),
                                           crypto.canonical_aad(header))
        storage.write_vault_atomic(path, {**document, "nonce": storage.encode_binary(nonce),
                                         "ciphertext": storage.encode_binary(ciphertext)})

    write({"entries": [{"id": "old-entry", "title": "Old"}]})
    old = Vault.open(path, PASSWORD)
    assert old.groups == []
    assert old.entries[0].group_id is None
    assert old.entries[0].favorite is False
    for payload in ({"entries": "bad"}, {"entries": [{"id": "x", "title": 2}]},
                    {"entries": [], "groups": [{"id": "a", "name": "A", "parent_id": "missing"}]},
                    {"entries": [], "groups": [{"id": "a", "name": "A", "parent_id": "b"},
                                                {"id": "b", "name": "B", "parent_id": "a"}]},
                    {"entries": [{"id": "x", "title": "A", "group_id": "missing"}]}):
        write(payload)
        with pytest.raises(storage.VaultFormatError):
            Vault.open(path, PASSWORD)


def test_nested_groups_roundtrip_and_parent_deletion(tmp_path):
    path = tmp_path / "nested.mcvault"
    vault = Vault.create(path, PASSWORD)
    root = vault.add_group("School")
    child = vault.add_group("Year 3", parent_id=root.id)
    leaf = vault.add_group("Crypto", parent_id=child.id)
    entry = vault.add_entry(Entry("Portal", group_id=leaf.id))
    vault.save()
    reopened = Vault.open(path, PASSWORD)
    assert reopened.group_path(leaf.id) == "School / Year 3 / Crypto"
    assert reopened.group_descendants(root.id) == {root.id, child.id, leaf.id}
    reopened.delete_group(child.id)
    reopened.save()
    final = Vault.open(path, PASSWORD)
    assert final.group_path(leaf.id) == "School / Crypto"
    assert final.get_entry(entry.id).group_id == leaf.id
    with pytest.raises(ValueError):
        final.add_group("Invalid", parent_id="missing")


def test_group_names_are_unique_among_siblings(tmp_path):
    path = tmp_path / "siblings.mcvault"
    vault = Vault.create(path, PASSWORD)
    first = vault.add_group("First")
    second = vault.add_group("Second")
    child = vault.add_group("Shared", first.id)
    other = vault.add_group("Shared", second.id)
    vault.add_group("Shared")
    with pytest.raises(ValueError):
        vault.add_group("shared", first.id)
    vault.save()
    reopened = Vault.open(path, PASSWORD)
    assert reopened.group_path(other.id) == "Second / Shared"
    reopened.delete_group(first.id)
    assert reopened.group_path(child.id) == "Shared (2)"
