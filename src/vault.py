"""Decrypted vault state. File operations stay in storage; low level cryptographic"""

from __future__ import annotations

import json
import secrets
import uuid
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path

import crypto
import storage


class VaultLockedError(RuntimeError):
    pass


def _id() -> str:
    return str(uuid.uuid4())


@dataclass
class Entry:
    title: str
    username: str = ""
    password: str = field(default="", repr=False)
    url: str = ""
    notes: str = field(default="", repr=False)
    id: str = field(default_factory=_id)
    group_id: str | None = None
    favorite: bool = False

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> Entry:
        fields = cls.__dataclass_fields__
        if not isinstance(data, dict) or not {"title", "id"} <= data.keys() <= fields.keys():
            raise storage.VaultFormatError("Invalid credential fields.")
        entry = cls(**data)
        for name in ("id", "title", "username", "password", "url", "notes"):
            if not isinstance(getattr(entry, name), str):
                raise storage.VaultFormatError("Credential values must be text.")
        if not entry.id or not entry.title.strip():
            raise storage.VaultFormatError("Credentials need an ID and title.")
        if type(entry.favorite) is not bool:
            raise storage.VaultFormatError("Favorite must be true or false.")
        if entry.group_id is not None and not isinstance(entry.group_id, str):
            raise storage.VaultFormatError("Invalid credential group.")
        return entry


@dataclass
class Group:
    name: str
    id: str = field(default_factory=_id)
    parent_id: str | None = None


class Vault:
    def __init__(self, path: Path, header: dict, entries: list[Entry], key: bytes):
        self.path = Path(path)
        self._header = header
        self.entries = entries
        self.groups: list[Group] = []
        self._key: bytes | None = key

    @property
    def is_unlocked(self) -> bool:
        return self._key is not None

    def _require_unlocked(self) -> None:
        if not self.is_unlocked:
            raise VaultLockedError("Unlock the vault first.")

    @classmethod
    def create(cls, path: Path, password: str) -> Vault:
        if not password:
            raise ValueError("Choose a master password.")
        salt = crypto.generate_salt()
        params = crypto.KdfParams()
        key = crypto.derive_key(password, salt, params)
        header = storage.build_header(salt, params.to_dict(), bytes(crypto.NONCE_LEN))
        vault = cls(path, header, [], key)
        vault.save(overwrite=False)
        return vault

    @classmethod
    def open(cls, path: Path, password: str) -> Vault:
        document = storage.read_vault(path)
        key = crypto.derive_key(
            password, storage.decode_binary(document["salt"], crypto.SALT_LEN),
            crypto.KdfParams.from_dict(document["kdf_parameters"]),
        )
        return cls.open_with_key(path, key, document=document)

    @classmethod
    def open_with_key(cls, path: Path, key: bytes, *, document: dict | None = None) -> Vault:
        document = storage.read_vault(path) if document is None else document
        header = {name: document[name] for name in storage.HEADER_FIELDS}
        plaintext = crypto.decrypt(
            key, storage.decode_binary(header["nonce"], crypto.NONCE_LEN),
            storage.decode_binary(document["ciphertext"]),
            crypto.canonical_aad(storage.aad_header(header)),
        )
        payload = storage.parse_json(plaintext)
        if not {"entries"} <= payload.keys() <= {"entries", "groups"}:
            raise storage.VaultFormatError("Invalid vault payload fields.")
        if not isinstance(payload["entries"], list) or not isinstance(payload.get("groups", []), list):
            raise storage.VaultFormatError("Entries and groups must be lists.")
        groups = []
        for data in payload.get("groups", []):
            if (not isinstance(data, dict) or not {"id", "name"} <= data.keys() <= {"id", "name", "parent_id"}
                    or not all(isinstance(data[key], str) and data[key].strip() for key in ("id", "name"))
                    or (data.get("parent_id") is not None and not isinstance(data["parent_id"], str))):
                raise storage.VaultFormatError("Invalid group.")
            groups.append(Group(**data))
        entries = [Entry.from_dict(data) for data in payload["entries"]]
        group_ids = {group.id for group in groups}
        if (len(group_ids) != len(groups)
                or len({(group.parent_id, group.name.casefold()) for group in groups}) != len(groups)
                or len({entry.id for entry in entries}) != len(entries)
                or any(entry.group_id is not None and entry.group_id not in group_ids
                       for entry in entries)):
            raise storage.VaultFormatError("Duplicate IDs, group names, or missing groups.")
        vault = cls(path, header, entries, key)
        vault.groups = groups
        for group in groups:
            seen = {group.id}
            parent = group.parent_id
            while parent is not None:
                if parent not in group_ids or parent in seen:
                    raise storage.VaultFormatError("Invalid or cyclic group hierarchy.")
                seen.add(parent)
                parent = next(item.parent_id for item in groups if item.id == parent)
        return vault

    def session_key(self) -> bytes:
        self._require_unlocked()
        return self._key

    def verify_password(self, password: str) -> bool:
        self._require_unlocked()
        candidate = crypto.derive_key(
            password, storage.decode_binary(self._header["salt"], crypto.SALT_LEN),
            crypto.KdfParams.from_dict(self._header["kdf_parameters"]),
        )
        return secrets.compare_digest(candidate, self._key)

    def save(self, *, overwrite: bool = True) -> None:
        self._require_unlocked()
        self._header = self._write(self._header, self._key, overwrite=overwrite)

    def change_password(self, current: str, new: str) -> None:
        if not self.verify_password(current):
            raise crypto.AuthenticationFailed("Incorrect master password.")
        if not new or current == new:
            raise ValueError("Choose a different master password.")
        salt = crypto.generate_salt()
        params = crypto.KdfParams.from_dict(self._header["kdf_parameters"])
        key = crypto.derive_key(new, salt, params)
        header = storage.build_header(salt, params.to_dict(), bytes(crypto.NONCE_LEN))
        self._header = self._write(header, key)
        self._key = key

    def _write(self, header: dict, key: bytes, *, overwrite: bool = True) -> dict:
        payload = {"entries": [entry.to_dict() for entry in self.entries],
                   "groups": [asdict(group) for group in self.groups]}
        nonce, ciphertext = crypto.encrypt(
            key, json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            crypto.canonical_aad(storage.aad_header(header)),
        )
        header = {**header, "nonce": storage.encode_binary(nonce)}
        storage.write_vault_atomic(
            self.path, {**header, "ciphertext": storage.encode_binary(ciphertext)},
            overwrite=overwrite,
        )
        return header

    def lock(self) -> None:
        self._key = None
        self.entries.clear()
        self.groups.clear()

    def _check_group(self, group_id: str | None) -> None:
        if group_id is not None and not any(group.id == group_id for group in self.groups):
            raise ValueError("Group does not exist.")

    def add_entry(self, entry: Entry) -> Entry:
        self._require_unlocked()
        entry = Entry.from_dict(entry.to_dict())
        self._check_group(entry.group_id)
        if any(item.id == entry.id for item in self.entries):
            raise ValueError("Credential ID already exists.")
        self.entries.append(entry)
        return entry

    def get_entry(self, entry_id: str) -> Entry:
        self._require_unlocked()
        for entry in self.entries:
            if entry.id == entry_id:
                return entry
        raise KeyError("Credential does not exist.")

    def update_entry(self, entry_id: str, **changes) -> Entry:
        old = self.get_entry(entry_id)
        if "id" in changes:
            raise ValueError("Credential IDs cannot be changed.")
        updated = Entry.from_dict(replace(old, **changes).to_dict())
        self._check_group(updated.group_id)
        self.entries[self.entries.index(old)] = updated
        return updated

    def delete_entry(self, entry_id: str) -> None:
        self.entries.remove(self.get_entry(entry_id))

    def search(self, query: str) -> list[Entry]:
        self._require_unlocked()
        query = query.casefold()
        return [entry for entry in self.entries
                if any(query in value.casefold() for value in
                       (entry.title, entry.username, entry.url))]

    def add_group(self, name: str, parent_id: str | None = None) -> Group:
        self._require_unlocked()
        self._check_group(parent_id)
        group = Group(self._group_name(name, parent_id), parent_id=parent_id)
        self.groups.append(group)
        return group

    def _group_name(self, name: str, parent_id: str | None, excluded_id: str | None = None) -> str:
        name = name.strip()
        if not name or any(group.parent_id == parent_id and group.id != excluded_id
                           and group.name.casefold() == name.casefold()
                           for group in self.groups):
            raise ValueError("Choose a nonempty name that is unique in this folder.")
        return name

    def rename_group(self, group_id: str, name: str) -> None:
        self._require_unlocked()
        group = next((group for group in self.groups if group.id == group_id), None)
        if group is None:
            raise KeyError("Group does not exist.")
        group.name = self._group_name(name, group.parent_id, group_id)

    def delete_group(self, group_id: str) -> None:
        self._require_unlocked()
        self._check_group(group_id)
        parent = next(group.parent_id for group in self.groups if group.id == group_id)
        used_names = {group.name.casefold() for group in self.groups
                      if group.parent_id == parent and group.id != group_id}
        for group in self.groups:
            if group.parent_id == group_id:
                name, suffix = group.name, 2
                while group.name.casefold() in used_names:
                    group.name = f"{name} ({suffix})"
                    suffix += 1
                used_names.add(group.name.casefold())
                group.parent_id = parent
        self.groups = [group for group in self.groups if group.id != group_id]
        for entry in self.entries:
            if entry.group_id == group_id:
                entry.group_id = None

    def group_descendants(self, group_id: str) -> set[str]:
        self._require_unlocked()
        self._check_group(group_id)
        result = {group_id}
        pending = [group_id]
        while pending:
            parent = pending.pop()
            for group in self.groups:
                if group.parent_id == parent and group.id not in result:
                    result.add(group.id)
                    pending.append(group.id)
        return result

    def group_path(self, group_id: str) -> str:
        self._require_unlocked()
        lookup = {group.id: group for group in self.groups}
        names = []
        while group_id is not None:
            group = lookup[group_id]
            names.append(group.name)
            group_id = group.parent_id
        return " / ".join(reversed(names))
