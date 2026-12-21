"""Unlocked vault data, validation, and encrypted persistence."""

from __future__ import annotations

import json
import hashlib
import secrets
import uuid
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path

import crypto
import storage
from password_policy import validate_master_password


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
    tags: list[str] = field(default_factory=list)
    custom_fields: dict[str, str] = field(default_factory=dict, repr=False)
    attachments: dict[str, str] = field(default_factory=dict, repr=False)
    generator_rules: dict = field(default_factory=dict, repr=False)
    created_at: str = ""
    modified_at: str = ""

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
        for timestamp in (entry.created_at, entry.modified_at):
            if (not isinstance(timestamp, str) or len(timestamp) > 128
                    or any(ord(char) < 32 for char in timestamp)):
                raise storage.VaultFormatError("Invalid credential timestamp.")
        if not entry.id or not entry.title.strip():
            raise storage.VaultFormatError("Credentials need an ID and title.")
        if type(entry.favorite) is not bool:
            raise storage.VaultFormatError("Favorite must be true or false.")
        if entry.group_id is not None and not isinstance(entry.group_id, str):
            raise storage.VaultFormatError("Invalid credential group.")
        if (not isinstance(entry.tags, list) or len(entry.tags) > 100
                or not all(isinstance(tag, str) and tag.strip() for tag in entry.tags)):
            raise storage.VaultFormatError("Invalid tags.")
        for values in (entry.custom_fields, entry.attachments):
            if (not isinstance(values, dict) or len(values) > 100
                    or not all(isinstance(name, str) and name.strip() and isinstance(value, str)
                               for name, value in values.items())):
                raise storage.VaultFormatError("Invalid custom fields or attachments.")
        for value in entry.attachments.values():
            if len(value) > 3 * 1024 * 1024 or len(storage.decode_binary(value)) > 2 * 1024 * 1024:
                raise storage.VaultFormatError("Attachments are limited to 2 MiB each.")
        if not isinstance(entry.generator_rules, dict):
            raise storage.VaultFormatError("Invalid password generator rules.")
        for key, value in entry.generator_rules.items():
            if key == "length" and type(value) is int and 12 <= value <= 64:
                continue
            if key in {"lowercase", "uppercase", "digits", "symbols", "extended", "custom_mode"} and type(value) is bool:
                continue
            if key in {"custom", "exclude"} and isinstance(value, str) and len(value) <= 1024:
                continue
            raise storage.VaultFormatError("Invalid password generator rule.")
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
        self.trash: list[Entry] = []
        self.history: list[Entry] = []
        # Keep legacy fields so older vaults still round-trip unchanged.
        self.generated: list[str] = []
        self.activity: list[list[str]] = []
        self.browser: dict = {}
        self._key: bytes | None = key
        self._revision: bytes | None = None

    @property
    def is_unlocked(self) -> bool:
        return self._key is not None

    def _require_unlocked(self) -> None:
        if not self.is_unlocked:
            raise VaultLockedError("Unlock the vault first.")

    @classmethod
    def create(cls, path: Path, password: str) -> Vault:
        validate_master_password(password)
        key = secrets.token_bytes(crypto.KEY_LEN)
        header = cls._wrap(key, password, crypto.KdfParams())
        vault = cls(path, header, [], key)
        vault.save(overwrite=False)
        return vault

    @classmethod
    def open(cls, path: Path, password: str) -> Vault:
        raw = storage.read_bounded(path)
        document = storage.decode_vault(raw)
        key = cls._password_key(document, password)
        return cls.open_with_key(path, key, document=document, raw=raw)

    @staticmethod
    def _password_key(document: dict, password: str) -> bytes:
        key = crypto.derive_key(
            password, storage.decode_binary(document["salt"], crypto.SALT_LEN),
            crypto.KdfParams.from_dict(document["kdf_parameters"]),
        )
        if document["format_version"] == crypto.CURRENT_FORMAT_VERSION:
            key = crypto.decrypt(
                key, storage.decode_binary(document["wrap_nonce"], crypto.NONCE_LEN),
                storage.decode_binary(document["wrapped_key"], crypto.KEY_LEN + 16),
                crypto.canonical_aad(storage.wrap_header(document)),
            )
        return key

    @staticmethod
    def _wrap(key: bytes, password: str, params: crypto.KdfParams) -> dict:
        salt = crypto.generate_salt()
        header = storage.build_header(salt, params.to_dict(), bytes(crypto.NONCE_LEN))
        header["format_version"] = crypto.CURRENT_FORMAT_VERSION
        nonce, wrapped = crypto.encrypt(
            crypto.derive_key(password, salt, params), key,
            crypto.canonical_aad(storage.wrap_header(header)),
        )
        return dict(header, wrap_nonce=storage.encode_binary(nonce),
                    wrapped_key=storage.encode_binary(wrapped))

    @classmethod
    def open_with_key(cls, path: Path, key: bytes, *, document: dict | None = None,
                      raw: bytes | None = None) -> Vault:
        if raw is None:
            raw = storage.read_bounded(path)
            saved = storage.decode_vault(raw)
            if document is not None and saved != document:
                raise storage.VaultConflictError("Vault changed while it was being opened.")
            document = saved
        header = {name: value for name, value in document.items() if name != "ciphertext"}
        plaintext = crypto.decrypt(
            key, storage.decode_binary(header["nonce"], crypto.NONCE_LEN),
            storage.decode_binary(document["ciphertext"]),
            crypto.canonical_aad(storage.aad_header(header)),
        )
        payload = storage.parse_json(plaintext)
        collections = {"entries", "groups", "trash", "history", "generated", "activity"}
        if not {"entries"} <= payload.keys() <= collections | {"browser"}:
            raise storage.VaultFormatError("Invalid vault payload fields.")
        if any(not isinstance(payload.get(name, []), list) for name in collections):
            raise storage.VaultFormatError("Invalid vault collections.")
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
        vault._revision = hashlib.sha256(raw).digest()
        vault.groups = groups
        vault.trash = [Entry.from_dict(data) for data in payload.get("trash", [])]
        vault.history = [Entry.from_dict(data) for data in payload.get("history", [])]
        vault.generated = payload.get("generated", [])
        vault.activity = payload.get("activity", [])
        vault.browser = payload.get("browser", {})
        if not isinstance(vault.browser, dict):
            raise storage.VaultFormatError("Invalid browser settings.")
        if (not all(isinstance(value, str) for value in vault.generated)
                or not all(isinstance(event, list) and len(event) == 2
                           and all(isinstance(value, str) for value in event)
                           for event in vault.activity)):
            raise storage.VaultFormatError("Invalid generator or activity history.")
        parents = {group.id: group.parent_id for group in groups}
        verified = {None}
        for group in groups:
            seen = set()
            parent = group.id
            while parent not in verified:
                if parent not in parents or parent in seen:
                    raise storage.VaultFormatError("Invalid or cyclic group hierarchy.")
                seen.add(parent)
                parent = parents[parent]
            verified.update(seen)
        return vault

    def session_key(self) -> bytes:
        self._require_unlocked()
        return self._key

    def verify_password(self, password: str) -> bool:
        self._require_unlocked()
        try:
            candidate = self._password_key(self._header, password)
        except crypto.AuthenticationFailed:
            return False
        return secrets.compare_digest(candidate, self._key)

    def save(self, *, overwrite: bool = True) -> None:
        self._require_unlocked()
        self._header = self._write(self._header, self._key, overwrite=overwrite)

    def change_password(self, current: str, new: str) -> None:
        if not new or current == new:
            raise ValueError("Choose a different master password.")
        validate_master_password(new)
        self._reprotect(current, new)

    def rotate_key(self, password: str) -> None:
        self._reprotect(password, password, rotate=True)

    def upgrade_kdf(self, password: str, params: crypto.KdfParams) -> None:
        current = crypto.KdfParams.from_dict(self._header["kdf_parameters"])
        if params.memory < current.memory or params.iterations < current.iterations:
            raise ValueError("KDF memory and iterations cannot decrease.")
        self._reprotect(password, password, params=params)

    def _reprotect(self, current: str, new: str, *, rotate=False, params=None) -> None:
        if not self.verify_password(current):
            raise crypto.AuthenticationFailed("Incorrect master password.")
        legacy = self._header["format_version"] == crypto.LEGACY_FORMAT_VERSION
        if legacy:
            self.backup(self.path.with_name(f"{self.path.stem}.before-v2-{uuid.uuid4().hex}.mcvault"))
        key = secrets.token_bytes(crypto.KEY_LEN) if rotate or legacy else self._key
        params = params or crypto.KdfParams.from_dict(self._header["kdf_parameters"])
        header = self._wrap(key, new, params)
        self._header = self._write(header, key)
        self._key = key

    def backup(self, destination: Path) -> None:
        self._require_unlocked()
        raw = storage.read_bounded(self.path)
        if hashlib.sha256(raw).digest() != self._revision:
            raise storage.VaultConflictError("Vault changed on disk. Reopen it to back up its latest contents.")
        checked = self.open_with_key(self.path, self._key, document=storage.decode_vault(raw), raw=raw)
        checked.lock()
        storage._write_atomic(destination, raw, overwrite=False, validate=storage.decode_vault)

    def save_copy(self, destination: Path) -> None:
        self._require_unlocked()
        clone = Vault(destination, self._header, self.entries, self._key)
        clone.groups, clone.trash, clone.history = self.groups, self.trash, self.history
        clone.generated, clone.activity = self.generated, self.activity
        clone.browser = self.browser
        clone.save(overwrite=False)

    def snapshot(self) -> tuple:
        from copy import deepcopy
        return deepcopy((self.entries, self.groups, self.trash, self.history, self.generated,
                         self.activity, self.browser))

    def restore_snapshot(self, snapshot: tuple) -> None:
        (self.entries, self.groups, self.trash, self.history, self.generated,
         self.activity, self.browser) = snapshot

    def _write(self, header: dict, key: bytes, *, overwrite: bool = True) -> dict:
        payload = {"entries": [entry.to_dict() for entry in self.entries],
                   "groups": [asdict(group) for group in self.groups]}
        if header["format_version"] == crypto.LEGACY_FORMAT_VERSION:
            extended = ("tags", "custom_fields", "attachments", "generator_rules",
                        "created_at", "modified_at")
            if (any((self.trash, self.history, self.generated, self.activity, self.browser))
                    or any(entry[field] for entry in payload["entries"] for field in extended)):
                raise storage.VaultFormatError("Change the master password in Security settings to upgrade "
                                               "this older vault before saving new fields.")
            for entry in payload["entries"]:
                for field in extended:
                    del entry[field]
        if header["format_version"] == crypto.CURRENT_FORMAT_VERSION:
            payload.update(trash=[item.to_dict() for item in self.trash],
                           history=[item.to_dict() for item in self.history],
                           generated=self.generated, activity=self.activity, browser=self.browser)
        nonce, ciphertext = crypto.encrypt(
            key, json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            crypto.canonical_aad(storage.aad_header(header)),
        )
        header = {**header, "nonce": storage.encode_binary(nonce)}
        self._revision = storage.write_vault_atomic(
            self.path, {**header, "ciphertext": storage.encode_binary(ciphertext)},
            overwrite=overwrite, expected=self._revision if overwrite else None,
        )
        return header

    def lock(self) -> None:
        self._key = None
        self.entries.clear()
        self.groups.clear()
        self.trash.clear()
        self.history.clear()
        self.generated.clear()
        self.activity.clear()
        self.browser.clear()

    def _check_group(self, group_id: str | None) -> None:
        if group_id is not None and not any(group.id == group_id for group in self.groups):
            raise ValueError("Group does not exist.")

    def add_entry(self, entry: Entry) -> Entry:
        self._require_unlocked()
        entry = Entry.from_dict(entry.to_dict())
        self._check_group(entry.group_id)
        if any(item.id == entry.id for item in self.entries):
            raise ValueError("Credential ID already exists.")
        if (self._header["format_version"] == crypto.CURRENT_FORMAT_VERSION
                and not (entry.created_at or entry.modified_at)):
            entry.created_at = entry.modified_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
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
        if self._header["format_version"] == crypto.CURRENT_FORMAT_VERSION and old != updated:
            if not changes.get("modified_at"):
                updated.modified_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
            self.history.append(old)
        self.entries[self.entries.index(old)] = updated
        return updated

    def delete_entry(self, entry_id: str) -> None:
        entry = self.get_entry(entry_id)
        if self._header["format_version"] == crypto.CURRENT_FORMAT_VERSION:
            self.trash.append(entry)
        self.entries.remove(entry)

    def restore_entry(self, index: int, *, history: bool = False) -> Entry:
        self._require_unlocked()
        source = self.history if history else self.trash
        entry = source[index]
        group_id = entry.group_id if any(group.id == entry.group_id for group in self.groups) else None
        result = self.add_entry(replace(entry, id=_id(), group_id=group_id))
        if not history:
            source.pop(index)
        return result

    def search(self, query: str) -> list[Entry]:
        self._require_unlocked()
        query = query.casefold()
        return [entry for entry in self.entries
                if any(query in value.casefold() for value in
                       (entry.title, entry.username, entry.url, *entry.tags))]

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
