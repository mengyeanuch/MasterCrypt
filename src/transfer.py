"""Import previews, duplicate handling, and encrypted or plaintext exports."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import shutil
import stat
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

import crypto
import storage
from vault import Entry, Vault, _id

PORTABLE = "MasterCrypt portable export"
CSV_LABELS = {
    "title": "Title", "username": "Username", "password": "Password", "url": "Website URL",
    "group": "Group / folder", "notes": "Notes", "tags": "Tags", "favorite": "Favorite",
    "created_at": "Created time", "modified_at": "Modified time",
}
CSV_FIELDS = tuple(CSV_LABELS)
CSV_ALIASES = {
    "title": ("name", "entry name", "entry title"),
    "username": ("user name", "login username", "login", "email", "login email"),
    "password": ("login password", "pass", "secret"),
    "url": ("website", "website url", "uri", "login uri", "login url", "login urls", "address"),
    "group": ("folder", "group name", "group path", "folder path", "group/folder"),
    "notes": ("note", "comments", "extra"),
    "tags": ("labels", "tag"),
    "favorite": ("favourite", "starred"),
    "created_at": ("created", "created time", "creation time", "date created", "created date", "creation date"),
    "modified_at": ("modified", "modified time", "modification time", "last modified",
                    "last modification time", "last modified time", "last modified at", "date modified",
                    "modified date", "last modified date", "last modification date",
                    "updated", "updated at", "update time", "updated time", "updated date"),
}
MAX_RECORDS = 10_000


@dataclass
class Preview:
    entries: list[Entry] = field(default_factory=list, repr=False)
    folders: dict[str, tuple[str, ...]] = field(default_factory=dict)
    unsupported: int = 0
    failed: int = 0
    omissions: set[str] = field(default_factory=set)
    mapped_fields: frozenset[str] | None = None

    def append(self, **fields):
        try:
            self.entries.append(Entry.from_dict(Entry(**fields).to_dict()))
        except (ValueError, TypeError):
            self.failed += 1


def portable_export(vault: Vault, path: Path, password: str, selected=None) -> None:
    if not password:
        raise ValueError("Choose an export password.")
    vault._require_unlocked()
    selected = None if selected is None else set(selected)
    entries = [entry.to_dict() for entry in vault.entries if selected is None or entry.id in selected]
    groups = [vars(group) for group in vault.groups]
    salt = crypto.generate_salt()
    params = crypto.KdfParams()
    header = {"format": PORTABLE, "version": 1, "kdf": "Argon2id", "cipher": "AES-256-GCM",
              "salt": storage.encode_binary(salt), "parameters": params.to_dict()}
    key = crypto.derive_key(password, salt, params)
    payload = json.dumps({"entries": entries, "groups": groups}, ensure_ascii=False).encode()
    nonce, sealed = crypto.encrypt(key, payload, crypto.canonical_aad(header))
    raw = json.dumps(dict(header, nonce=storage.encode_binary(nonce),
                          ciphertext=storage.encode_binary(sealed))).encode()
    if len(raw) > storage.MAX_FILE_SIZE:
        raise ValueError("Export exceeds the 16 MiB limit.")
    storage._write_atomic(path, raw, overwrite=False)


def portable_preview(raw: bytes, password: str) -> Preview:
    document = storage.parse_json(raw)
    if (set(document) != {"format", "version", "kdf", "cipher", "salt", "parameters", "nonce", "ciphertext"}
            or document["format"] != PORTABLE or type(document["version"]) is not int
            or document["version"] != 1 or document["kdf"] != "Argon2id"
            or document["cipher"] != "AES-256-GCM"):
        raise ValueError("Unsupported MasterCrypt portable export.")
    nonce = storage.decode_binary(document.pop("nonce"), crypto.NONCE_LEN)
    ciphertext = storage.decode_binary(document.pop("ciphertext"))
    salt = storage.decode_binary(document["salt"], crypto.SALT_LEN)
    key = crypto.derive_key(password, salt, crypto.KdfParams.from_dict(document["parameters"]))
    data = storage.parse_json(crypto.decrypt(key, nonce, ciphertext, crypto.canonical_aad(document)))
    if set(data) != {"entries", "groups"}:
        raise ValueError("Invalid portable export contents.")
    lookup = {}
    for group in records(data["groups"]):
        if (not isinstance(group, dict) or set(group) != {"id", "name", "parent_id"}
                or not isinstance(group["id"], str) or group["id"] in lookup
                or not isinstance(group["name"], str) or not group["name"].strip()
                or (group["parent_id"] is not None and not isinstance(group["parent_id"], str))):
            raise ValueError("Invalid portable folder.")
        lookup[group["id"]] = group
    result = Preview()
    for id_ in lookup:
        names, seen = [], set()
        parent = id_
        while parent is not None:
            if parent in seen or parent not in lookup or len(seen) >= 64:
                raise ValueError("Invalid portable folder hierarchy.")
            seen.add(parent)
            names.append(lookup[parent]["name"])
            parent = lookup[parent]["parent_id"]
        result.folders[id_] = tuple(reversed(names))
    for item in records(data["entries"]):
        entry = Entry.from_dict(item)
        if entry.group_id is not None and entry.group_id not in lookup:
            raise ValueError("Portable entry references an unknown folder.")
        result.entries.append(entry)
    return result


def records(value) -> list:
    if not isinstance(value, list) or len(value) > MAX_RECORDS:
        raise ValueError("Invalid records or record count exceeds 10,000.")
    return value


def _csv_reader(raw: bytes):
    text = raw.decode("utf-8-sig")
    # Count parsed header cells so commas inside quoted header names stay literal.
    candidates = []
    for delimiter in (",", ";", "\t"):
        reader = csv.reader(io.StringIO(text, newline=""), delimiter=delimiter, strict=True)
        try:
            header = next(reader, [])
        except csv.Error:
            continue
        candidates.append((header, reader))
    if not candidates:
        raise ValueError("Invalid CSV header.")
    header, reader = max(candidates, key=lambda candidate: len(candidate[0]))
    if (not header or len(header) > 100 or len(set(header)) != len(header)
            or any(not column.strip() for column in header)):
        raise ValueError("CSV must have 1–100 unique column names.")
    return header, reader


def csv_columns(raw: bytes) -> list[str]:
    return _csv_reader(raw)[0]


def suggest_csv_mapping(columns: list[str]) -> dict[str, str]:
    def normalized(name):
        return "".join(char for char in name.casefold() if char.isalnum())

    by_name = {}
    for column in columns:
        by_name.setdefault(normalized(column), column)
    mapping = {}
    for field, aliases in CSV_ALIASES.items():
        for alias in (field, *aliases):
            column = by_name.pop(normalized(alias), None)
            if column is not None:
                mapping[field] = column
                break
    return mapping


def csv_preview(raw: bytes, mapping: dict[str, str]) -> Preview:
    columns, reader = _csv_reader(raw)
    if "title" not in mapping:
        raise ValueError("Map at least the title column.")
    if not all(key in CSV_FIELDS and value in columns for key, value in mapping.items()):
        raise ValueError("Choose a CSV column for each mapped field.")
    if len(set(mapping.values())) != len(mapping):
        raise ValueError("Map each CSV column to only one field.")
    indexes = {field: columns.index(column) for field, column in mapping.items()}
    result = Preview(mapped_fields=frozenset(mapping))
    folder_ids = {}
    for count, row in enumerate(reader, 1):
        if count > MAX_RECORDS:
            raise ValueError("CSV exceeds 10,000 records.")
        if not row:
            continue
        if len(row) != len(columns):
            result.failed += 1
            continue
        fields = {key: row[index] for key, index in indexes.items()}
        group = fields.pop("group", "")
        parts = tuple(part.strip() for part in group.replace("\\", "/").split("/") if part.strip())
        if len(parts) > 64:
            result.failed += 1
            continue
        if parts:
            if parts not in folder_ids:
                folder_ids[parts] = _id()
                result.folders[folder_ids[parts]] = parts
            fields["group_id"] = folder_ids[parts]
        if "tags" in fields:
            fields["tags"] = [tag.strip() for tag in fields["tags"].split(",") if tag.strip()]
        if "favorite" in fields:
            fields["favorite"] = fields["favorite"].strip().casefold() in {"true", "1", "yes"}
        for key in ("created_at", "modified_at"):
            if key in fields:
                fields[key] = fields[key].strip()
        result.append(**fields)
    if set(columns) - set(mapping.values()):
        result.omissions.add("Unmapped CSV columns")
    return result


def csv_export(vault: Vault, path: Path, fields: list[str], selected=None) -> None:
    vault._require_unlocked()
    if not fields or any(key not in CSV_FIELDS for key in fields):
        raise ValueError("Select at least one valid CSV field.")
    selected = None if selected is None else set(selected)
    stream = io.StringIO(newline="")
    writer = csv.writer(stream)
    writer.writerow(fields)
    for entry in vault.entries:
        if selected is not None and entry.id not in selected:
            continue
        values = {"group": vault.group_path(entry.group_id) if entry.group_id else "",
                  "tags": ",".join(entry.tags)}
        writer.writerow(values[key] if key in values else getattr(entry, key) for key in fields)
    # Explicit plaintext export writes only to its requested destination.
    with Path(path).open("xb") as output:
        storage._restrict_access(Path(path))
        output.write(stream.getvalue().encode("utf-8"))


def archive_contents(raw: bytes) -> dict[str, bytes]:
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            result, seen = {}, set()
            members = archive.infolist()
            if len(members) > 4096 or sum(member.file_size for member in members) > storage.MAX_FILE_SIZE:
                raise ValueError("Archive exceeds the file count or decompression limit.")
            for member in members:
                name = member.filename
                parts = PurePosixPath(name)
                if (not name or not parts.parts or parts.is_absolute() or ":" in name or "\\" in name
                        or ".." in parts.parts or stat.S_ISLNK(member.external_attr >> 16)
                        or member.flag_bits & 1 or name in seen):
                    raise ValueError("Archive contains an unsafe, encrypted, or duplicate path.")
                seen.add(name)
                if not member.is_dir():
                    with archive.open(member) as source:
                        data = source.read(member.file_size + 1)
                    if len(data) != member.file_size:
                        raise ValueError("Invalid archive member length.")
                    result[name] = data
            return result
    except (zipfile.BadZipFile, NotImplementedError) as exc:
        raise ValueError("Invalid or unsupported ZIP archive.") from exc


def _proton_data(raw: bytes) -> tuple[bytes, bool]:
    if raw.startswith(b"PK"):
        files = archive_contents(raw)
        candidates = [(name, data) for name, data in files.items()
                      if PurePosixPath(name).name.lower() in
                      {"data.json", "data.pgp", "data.json.pgp", "protonpass.json", "protonpass.pgp"}]
        if len(candidates) != 1:
            raise ValueError("Select a Proton Pass ZIP with exactly one data file.")
        name, raw = candidates[0]
        return raw, name.endswith(".pgp") or not raw.lstrip().startswith(b"{")
    return raw, not raw.lstrip(b"\xef\xbb\xbf \r\n\t").startswith(b"{")


def proton_encrypted(raw: bytes) -> bool:
    return _proton_data(raw)[1]


def _gpg_decrypt(raw: bytes, password: str) -> bytes:
    executable = shutil.which("gpg")
    if not executable:
        raise ValueError("Install GnuPG to import encrypted Proton Pass exports.")
    if not password or any(char in password for char in "\r\n\x00"):
        raise ValueError("Enter an export password without line breaks.")
    with tempfile.TemporaryDirectory(prefix="mastercrypt-gpg-") as folder:
        encrypted = Path(folder) / "export.pgp"
        storage._write_atomic(encrypted, raw, overwrite=False)
        try:
            result = subprocess.run(
                [executable, "--no-options", "--homedir", folder, "--batch", "--no-tty",
                 "--pinentry-mode", "loopback", "--no-symkey-cache", "--passphrase-fd", "0",
                 "--max-output", str(storage.MAX_FILE_SIZE), "--output", "-", "--decrypt", str(encrypted)],
                input=(password + "\n").encode(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                timeout=20, check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ValueError("OpenPGP import exceeded its time limit.") from exc
    if result.returncode or len(result.stdout) > storage.MAX_FILE_SIZE:
        raise crypto.AuthenticationFailed("Proton Pass export could not be authenticated.")
    return result.stdout


def proton_preview(raw: bytes, password: str = "") -> Preview:
    raw, encrypted = _proton_data(raw)
    data = storage.parse_json(_gpg_decrypt(raw, password) if encrypted else raw)
    vaults = data.get("vaults")
    if not isinstance(vaults, dict) or len(vaults) > 1000:
        raise ValueError("Invalid Proton Pass vault collection.")
    result = Preview()
    for key, group in vaults.items():
        if not isinstance(group, dict):
            raise ValueError("Invalid Proton Pass vault.")
        name = group.get("name")
        result.folders[key] = (name,) if isinstance(name, str) and name.strip() else ("Proton Pass",)
        for item in records(group.get("items")):
            if len(result.entries) + result.failed + result.unsupported >= MAX_RECORDS:
                raise ValueError("Proton Pass export exceeds 10,000 items.")
            if not isinstance(item, dict) or not isinstance(item.get("data"), dict):
                result.failed += 1
                continue
            item = item["data"]
            if item.get("type") not in {"login", "note"}:
                result.unsupported += 1
                continue
            content, metadata = item.get("content"), item.get("metadata")
            if not isinstance(content, dict) or not isinstance(metadata, dict):
                result.failed += 1
                continue
            urls = content.get("urls") or []
            if not isinstance(urls, list) or any(not isinstance(url, str) for url in urls):
                result.failed += 1
                continue
            extras = {f"URL {index}": url for index, url in enumerate(urls[1:], 2)}
            if content.get("totpUri"):
                extras["TOTP"] = content["totpUri"]
            if item.get("extraFields") or content.get("passkeys") or item.get("files"):
                result.omissions.add("Proton Pass custom fields, passkeys or file references")
            result.append(title=metadata.get("name"), notes=metadata.get("note") or "",
                          username=content.get("itemUsername") or content.get("username")
                          or content.get("itemEmail") or "", password=content.get("password") or "",
                          url=urls[0] if urls else "", group_id=key, custom_fields=extras)
    return result


def onepassword_preview(raw: bytes, password: str = "") -> Preview:
    archive = archive_contents(raw)
    attributes = storage.parse_json(archive.get("export.attributes", b""))
    if attributes.get("version") not in (1, 2, 3, "1", "2", "3"):
        raise ValueError("Unsupported 1PUX version.")
    data = storage.parse_json(archive.get("export.data", b""))
    result = Preview()
    if any(name.startswith("files/") for name in archive):
        result.omissions.add("1Password file attachments")
    for account in records(data.get("accounts")):
        if not isinstance(account, dict):
            raise ValueError("Invalid 1Password account.")
        for vault in records(account.get("vaults")):
            if not isinstance(vault, dict) or not isinstance(vault.get("attrs"), dict):
                raise ValueError("Invalid 1Password vault.")
            key = _id()
            name = vault["attrs"].get("name")
            result.folders[key] = (name,) if isinstance(name, str) and name.strip() else ("1Password",)
            for item in records(vault.get("items")):
                if len(result.entries) + result.failed + result.unsupported >= MAX_RECORDS:
                    raise ValueError("1PUX exceeds 10,000 items.")
                if not isinstance(item, dict):
                    result.failed += 1
                    continue
                if item.get("categoryUuid") not in {"001", "003", "005"}:
                    result.unsupported += 1
                    continue
                overview, details = item.get("overview"), item.get("details")
                if not isinstance(overview, dict) or not isinstance(details, dict):
                    result.failed += 1
                    continue
                fields = {field["designation"]: field.get("value") or ""
                          for field in records(details.get("loginFields", []))
                          if isinstance(field, dict) and field.get("designation") in {"username", "password"}}
                if details.get("sections") or details.get("passwordHistory") or overview.get("urls"):
                    result.omissions.add("1Password sections, history or additional URLs")
                result.append(title=overview.get("title"), notes=details.get("notesPlain") or "",
                              url=overview.get("url") or "", tags=overview.get("tags") or [],
                              group_id=key, **fields)
    return result


def _bitwarden_decrypt(document: dict, password: str) -> dict:
    from cryptography.hazmat.primitives import hashes, hmac, padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
    from cryptography.exceptions import InvalidSignature
    import argon2.low_level

    if document.get("passwordProtected") is not True:
        raise ValueError("Account-restricted Bitwarden exports require the original Bitwarden account. "
                         "Export again using Bitwarden’s password-protected option.")
    salt, iterations, kind = (document.get(key) for key in ("salt", "kdfIterations", "kdfType"))
    if not isinstance(salt, str) or not 1 <= len(salt) <= 256 or type(iterations) is not int:
        raise ValueError("Invalid Bitwarden key parameters.")
    if type(kind) is int and kind == 0 and 1 <= iterations <= 2_000_000:
        root = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), iterations)
    elif type(kind) is int and kind == 1:
        memory, lanes = document.get("kdfMemory"), document.get("kdfParallelism")
        if type(memory) is not int:
            raise ValueError("Invalid Bitwarden Argon2id parameters.")
        params = crypto.KdfParams.from_dict(
            {"memory": memory * 1024, "iterations": iterations, "parallelism": lanes})
        root = argon2.low_level.hash_secret_raw(
            password.encode(), hashlib.sha256(salt.encode()).digest(), params.iterations,
            params.memory, params.parallelism, 32, argon2.low_level.Type.ID)
    else:
        raise ValueError("Unsupported Bitwarden key derivation settings.")
    enc, mac = (HKDFExpand(hashes.SHA256(), 32, name).derive(root) for name in (b"enc", b"mac"))

    def decrypt_field(value):
        if not isinstance(value, str) or not value.startswith("2.") or value.count("|") != 2:
            raise ValueError("Unsupported Bitwarden encrypted value.")
        iv, encrypted, tag = (storage.decode_binary(part) for part in value[2:].split("|"))
        if len(iv) != 16 or not encrypted or len(encrypted) % 16 or len(tag) != 32:
            raise ValueError("Invalid Bitwarden encrypted value.")
        validator = hmac.HMAC(mac, hashes.SHA256())
        validator.update(iv + encrypted)
        try:
            validator.verify(tag)
        except InvalidSignature as exc:
            raise crypto.AuthenticationFailed("Bitwarden export authentication failed.") from exc
        cipher = Cipher(algorithms.AES(enc), modes.CBC(iv)).decryptor()
        unpad = padding.PKCS7(128).unpadder()
        return unpad.update(cipher.update(encrypted) + cipher.finalize()) + unpad.finalize()

    decrypt_field(document.get("encKeyValidation_DO_NOT_EDIT"))
    return storage.parse_json(decrypt_field(document.get("data")))


def bitwarden_preview(raw: bytes, password: str) -> Preview:
    document = storage.parse_json(raw)
    if document.get("encrypted") is True:
        document = _bitwarden_decrypt(document, password)
    if document.get("encrypted", False) is not False:
        raise ValueError("Invalid Bitwarden export.")
    result = Preview()
    for folder in records(document.get("folders", [])):
        if not isinstance(folder, dict) or not isinstance(folder.get("name"), str):
            raise ValueError("Invalid Bitwarden folder.")
        if not isinstance(folder.get("id"), str) or not folder["name"].strip():
            raise ValueError("Invalid Bitwarden folder.")
        result.folders[folder["id"]] = (folder["name"],)
    for item in records(document.get("items")):
        if not isinstance(item, dict):
            result.failed += 1
            continue
        if item.get("type") not in (1, 2):
            result.unsupported += 1
            continue
        login = item.get("login") or {}
        if not isinstance(login, dict) or not isinstance(login.get("uris") or [], list):
            result.failed += 1
            continue
        uris = [uri.get("uri") for uri in login.get("uris") or [] if isinstance(uri, dict)]
        fields = {field["name"]: field.get("value") or "" for field in records(item.get("fields") or [])
                  if isinstance(field, dict) and isinstance(field.get("name"), str)}
        if login.get("totp"):
            fields.setdefault("TOTP", login["totp"])
        for index, uri in enumerate(uris[1:], 2):
            fields.setdefault(f"URL {index}", uri or "")
        if item.get("passwordHistory") or item.get("attachments") or login.get("fido2Credentials"):
            result.omissions.add("Bitwarden password history, attachments or passkeys")
        result.append(title=item.get("name"), username=login.get("username") or "",
                      password=login.get("password") or "", notes=item.get("notes") or "",
                      url=(uris[0] or "") if uris else "", favorite=item.get("favorite", False),
                      group_id=item.get("folderId"), custom_fields=fields)
    return result


def _import_url(value: str) -> tuple[str, str, str]:
    value = value.strip()
    if not value:
        return "", "", ""
    try:
        parsed = urlsplit(value if "://" in value else "//" + value)
        if parsed.hostname and parsed.username is None:
            host = parsed.hostname.casefold().rstrip(".")
            port = parsed.port
            default_port = {"http": 80, "https": 443}.get(parsed.scheme)
            if port is not None and port != default_port:
                host = f"{host}:{port}"
            return host, parsed.path.rstrip("/"), parsed.query
    except ValueError:
        pass
    return value, "", ""


def _duplicate_candidates(entry: Entry, candidates, *, sparse: bool, replacing: bool) -> list[Entry]:
    username = entry.username.strip()
    candidates = [item for item in candidates if (sparse and not username)
                  or item.username.strip() == username]
    if not entry.url.strip():
        return candidates if sparse else [item for item in candidates if not item.url.strip()]
    url = _import_url(entry.url)
    normalized = [(item, _import_url(item.url)) for item in candidates]
    exact = [item for item, other_url in normalized if other_url == url]
    if exact or not replacing:
        return exact
    return [item for item, other_url in normalized if not other_url[0] or other_url[0] == url[0]]


def commit_preview(vault: Vault, preview: Preview, policy: str, *, apply=True) -> dict:
    if policy not in {"skip", "keep", "replace"}:
        raise ValueError("Choose a valid duplicate policy.")
    vault._require_unlocked()
    counts = {"imported": 0, "replaced": 0, "passwords_replaced": 0, "unchanged": 0,
              "skipped": 0, "ambiguous": 0,
              "failed": preview.failed, "unsupported": preview.unsupported}
    mapped = preview.mapped_fields
    use_group = mapped is None or "group" in mapped

    existing: dict[str, dict[str, Entry]] = {}
    for entry in vault.entries:
        existing.setdefault(entry.title.strip().casefold(), {})[entry.id] = entry
    groups = {(group.parent_id, group.name.casefold()): group.id for group in vault.groups}
    for entry in preview.entries:
        titled = existing.setdefault(entry.title.strip().casefold(), {})
        candidates = _duplicate_candidates(entry, titled.values(), sparse=mapped is not None,
                                           replacing=policy == "replace")
        if candidates and policy == "skip":
            counts["skipped"] += 1
            continue
        path = preview.folders.get(entry.group_id, ())
        if len(candidates) > 1 and use_group:
            existing_group = None
            for name in path:
                group_key = existing_group, name.strip().casefold()
                if group_key not in groups:
                    break
                existing_group = groups[group_key]
            else:
                in_folder = [item for item in candidates if item.group_id == existing_group]
                if in_folder:
                    candidates = in_folder
        if len(candidates) > 1 and policy == "replace":
            counts["ambiguous"] += 1
            continue
        current = candidates[0] if candidates and policy == "replace" else None
        group_id = None
        for name in path:
            group_key = group_id, name.strip().casefold()
            if group_key not in groups:
                groups[group_key] = vault.add_group(name, group_id).id if apply else _id()
            group_id = groups[group_key]
        if current:
            values = entry.to_dict()
            del values["id"]
            if mapped is not None:
                values = {name: value for name, value in values.items() if name in mapped
                          and (value or name not in {"password", "username", "url", "created_at", "modified_at"})}
            if use_group:
                values["group_id"] = group_id
            incoming = replace(current, **values)
            if incoming == current:
                counts["unchanged"] += 1
                continue
            updated = vault.update_entry(current.id, **values) if apply else incoming
            titled[current.id] = updated
            counts["replaced"] += 1
            if updated.password != current.password:
                counts["passwords_replaced"] += 1
        else:
            added = replace(entry, id=_id(), group_id=group_id)
            titled[added.id] = vault.add_entry(added) if apply else added
            counts["imported"] += 1
    return counts
