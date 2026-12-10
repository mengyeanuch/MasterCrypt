"""The vault file format, atomic writes, and encrypted backups."""

from __future__ import annotations

import base64
import binascii
import csv
import json
import os
import subprocess
import tempfile
from pathlib import Path

from crypto import FORMAT_VERSION, NONCE_LEN, SALT_LEN, KdfParams

VAULT_EXTENSION = ".mcvault"
MAX_FILE_SIZE = 16 * 1024 * 1024
HEADER_FIELDS = ("format_version", "kdf", "kdf_parameters", "salt", "cipher", "nonce")
AAD_FIELDS = HEADER_FIELDS[:-1]


class VaultFormatError(ValueError):
    """The file is malformed, unsupported, or outside our resource limits."""


def encode_binary(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def decode_binary(value: str, length: int | None = None) -> bytes:
    try:
        if not isinstance(value, str):
            raise ValueError
        raw = base64.b64decode(value, validate=True)
        if length is not None and len(raw) != length:
            raise ValueError
        return raw
    except (ValueError, binascii.Error) as exc:
        raise VaultFormatError("Invalid binary value or length in vault.") from exc


def build_header(salt: bytes, kdf_params: dict, nonce: bytes) -> dict:
    header = {
        "format_version": FORMAT_VERSION,
        "kdf": "Argon2id",
        "kdf_parameters": kdf_params,
        "salt": encode_binary(salt),
        "cipher": "AES-256-GCM",
        "nonce": encode_binary(nonce),
    }
    validate_header(header)
    return header


def aad_header(header: dict) -> dict:
    return {name: header[name] for name in AAD_FIELDS}


def validate_header(header: dict) -> None:
    if not isinstance(header, dict) or set(header) != set(HEADER_FIELDS):
        raise VaultFormatError("Missing or unexpected vault header fields.")
    if type(header["format_version"]) is not int or header["format_version"] != FORMAT_VERSION:
        raise VaultFormatError("Unsupported vault version.")
    if header["kdf"] != "Argon2id" or header["cipher"] != "AES-256-GCM":
        raise VaultFormatError("Unsupported vault algorithms.")
    try:
        KdfParams.from_dict(header["kdf_parameters"])
    except ValueError as exc:
        raise VaultFormatError(str(exc)) from exc
    decode_binary(header["salt"], SALT_LEN)
    decode_binary(header["nonce"], NONCE_LEN)


def _unique_fields(pairs: list[tuple]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise VaultFormatError("Duplicate JSON fields are not supported.")
        result[key] = value
    return result


def parse_json(raw: bytes) -> dict:
    try:
        value = json.loads(raw, object_pairs_hook=_unique_fields)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise VaultFormatError("Invalid vault JSON.") from exc
    if not isinstance(value, dict):
        raise VaultFormatError("Vault JSON must be an object.")
    return value


def read_vault(path: Path) -> dict:
    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_FILE_SIZE + 1)
    if len(raw) > MAX_FILE_SIZE:
        raise VaultFormatError("Vault exceeds the 16 MiB file limit.")
    document = parse_json(raw)
    if set(document) != set(HEADER_FIELDS) | {"ciphertext"}:
        raise VaultFormatError("Missing or unexpected vault fields.")
    validate_header({name: document[name] for name in HEADER_FIELDS})
    if len(decode_binary(document["ciphertext"])) < 16:
        raise VaultFormatError("Missing authentication tag.")
    return document


def _restrict_access(path: Path) -> None:
    if os.name != "nt":
        path.chmod(0o600)
        return
    result = subprocess.run(
        ["whoami", "/user", "/fo", "csv", "/nh"],
        capture_output=True, text=True, check=True, creationflags=subprocess.CREATE_NO_WINDOW,
    )
    sid = next(csv.reader([result.stdout.strip()]))[1]
    subprocess.run(
        ["icacls", str(path), "/inheritance:r", "/grant:r", f"*{sid}:(F)", "*S-1-5-18:(F)"],
        capture_output=True, check=True, creationflags=subprocess.CREATE_NO_WINDOW,
    )


def _write_atomic(path: Path, raw: bytes, *, overwrite: bool) -> None:
    path = Path(path)
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            _restrict_access(temporary)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        if overwrite:
            os.replace(temporary, path)
        else:
            # Linking fails atomically if another file already occupies the path.
            os.link(temporary, path)
        if os.name != "nt":
            directory = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def write_vault_atomic(path: Path, document: dict, *, overwrite: bool = True) -> None:
    raw = json.dumps(document, ensure_ascii=False, indent=2).encode("utf-8")
    if len(raw) > MAX_FILE_SIZE:
        raise VaultFormatError("Vault exceeds the 16 MiB file limit.")
    _write_atomic(path, raw, overwrite=overwrite)


def backup_vault(path: Path, destination: Path) -> None:
    read_vault(path)
    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_FILE_SIZE + 1)
    if len(raw) > MAX_FILE_SIZE:
        raise VaultFormatError("Vault exceeds the 16 MiB file limit.")
    _write_atomic(Path(destination), raw, overwrite=False)
