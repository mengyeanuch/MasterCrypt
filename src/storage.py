"""The vault file format, atomic writes, and encrypted backups."""

from __future__ import annotations

import base64
import binascii
import csv
import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path
from contextlib import contextmanager

from crypto import CURRENT_FORMAT_VERSION, LEGACY_FORMAT_VERSION, NONCE_LEN, SALT_LEN, KdfParams

VAULT_EXTENSION = ".mcvault"
MAX_FILE_SIZE = 16 * 1024 * 1024
HEADER_FIELDS = ("format_version", "kdf", "kdf_parameters", "salt", "cipher", "nonce")
AAD_FIELDS = HEADER_FIELDS[:-1]
WRAP_FIELDS = ("wrap_nonce", "wrapped_key")


class VaultFormatError(ValueError):
    """The file is malformed, unsupported, or outside resource limits."""


class VaultConflictError(OSError):
    """The vault changed on disk or another instance is writing it."""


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
    """Build a legacy v1 header; new v2 vaults add the wrapped-key fields."""
    header = {
        "format_version": LEGACY_FORMAT_VERSION,
        "kdf": "Argon2id",
        "kdf_parameters": kdf_params,
        "salt": encode_binary(salt),
        "cipher": "AES-256-GCM",
        "nonce": encode_binary(nonce),
    }
    validate_header(header)
    return header


def aad_header(header: dict) -> dict:
    if header["format_version"] == CURRENT_FORMAT_VERSION:
        return {name: header[name] for name in ("format_version", "cipher")}
    return wrap_header(header)


def wrap_header(header: dict) -> dict:
    return {name: header[name] for name in AAD_FIELDS}


def validate_header(header: dict) -> None:
    if not isinstance(header, dict) or type(header.get("format_version")) is not int:
        raise VaultFormatError("Missing or unexpected vault header fields.")
    version = header["format_version"]
    if version not in (LEGACY_FORMAT_VERSION, CURRENT_FORMAT_VERSION):
        raise VaultFormatError("Unsupported vault version.")
    if set(header) != set(HEADER_FIELDS + (WRAP_FIELDS if version == CURRENT_FORMAT_VERSION else ())):
        raise VaultFormatError("Missing or unexpected vault header fields.")
    if header["kdf"] != "Argon2id" or header["cipher"] != "AES-256-GCM":
        raise VaultFormatError("Unsupported vault algorithms.")
    try:
        KdfParams.from_dict(header["kdf_parameters"])
    except ValueError as exc:
        raise VaultFormatError(str(exc)) from exc
    decode_binary(header["salt"], SALT_LEN)
    decode_binary(header["nonce"], NONCE_LEN)
    if version == CURRENT_FORMAT_VERSION:
        decode_binary(header["wrap_nonce"], NONCE_LEN)
        decode_binary(header["wrapped_key"], 48)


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


def read_bounded(path: Path) -> bytes:
    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_FILE_SIZE + 1)
    if len(raw) > MAX_FILE_SIZE:
        raise VaultFormatError("Vault exceeds the 16 MiB file limit.")
    return raw


def validate_document(document: dict) -> None:
    validate_header({name: value for name, value in document.items() if name != "ciphertext"})
    if len(decode_binary(document.get("ciphertext"))) < 16:
        raise VaultFormatError("Missing authentication tag.")


def decode_vault(raw: bytes) -> dict:
    document = parse_json(raw)
    validate_document(document)
    return document


def read_vault(path: Path) -> dict:
    return decode_vault(read_bounded(path))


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


@contextmanager
def writer_lock(path: Path):
    path = path.resolve()
    lock = path.with_name(f".{path.name}.lock")
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(lock, flags, 0o600), "r+b") as stream:
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise VaultConflictError("Another MasterCrypt instance is saving this vault.") from exc
        yield


def _write_atomic(path: Path, raw: bytes, *, overwrite: bool, validate=None) -> None:
    path = Path(path)
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            _restrict_access(temporary)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        if validate is not None:
            persisted = read_bounded(temporary)
            if persisted != raw:
                raise OSError("File write verification failed.")
            validate(persisted)
        if overwrite:
            os.replace(temporary, path)
        else:
            # Another file at the destination makes the link fail without overwriting it.
            os.link(temporary, path)
        if os.name != "nt":
            try:
                directory = os.open(path.parent, os.O_RDONLY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            except OSError:
                # The save already succeeded; don't report a failure now.
                pass
    finally:
        temporary.unlink(missing_ok=True)


def write_vault_atomic(path: Path, document: dict, *, overwrite: bool = True,
                       expected: bytes | None = None) -> bytes:
    raw = json.dumps(document, ensure_ascii=False, indent=2).encode("utf-8")
    if len(raw) > MAX_FILE_SIZE:
        raise VaultFormatError("Vault exceeds the 16 MiB file limit.")
    path = Path(path).resolve()
    if expected is None:
        _write_atomic(path, raw, overwrite=overwrite, validate=decode_vault)
    else:
        with writer_lock(path):
            try:
                unchanged = hashlib.sha256(read_bounded(path)).digest() == expected
            except (FileNotFoundError, VaultFormatError):
                unchanged = False
            if not unchanged:
                raise VaultConflictError("Vault changed on disk. Save an encrypted copy or reopen it.")
            _write_atomic(path, raw, overwrite=True, validate=decode_vault)
    return hashlib.sha256(raw).digest()


def backup_vault(path: Path, destination: Path) -> None:
    raw = read_bounded(path)
    decode_vault(raw)
    _write_atomic(Path(destination), raw, overwrite=False, validate=decode_vault)
