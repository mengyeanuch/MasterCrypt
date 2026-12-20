"""Read supported KDBX files through the KeePassXC command-line application."""

import io
import os
import shutil
import struct
import subprocess
import tempfile
import threading
from contextlib import suppress
from pathlib import Path
from xml.etree import ElementTree

import storage
from transfer import MAX_RECORDS, Preview
from vault import _id

MAGIC = bytes.fromhex("03d9a29a67fb4bb5")
AES_KDF = bytes.fromhex("c9d9f39a628a4460bf740d08c18a4fea")
ARGON_KDFS = {bytes.fromhex(value) for value in
             ("ef636ddf8c29444b91f7a9a403e30a0c", "9e298b1956db4773b23dfc3ec6f0a1e6")}
MIB = 1024**2
ARGON_MAX_MEMORY = 1024 * MIB
ARGON_MAX_ITERATIONS = 256
ARGON_MAX_LANES = 64
ARGON_MAX_WORK = 16 * ARGON_MAX_MEMORY


def _find_cli() -> str:
    executable = shutil.which("keepassxc-cli")
    if executable:
        return executable
    if os.name == "nt":
        for variable in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"):
            install_root = os.environ.get(variable)
            if install_root:
                installed = Path(install_root) / "KeePassXC" / "keepassxc-cli.exe"
                if installed.is_file():
                    return str(installed)
    raise ValueError("MasterCrypt could not find KeePassXC. Install KeePassXC, then reopen MasterCrypt. "
                     "For a portable installation, add the folder containing keepassxc-cli to PATH.")


def _validate_header(raw):
    source = io.BytesIO(raw)

    def take(size):
        if not 0 <= size <= 65536:
            raise ValueError("KDBX header field exceeds the resource limit.")
        value = source.read(size)
        if len(value) != size:
            raise ValueError("Truncated KDBX header.")
        return value

    def integer(size):
        return int.from_bytes(take(size), "little")

    if take(8) != MAGIC:
        raise ValueError("Choose a KeePass KDBX database.")
    minor, major = struct.unpack("<HH", take(4))
    if (major, minor) not in {(3, 1), (4, 0), (4, 1)}:
        raise ValueError("Supported KDBX revisions are 3.1, 4.0 and 4.1.")
    fields = {}
    while source.tell() <= 65536:
        field = integer(1)
        value = take(integer(2 if major == 3 else 4))
        if field == 0:
            break
        if field in fields:
            raise ValueError("Duplicate KDBX header field.")
        fields[field] = value
    else:
        raise ValueError("KDBX header exceeds the resource limit.")
    if major == 3:
        rounds = fields.get(6, b"")
        if len(rounds) == 8 and 1 <= int.from_bytes(rounds, "little") <= 10_000_000:
            return
        raise ValueError("KDBX AES derivation rounds exceed supported limits.")
    source = io.BytesIO(fields.get(11, b""))
    if integer(2) != 0x0100:
        raise ValueError("Unsupported KDBX KDF dictionary revision.")
    parameters = {}
    while (kind := integer(1)):
        name = take(integer(4))
        value = take(integer(4))
        if name in parameters:
            raise ValueError("Duplicate KDBX KDF parameter.")
        parameters[name] = kind, value
    if source.read(1):
        raise ValueError("Unexpected KDBX KDF data.")

    def cost(name, size, expected_type):
        kind, value = parameters.get(name, (0, b""))
        if kind != expected_type or len(value) != size:
            raise ValueError("Invalid KDBX KDF cost.")
        return int.from_bytes(value, "little")

    uuid = parameters.get(b"$UUID")
    if uuid == (0x42, AES_KDF):
        if 1 <= cost(b"R", 8, 5) <= 10_000_000:
            return
        raise ValueError("This KDBX uses more AES key derivation rounds than MasterCrypt can import.")
    if uuid and uuid[0] == 0x42 and uuid[1] in ARGON_KDFS:
        memory = cost(b"M", 8, 5)
        iterations = cost(b"I", 8, 5)
        lanes = cost(b"P", 4, 4)
        # Import limits are separate from native vault limits because KeePassXC does the work.
        if (1 <= lanes <= ARGON_MAX_LANES and 8192 * lanes <= memory <= ARGON_MAX_MEMORY
                and 1 <= iterations <= ARGON_MAX_ITERATIONS and memory * iterations <= ARGON_MAX_WORK):
            return
        raise ValueError(f"This KDBX uses Argon2 settings outside MasterCrypt's import limits "
                         f"({memory / MIB:g} MiB, {iterations} iterations, {lanes} lanes). "
                         "Import supports up to 1,024 MiB, 256 iterations, and 64 lanes, "
                         "with memory in MiB multiplied by iterations capped at 16,384.")
    raise ValueError("This KDBX uses a key derivation format that MasterCrypt cannot import.")


def _export(executable, database, password, key_path):
    command = [executable, "export", "--quiet", "--format", "xml"]
    if key_path:
        command.extend(["--key-file", str(key_path)])
    if password is None:
        command.append("--no-password")
    command.append(str(database))
    result = []
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as process:
        def collect():
            result.append(process.stdout.read(storage.MAX_FILE_SIZE + 1))
            if len(result[0]) > storage.MAX_FILE_SIZE:
                process.kill()

        reader = threading.Thread(target=collect)
        reader.start()
        try:
            with suppress(BrokenPipeError):
                if password is not None:
                    process.stdin.write((password + "\n").encode())
                process.stdin.close()
            code = process.wait(timeout=30)
        except subprocess.TimeoutExpired as exc:
            process.kill()
            raise ValueError("KeePassXC took more than 30 seconds to open and read this database.") from exc
        finally:
            reader.join()
    if result and len(result[0]) > storage.MAX_FILE_SIZE:
        raise ValueError("The unlocked KDBX contents exceed MasterCrypt's 16 MiB import limit.")
    if not result or code:
        raise ValueError("KeePassXC could not open this file for import. Check that it opens in KeePassXC "
                         "and use the same database password and key file in MasterCrypt.")
    return result[0]


def keepass_preview(raw: bytes, password: str | None, key_file: Path | None = None) -> Preview:
    _validate_header(raw)
    if password is not None and (len(password) > 4096 or any(c in password for c in "\r\n\x00")):
        raise ValueError("KeePassXC import requires a single-line password.")
    if password is None and key_file is None:
        raise ValueError("Choose a key file when using a key-file-only database.")
    executable = _find_cli()
    with tempfile.TemporaryDirectory(prefix="mastercrypt-kdbx-") as temp:
        database = Path(temp) / "source.kdbx"
        storage._write_atomic(database, raw, overwrite=False)
        key_path = None
        if key_file is not None:
            key_path = Path(key_file).resolve(strict=True)
            if key_path.stat().st_size > 1024 * 1024:
                raise ValueError("KeePass key file exceeds 1 MiB.")
        xml = _export(executable, database, password, key_path)
    if b"<!DOCTYPE" in xml.upper() or b"<!ENTITY" in xml.upper():
        raise ValueError("Unexpected XML declarations in KeePassXC output.")
    try:
        root = ElementTree.fromstring(xml)
    except ElementTree.ParseError as exc:
        raise ValueError("Invalid XML from KeePassXC.") from exc
    if root.tag != "KeePassFile" or root.find("Root") is None:
        raise ValueError("Invalid KeePassXC export.")
    preview = Preview()
    pending = [(node, ()) for node in root.findall("./Root/Group")]
    while pending:
        group, parent = pending.pop()
        if len(parent) >= 64 or len(preview.folders) >= MAX_RECORDS:
            raise ValueError("KeePass folder hierarchy exceeds limits.")
        name = group.findtext("Name", "").strip() or "KeePass"
        folder = (*parent, name)
        key = _id()
        preview.folders[key] = folder
        pending.extend((child, folder) for child in group.findall("Group"))
        for entry in group.findall("Entry"):
            if len(preview.entries) + preview.failed >= MAX_RECORDS:
                raise ValueError("KeePass database exceeds 10,000 items.")
            fields = {node.findtext("Key") or "Field": node.findtext("Value") or ""
                      for node in entry.findall("String")}
            tags = [tag.strip() for tag in entry.findtext("Tags", "").split(";") if tag.strip()]
            if entry.find("History/Entry") is not None or entry.find("Binary") is not None:
                preview.omissions.add("KeePass attachments and entry history")
            preview.append(title=fields.pop("Title", "") or "Untitled", username=fields.pop("UserName", ""),
                           password=fields.pop("Password", ""), url=fields.pop("URL", ""),
                           notes=fields.pop("Notes", ""), custom_fields=fields, tags=tags, group_id=key,
                           created_at=entry.findtext("Times/CreationTime", ""),
                           modified_at=entry.findtext("Times/LastModificationTime", ""))
    return preview
