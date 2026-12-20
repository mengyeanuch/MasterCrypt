"""Offline verification of release metadata and artifacts."""

import argparse
import hashlib
import json
import re
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from storage import parse_json

MAX_METADATA = 8 * 1024
MAX_PACKAGE = 512 * 1024 * 1024


def version_tuple(value):
    if not isinstance(value, str) or not re.fullmatch(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}", value):
        raise ValueError("Expected a three-part release version.")
    return tuple(map(int, value.split(".")))


def verify_release(metadata: bytes, signature: bytes, public_key: bytes,
                   package: Path, installed_version: str) -> str:
    if len(metadata) > MAX_METADATA or len(signature) != 64 or len(public_key) != 32:
        raise ValueError("Invalid signed release metadata or trust key.")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, metadata)
    except InvalidSignature as exc:
        raise ValueError("Release metadata authentication failed.") from exc
    document = parse_json(metadata)
    if set(document) != {"format", "version", "filename", "size", "sha256"}:
        raise ValueError("Unexpected release metadata fields.")
    if document["format"] != "mastercrypt-release-v1" or document["filename"] != package.name:
        raise ValueError("Metadata does not identify this package.")
    if version_tuple(document["version"]) <= version_tuple(installed_version):
        raise ValueError("The package is not newer than the installed release.")
    size = document["size"]
    digest = document["sha256"]
    if (type(size) is not int or not 0 < size <= MAX_PACKAGE or not isinstance(digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", digest)):
        raise ValueError("Invalid signed package size or digest.")
    with package.open("rb") as stream:
        if stream.seek(0, 2) != size:
            raise ValueError("Package size does not match signed metadata.")
        stream.seek(0)
        hasher = hashlib.sha256()
        remaining = size
        while remaining:
            block = stream.read(min(remaining, 1024 * 1024))
            if not block:
                raise ValueError("Package changed during verification.")
            hasher.update(block)
            remaining -= len(block)
        if stream.read(1) or hasher.hexdigest() != digest:
            raise ValueError("Package digest does not match signed metadata.")
    return document["version"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("metadata", type=Path)
    parser.add_argument("signature", type=Path)
    parser.add_argument("package", type=Path)
    parser.add_argument("--trusted-key-hex", required=True)
    parser.add_argument("--installed-version", required=True)
    args = parser.parse_args()
    try:
        with args.metadata.open("rb") as source:
            metadata = source.read(MAX_METADATA + 1)
        with args.signature.open("rb") as source:
            signature = source.read(65)
        version = verify_release(metadata, signature, bytes.fromhex(args.trusted_key_hex),
                                 args.package, args.installed_version)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    print(json.dumps({"verified_version": version}))


if __name__ == "__main__":
    main()
