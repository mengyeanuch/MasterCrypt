"""Vault file I/O: serialization, atomic writes, backups.

Owns everything that touches the filesystem (DECISIONS.md D-06, D-07, D-11).
No cryptography is implemented here; keys and primitives come from ``crypto``.
"""

from __future__ import annotations

from pathlib import Path

VAULT_EXTENSION = ".mcvault"

#: Fields allowed in a v1 header. Anything else means a malformed or hostile file.
HEADER_FIELDS = (
    "format_version",
    "kdf",
    "kdf_parameters",
    "salt",
    "cipher",
    "nonce",
)


def build_header(
    salt: bytes,
    kdf_params: dict,
    nonce: bytes,
) -> dict:
    """Build the metadata header for a new or updated vault (D-06).

    Binary values are Base64 encoded. Base64 is an encoding, not protection.

    Returns:
        dict with ``format_version``, ``kdf``, ``kdf_parameters``, ``salt``,
        ``cipher``, ``nonce``.
    """
    raise NotImplementedError("TODO: build header dict (D-06)")


def validate_header(header: dict) -> None:
    """Reject malformed headers before any crypto runs (D-08).

    Must handle: missing fields, unexpected fields, wrong types, unknown
    ``format_version``, undecodable Base64, and absurd KDF parameters.

    Raises:
        VaultFormatError: with a message safe to show the user.
    """
    raise NotImplementedError("TODO: header validation (D-08)")


def write_vault_atomic(path: Path, document: dict) -> None:
    """Write the vault document atomically (D-07).

    Steps: write ``path.tmp`` -> ``flush`` -> ``os.fsync`` -> ``chmod 600`` ->
    ``os.replace(tmp, path)``. A crash must never leave a partial vault.
    """
    raise NotImplementedError("TODO: atomic write (D-07)")


def read_vault(path: Path) -> dict:
    """Read and parse a vault file, raising on malformed input.

    Raises:
        VaultFormatError: unreadable file, invalid JSON, or failed validation.
        FileNotFoundError: file does not exist.
    """
    raise NotImplementedError("TODO: read + parse + validate (D-06, D-08)")


def backup_vault(path: Path, destination: Path) -> None:
    """Copy the encrypted vault to ``destination`` atomically (D-11).

    The backup is a byte-for-byte encrypted copy; there is no decrypted export.
    Refuses to overwrite an existing file without explicit confirmation.
    """
    raise NotImplementedError("TODO: atomic encrypted backup (D-11)")


class VaultFormatError(Exception):
    """Raised when a vault file is malformed, corrupt, or unsupported."""
