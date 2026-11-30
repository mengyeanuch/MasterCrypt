"""Cryptographic primitives for MasterCrypt.

This module owns *all* cryptography. It performs no file I/O and knows nothing
about the UI. Everything here delegates to a maintained library:

* Argon2id key derivation  -> ``argon2.low_level``
* AES-256-GCM              -> ``cryptography.hazmat.primitives.ciphers.aead``
* Randomness               -> ``secrets`` (OS CSPRNG)

Design decisions referenced here are recorded in ``docs/DECISIONS.md``:
D-01 (AES-GCM), D-02/D-03 (Argon2id), D-04 (nonce), D-05 (AAD).

Rule: never hand-roll a primitive. Never reuse a nonce under the same key.
"""

from __future__ import annotations

import json
import secrets
import time
from dataclasses import dataclass

import argon2.low_level
from argon2.low_level import Type
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

#: Vault format version written into the header.
FORMAT_VERSION = 1

#: Argon2id variant. ``Type.ID`` is the hybrid recommended by RFC 9106.
#: Chosen in DECISIONS.md D-02.
KDF_TYPE = "id"

#: Defaults benchmarked on the target machine (DECISIONS.md D-03).
DEFAULT_KDF_PARAMS = {
    "memory": 65536,      # KiB (64 MiB)
    "iterations": 3,      # time cost
    "parallelism": 1,     # lanes
}

KEY_LEN = 32     # AES-256
SALT_LEN = 16    # bytes, random per vault
NONCE_LEN = 12   # bytes, 96-bit GCM nonce, fresh per encryption

#: Defensive bounds when reading parameters from a file we do not control.
#: A hostile vault could otherwise ask us to allocate 40 GiB of RAM and hang.
KDF_MIN_MEMORY = 8 * 1024          # 8 MiB
KDF_MAX_MEMORY = 1024 * 1024       # 1 GiB
KDF_MIN_ITERATIONS = 1
KDF_MAX_ITERATIONS = 64
KDF_MAX_PARALLELISM = 16


# --------------------------------------------------------------------------
# Errors
# --------------------------------------------------------------------------

class CryptoError(Exception):
    """Base class for cryptographic failures."""


class AuthenticationFailed(CryptoError):
    """The tag did not verify: wrong password, or the data was tampered with.

    Deliberately does not distinguish the two cases (DECISIONS.md D-08), so the
    error cannot be used as an oracle to tell "wrong password" from "altered
    ciphertext".
    """


# --------------------------------------------------------------------------
# Types
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class KdfParams:
    """Argon2id cost parameters, stored in the vault header.

    Stored with the vault so parameters can be raised later without breaking
    existing vaults: unlocking always uses the values recorded in the file.
    """

    memory: int = DEFAULT_KDF_PARAMS["memory"]
    iterations: int = DEFAULT_KDF_PARAMS["iterations"]
    parallelism: int = DEFAULT_KDF_PARAMS["parallelism"]

    def to_dict(self) -> dict[str, int]:
        return {
            "memory": self.memory,
            "iterations": self.iterations,
            "parallelism": self.parallelism,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "KdfParams":
        """Build from header data, validating types and ranges.

        Why validate at all: this data comes from a file that an attacker may
        control. Unchecked, ``memory=10**9`` would be a denial-of-service.

        Raises:
            ValueError: if a field is missing, non-integer, or out of range.
        """
        if not isinstance(data, dict):
            raise ValueError("kdf_parameters must be an object")

        expected = {"memory", "iterations", "parallelism"}
        if set(data) != expected:
            raise ValueError(f"kdf_parameters must contain exactly {sorted(expected)}")

        values = {}
        for name in expected:
            raw = data[name]
            # bool is a subclass of int in Python, so exclude it explicitly.
            if isinstance(raw, bool) or not isinstance(raw, int):
                raise ValueError(f"kdf parameter {name} must be an integer")
            values[name] = raw

        if not KDF_MIN_MEMORY <= values["memory"] <= KDF_MAX_MEMORY:
            raise ValueError("kdf memory out of the allowed range")
        if not KDF_MIN_ITERATIONS <= values["iterations"] <= KDF_MAX_ITERATIONS:
            raise ValueError("kdf iterations out of the allowed range")
        if not 1 <= values["parallelism"] <= KDF_MAX_PARALLELISM:
            raise ValueError("kdf parallelism out of the allowed range")

        return cls(**values)


# --------------------------------------------------------------------------
# Key derivation
# --------------------------------------------------------------------------

def generate_salt() -> bytes:
    """Return a fresh 16-byte salt from the OS CSPRNG (D-02, D-09).

    The salt is not secret. Its job is to make the same password derive a
    different key in every vault, which stops one precomputed table from
    attacking many users at once.
    """
    return secrets.token_bytes(SALT_LEN)


def derive_key(password: str, salt: bytes, params: KdfParams) -> bytes:
    """Derive a 32-byte AES key with Argon2id.

    Args:
        password: the user's master password (never stored).
        salt: the vault's salt, read from the header.
        params: cost parameters, read from the header.

    Returns:
        32 raw key bytes.

    Notes:
        Uses ``hash_secret_raw``, which gives the raw key instead of the
        PHC-formatted ``$argon2id$...`` string. The PHC string is for storing
        password *hashes*; here we need key material for AES.
    """
    if not isinstance(password, str):
        raise TypeError("password must be a string")
    if len(salt) != SALT_LEN:
        raise ValueError(f"salt must be {SALT_LEN} bytes")

    # UTF-8 is the one encoding used everywhere in this project. If we ever
    # changed it, every existing vault would stop unlocking.
    password_bytes = password.encode("utf-8")

    try:
        return argon2.low_level.hash_secret_raw(
            secret=password_bytes,
            salt=salt,
            time_cost=params.iterations,
            memory_cost=params.memory,
            parallelism=params.parallelism,
            hash_len=KEY_LEN,
            type=Type.ID,
        )
    except Exception as exc:  # argon2 raises several low-level error types
        raise CryptoError(f"key derivation failed: {exc}") from exc


def benchmark_argon2id(password: str = "benchmark", runs: int = 3) -> list[dict]:
    """Time candidate parameter sets on this machine (D-03).

    Returns a list of ``{"label", "memory", "iterations", "parallelism", "seconds"}``
    dicts with the best of ``runs`` per candidate. Used to justify the chosen
    parameters in the report.
    """
    candidates = [
        ("OWASP minimum", 19456, 2, 1),
        ("OWASP alternative", 47104, 1, 1),
        ("RFC 9106 first rec", 65536, 3, 4),
        ("selected", DEFAULT_KDF_PARAMS["memory"], DEFAULT_KDF_PARAMS["iterations"],
         DEFAULT_KDF_PARAMS["parallelism"]),
        ("heavier", 131072, 4, 1),
    ]

    salt = secrets.token_bytes(SALT_LEN)
    results = []

    for label, memory, iterations, parallelism in candidates:
        best = None
        for _ in range(max(1, runs)):
            started = time.perf_counter()
            argon2.low_level.hash_secret_raw(
                secret=password.encode("utf-8"),
                salt=salt,
                time_cost=iterations,
                memory_cost=memory,
                parallelism=parallelism,
                hash_len=KEY_LEN,
                type=Type.ID,
            )
            elapsed = time.perf_counter() - started
            best = elapsed if best is None else min(best, elapsed)

        results.append({
            "label": label,
            "memory": memory,
            "iterations": iterations,
            "parallelism": parallelism,
            "seconds": round(best, 4),
        })

    return results


# --------------------------------------------------------------------------
# Encryption
# --------------------------------------------------------------------------

def canonical_aad(header: dict) -> bytes:
    """Serialize the header to canonical bytes for use as GCM associated data.

    Canonical form (D-05): UTF-8 of
    ``json.dumps(header, sort_keys=True, separators=(",", ":"))``.

    Why this matters: ``sort_keys`` removes dictionary-ordering differences and
    the compact separators remove whitespace differences. Without both, the
    same logical header could serialize to different bytes on encrypt vs
    decrypt, and authentication would fail for a valid vault.

    Raises:
        TypeError: if the header is not JSON-serializable.
    """
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")


def encrypt(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """Encrypt with AES-256-GCM.

    Returns:
        ``(nonce, ciphertext_with_tag)``. The ``cryptography`` ``AESGCM.encrypt``
        returns ciphertext and tag concatenated, so store them together.

    Requirement: a fresh random nonce is generated *inside* this function and
    nowhere else (D-04). Concentrating nonce creation in one place makes it
    easier to prove the "never reused under the same key" rule.
    """
    if len(key) != KEY_LEN:
        raise ValueError(f"key must be {KEY_LEN} bytes")

    nonce = secrets.token_bytes(NONCE_LEN)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce, ciphertext


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    """Authenticate and decrypt with AES-256-GCM.

    The tag is checked before any plaintext is returned, so a tampered vault
    never yields bytes that could be parsed and trusted.

    Raises:
        AuthenticationFailed: if the tag does not verify, i.e. wrong password or
            tampering. Callers must fail closed (D-08).
    """
    if len(key) != KEY_LEN:
        raise ValueError(f"key must be {KEY_LEN} bytes")
    if len(nonce) != NONCE_LEN:
        raise ValueError(f"nonce must be {NONCE_LEN} bytes")

    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        # One error for both causes: wrong key and tampered data are
        # indistinguishable to us, and telling them apart would leak information.
        raise AuthenticationFailed("authentication failed") from exc
