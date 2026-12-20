from __future__ import annotations

import json
import secrets
import time
from dataclasses import dataclass

import argon2.low_level
from argon2.low_level import Type
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

LEGACY_FORMAT_VERSION = 1
CURRENT_FORMAT_VERSION = 2

KDF_TYPE = "id"
DEFAULT_KDF_PARAMS = {
    "memory": 65536,      # KiB (64 MiB)
    "iterations": 3,      # time cost
    "parallelism": 1,     # lanes
}

KEY_LEN = 32
SALT_LEN = 16
NONCE_LEN = 12
KDF_MIN_MEMORY = 8 * 1024
KDF_MAX_MEMORY = 1024 * 1024
KDF_MIN_ITERATIONS = 1
KDF_MAX_ITERATIONS = 64
KDF_MAX_PARALLELISM = 16


class CryptoError(Exception):
    pass


class AuthenticationFailed(CryptoError):
    """Wrong key or tampered data. The two cases are deliberately not distinguished."""


@dataclass(frozen=True)
class KdfParams:
    """Argon2id cost parameters stored in the vault header."""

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
        """Validate header values before using them for key derivation."""
        if not isinstance(data, dict):
            raise ValueError("kdf_parameters must be an object")

        expected = {"memory", "iterations", "parallelism"}
        if set(data) != expected:
            raise ValueError(f"kdf_parameters must contain exactly {sorted(expected)}")

        values = {}
        for name in expected:
            raw = data[name]
            # bool is a subclass of int in Python.
            if isinstance(raw, bool) or not isinstance(raw, int):
                raise ValueError(f"kdf parameter {name} must be an integer")
            values[name] = raw

        if not KDF_MIN_MEMORY <= values["memory"] <= KDF_MAX_MEMORY:
            raise ValueError("kdf memory out of the allowed range")
        if not KDF_MIN_ITERATIONS <= values["iterations"] <= KDF_MAX_ITERATIONS:
            raise ValueError("kdf iterations out of the allowed range")
        if not 1 <= values["parallelism"] <= KDF_MAX_PARALLELISM:
            raise ValueError("kdf parallelism out of the allowed range")
        if values["memory"] > 256 * 1024 or values["memory"] * values["iterations"] > 1024 * 1024:
            raise ValueError("kdf parameters exceed the interactive resource budget")

        return cls(**values)


def generate_salt() -> bytes:
    """Return a fresh random salt."""
    return secrets.token_bytes(SALT_LEN)


def derive_key(password: str, salt: bytes, params: KdfParams) -> bytes:
    """Derive a 32-byte key from a password with Argon2id."""
    if not isinstance(password, str):
        raise TypeError("password must be a string")
    if len(salt) != SALT_LEN:
        raise ValueError(f"salt must be {SALT_LEN} bytes")
    KdfParams.from_dict(params.to_dict())

    try:
        return argon2.low_level.hash_secret_raw(
            secret=password.encode("utf-8"),
            salt=salt,
            time_cost=params.iterations,
            memory_cost=params.memory,
            parallelism=params.parallelism,
            hash_len=KEY_LEN,
            type=Type.ID,
        )
    except Exception as exc:
        raise CryptoError(f"key derivation failed: {exc}") from exc


def benchmark_argon2id(password: str = "benchmark", runs: int = 3) -> list[dict]:
    """Time candidate Argon2id settings on this machine."""
    candidates = [
        ("OWASP minimum", 19456, 2, 1),
        ("OWASP alternative", 47104, 1, 1),
        ("RFC 9106 second recommendation", 65536, 3, 4),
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


def canonical_aad(header: dict) -> bytes:
    """Return stable JSON bytes for use as GCM associated data."""
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")


def encrypt(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """Encrypt with AES-256-GCM and return (nonce, ciphertext with tag)."""
    if len(key) != KEY_LEN:
        raise ValueError(f"key must be {KEY_LEN} bytes")

    nonce = secrets.token_bytes(NONCE_LEN)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce, ciphertext


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    """Authenticate and decrypt AES-256-GCM data."""
    if len(key) != KEY_LEN:
        raise ValueError(f"key must be {KEY_LEN} bytes")
    if len(nonce) != NONCE_LEN:
        raise ValueError(f"nonce must be {NONCE_LEN} bytes")

    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise AuthenticationFailed("authentication failed") from exc
