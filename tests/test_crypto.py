from __future__ import annotations

import pytest

import crypto

PASSWORD = "correct horse battery staple"


def test_salt_is_random_and_correct_length():
    a, b = crypto.generate_salt(), crypto.generate_salt()
    assert len(a) == crypto.SALT_LEN
    assert a != b, "two salts must never be equal"


def test_derive_key_is_deterministic_for_same_inputs():
    salt = crypto.generate_salt()
    params = crypto.KdfParams()
    assert crypto.derive_key(PASSWORD, salt, params) == crypto.derive_key(
        PASSWORD, salt, params
    )


def test_derive_key_differs_for_different_salt():
    params = crypto.KdfParams()
    k1 = crypto.derive_key(PASSWORD, crypto.generate_salt(), params)
    k2 = crypto.derive_key(PASSWORD, crypto.generate_salt(), params)
    assert k1 != k2


def test_derive_key_differs_for_different_password():
    salt = crypto.generate_salt()
    params = crypto.KdfParams()
    assert crypto.derive_key(PASSWORD, salt, params) != crypto.derive_key(
        PASSWORD + "x", salt, params
    )


def test_derived_key_length():
    key = crypto.derive_key(PASSWORD, crypto.generate_salt(), crypto.KdfParams())
    assert len(key) == 32


def _key() -> bytes:
    return crypto.derive_key(PASSWORD, crypto.generate_salt(), crypto.KdfParams())


def test_roundtrip():
    key, aad = _key(), b"header-bytes"
    nonce, ct = crypto.encrypt(key, b"secret payload", aad)
    assert crypto.decrypt(key, nonce, ct, aad) == b"secret payload"


def test_nonce_is_fresh_per_encryption():
    key, aad = _key(), b"h"
    n1, _ = crypto.encrypt(key, b"same", aad)
    n2, _ = crypto.encrypt(key, b"same", aad)
    assert len(n1) == crypto.NONCE_LEN
    assert n1 != n2, "nonce reuse under one key is catastrophic (D-04)"


def test_ciphertext_differs_for_same_plaintext():
    key, aad = _key(), b"h"
    _, c1 = crypto.encrypt(key, b"same", aad)
    _, c2 = crypto.encrypt(key, b"same", aad)
    assert c1 != c2, "fresh nonce must change the ciphertext"


def test_wrong_key_fails():
    aad = b"h"
    nonce, ct = crypto.encrypt(_key(), b"secret", aad)
    with pytest.raises(crypto.AuthenticationFailed):
        crypto.decrypt(_key(), nonce, ct, aad)


def test_tampered_ciphertext_fails():
    key, aad = _key(), b"h"
    nonce, ct = crypto.encrypt(key, b"secret payload", aad)
    tampered = bytearray(ct)
    tampered[0] ^= 0x01
    with pytest.raises(crypto.AuthenticationFailed):
        crypto.decrypt(key, nonce, bytes(tampered), aad)


def test_tampered_aad_fails():
    key, aad = _key(), b'{"kdf":"Argon2id"}'
    nonce, ct = crypto.encrypt(key, b"secret", aad)
    with pytest.raises(crypto.AuthenticationFailed):
        crypto.decrypt(key, nonce, ct, b'{"kdf":"PBKDF2"}')


def test_canonical_aad_is_order_independent():
    h1 = {"cipher": "AES-256-GCM", "format_version": 1}
    h2 = {"format_version": 1, "cipher": "AES-256-GCM"}
    assert crypto.canonical_aad(h1) == crypto.canonical_aad(h2)


def test_canonical_aad_is_bytes():
    assert isinstance(crypto.canonical_aad({"format_version": 1}), bytes)
