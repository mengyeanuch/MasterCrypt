from __future__ import annotations

import pytest

from password_generator import (
    DIGITS,
    LOWERCASE,
    MAX_LENGTH,
    MIN_LENGTH,
    SYMBOLS,
    UPPERCASE,
    generate_password,
)


def test_default_length_and_all_classes():
    pw = generate_password(20)
    assert len(pw) == 20
    assert any(c in LOWERCASE for c in pw)
    assert any(c in UPPERCASE for c in pw)
    assert any(c in DIGITS for c in pw)
    assert any(c in SYMBOLS for c in pw)


@pytest.mark.parametrize("length", [MIN_LENGTH, 20, MAX_LENGTH])
def test_lengths_respected(length):
    assert len(generate_password(length)) == length


def test_only_selected_classes_used():
    pw = generate_password(16, use_symbols=False, use_uppercase=False)
    assert any(c in LOWERCASE for c in pw)
    assert any(c in DIGITS for c in pw)
    assert not any(c in SYMBOLS for c in pw)
    assert not any(c in UPPERCASE for c in pw)


def test_single_class():
    pw = generate_password(16, use_uppercase=False, use_digits=False, use_symbols=False)
    assert all(c in LOWERCASE for c in pw)


def test_rejects_out_of_range_length():
    with pytest.raises(ValueError):
        generate_password(MIN_LENGTH - 1)
    with pytest.raises(ValueError):
        generate_password(MAX_LENGTH + 1)


def test_rejects_no_classes():
    with pytest.raises(ValueError):
        generate_password(
            16, use_lowercase=False, use_uppercase=False, use_digits=False, use_symbols=False
        )


def test_output_varies():
    assert len({generate_password(20) for _ in range(20)}) == 20
