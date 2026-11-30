"""Secure password generation using the OS CSPRNG.

Decision D-09 (randomness) and D-10 (selection strategy) in DECISIONS.md.

Strategy: guarantee at least one character from every selected class, fill the
rest from the combined pool, then shuffle with ``secrets.SystemRandom``.
"""

from __future__ import annotations

import secrets
import string

MIN_LENGTH = 12
MAX_LENGTH = 64

LOWERCASE = string.ascii_lowercase
UPPERCASE = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"


def generate_password(
    length: int = 20,
    *,
    use_lowercase: bool = True,
    use_uppercase: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
) -> str:
    """Generate a random password satisfying the requested rules.

    Args:
        length: total characters, inclusive of every class.
        use_lowercase: include ``a-z``.
        use_uppercase: include ``A-Z``.
        use_digits: include ``0-9``.
        use_symbols: include punctuation.

    Returns:
        A password of exactly ``length`` characters containing at least one
        character from each selected class.

    Raises:
        ValueError: if ``length`` is outside ``MIN_LENGTH..MAX_LENGTH``, if no
            character class is selected, or if ``length`` is smaller than the
            number of selected classes.
    """
    if not MIN_LENGTH <= length <= MAX_LENGTH:
        raise ValueError(f"length must be between {MIN_LENGTH} and {MAX_LENGTH}")

    classes = [
        pool
        for pool, enabled in (
            (LOWERCASE, use_lowercase),
            (UPPERCASE, use_uppercase),
            (DIGITS, use_digits),
            (SYMBOLS, use_symbols),
        )
        if enabled
    ]

    if not classes:
        raise ValueError("select at least one character class")

    if length < len(classes):
        raise ValueError("length is too small for the selected character classes")

    # One guaranteed character per selected class.
    chars = [secrets.choice(pool) for pool in classes]

    # Fill the remainder from the combined pool.
    combined = "".join(classes)
    chars.extend(secrets.choice(combined) for _ in range(length - len(chars)))

    # Shuffle so the guaranteed characters are not at fixed positions.
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def password_strength_notes(password: str) -> dict:
    """Return simple composition facts for the UI (not an entropy estimate)."""
    return {
        "length": len(password),
        "has_lowercase": any(c in LOWERCASE for c in password),
        "has_uppercase": any(c in UPPERCASE for c in password),
        "has_digits": any(c in DIGITS for c in password),
        "has_symbols": any(c in SYMBOLS for c in password),
    }
