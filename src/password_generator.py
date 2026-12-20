from __future__ import annotations

import secrets
import string
import unicodedata

MIN_LENGTH = 12
MAX_LENGTH = 64

LOWERCASE = string.ascii_lowercase
UPPERCASE = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"
EXTENDED = "ÀÁÂÄÇÈÉÊËÌÍÎÏÑÒÓÔÖÙÚÛÜÝàáâäçèéêëìíîïñòóôöùúûüýÿ€£¥©®±×÷§µ"


def character_pools(*, use_lowercase=True, use_uppercase=True, use_digits=True,
                    use_symbols=True, extended=False, custom=None, exclude="") -> list[str]:
    if custom is not None:
        if any(unicodedata.category(char)[0] == "C" or char in "\r\n" for char in custom):
            raise ValueError("Custom characters must be printable Unicode.")
        candidates = [custom]
    else:
        candidates = [pool for pool, enabled in (
            (LOWERCASE, use_lowercase), (UPPERCASE, use_uppercase), (DIGITS, use_digits),
            (SYMBOLS, use_symbols), (EXTENDED, extended),
        ) if enabled]
    pools = ["".join(dict.fromkeys(char for char in pool if char not in exclude)) for pool in candidates]
    if not pools or any(not pool for pool in pools):
        raise ValueError("Each enabled character group needs at least one available character.")
    return pools


def generate_passphrase(words: list[str], count: int = 6, separator: str = "-") -> str:
    pool = tuple(dict.fromkeys(words))
    if not 4 <= count <= 12 or not 1024 <= len(pool) <= 100_000:
        raise ValueError("Use 4–12 words and a list with 1,024–100,000 unique words.")
    if any(not word or any(char.isspace() for char in word) for word in pool):
        raise ValueError("The word list must contain one word per line.")
    return separator.join(secrets.choice(pool) for _ in range(count))


def generate_password(
    length: int = 20,
    *,
    use_lowercase: bool = True,
    use_uppercase: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    extended: bool = False,
    custom: str | None = None,
    exclude: str = "",
) -> str:
    """Generate a password with at least one character from each enabled class."""
    if not MIN_LENGTH <= length <= MAX_LENGTH:
        raise ValueError(f"length must be between {MIN_LENGTH} and {MAX_LENGTH}")

    classes = character_pools(use_lowercase=use_lowercase, use_uppercase=use_uppercase,
                              use_digits=use_digits, use_symbols=use_symbols,
                              extended=extended, custom=custom, exclude=exclude)

    if length < len(classes):
        raise ValueError("length is too small for the selected character classes")

    chars = [secrets.choice(pool) for pool in classes]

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
