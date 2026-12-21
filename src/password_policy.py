"""Master password strength policy shared by the vault model and dialogs."""

from __future__ import annotations

import re

MIN_MASTER_PASSWORD_LENGTH = 12
RECOMMENDED_MASTER_PASSWORD_LENGTH = 16
MAX_MASTER_PASSWORD_LENGTH = 1024

# Common words and simple patterns that do not belong on a master password.
COMMON_MASTER_PASSWORDS = frozenset({
    "password", "password1", "password12", "password123", "password1234",
    "passw0rd", "p@ssw0rd", "p@ssword", "qwerty", "qwerty123", "qwertyuiop",
    "letmein", "welcome", "welcome1", "admin", "admin123", "administrator",
    "iloveyou", "monkey", "dragon", "football", "baseball", "sunshine",
    "princess", "abc123", "abcdef", "changeme", "secret", "master",
    "masterpassword", "mastercrypt", "mastercrypt123", "letmein123",
    "123456", "1234567", "12345678", "123456789", "1234567890",
    "000000", "111111", "11111111", "88888888", "654321",
})

_CHARACTER_CLASSES = (
    re.compile(r"[a-z]"),
    re.compile(r"[A-Z]"),
    re.compile(r"[0-9]"),
    re.compile(r"[^A-Za-z0-9\s]"),
)


def master_password_problems(password: str) -> list[str]:
    """Return human-readable reasons a master password is not acceptable."""
    if not isinstance(password, str) or not password:
        return ["Enter a master password."]

    problems: list[str] = []
    if len(password) < MIN_MASTER_PASSWORD_LENGTH:
        problems.append(
            f"Use at least {MIN_MASTER_PASSWORD_LENGTH} characters for your master password."
        )
    if len(password) > MAX_MASTER_PASSWORD_LENGTH:
        problems.append(
            f"Master passwords can be at most {MAX_MASTER_PASSWORD_LENGTH} characters."
        )
    if not password.strip():
        problems.append("Master passwords cannot be only spaces.")
    if any(ord(char) < 32 or ord(char) == 127 for char in password):
        problems.append("Master passwords cannot contain control characters or line breaks.")
    if len(set(password)) < 4:
        problems.append("Use a less repetitive master password.")

    normalized = "".join(char for char in password.casefold() if char.isalnum())
    if normalized in COMMON_MASTER_PASSWORDS:
        problems.append("That master password is too common. Choose something unique.")

    classes = sum(bool(pattern.search(password)) for pattern in _CHARACTER_CLASSES)
    if (MIN_MASTER_PASSWORD_LENGTH <= len(password) < RECOMMENDED_MASTER_PASSWORD_LENGTH
            and classes < 3):
        problems.append(
            "Use at least 16 characters, or mix at least three of lowercase, uppercase, "
            "numbers, and symbols."
        )
    return problems


def validate_master_password(password: str) -> str:
    """Raise ValueError when the master password is weak; otherwise return it."""
    problems = master_password_problems(password)
    if problems:
        raise ValueError(" ".join(problems))
    return password
