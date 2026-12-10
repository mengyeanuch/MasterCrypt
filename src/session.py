"""Session-only quick unlock and inactivity policy,this file contains pure Python logic and does not import or depend on the user interface"""

from __future__ import annotations

import re
import time

import crypto
from windows_security import ProtectedSessionKey, WindowsHello, WindowsSecurityError

PIN_AAD = b"MasterCrypt session PIN v1"


class PinUnlockError(ValueError):
    pass


class SessionUnlock:
    def __init__(self, hello=None, protector=None, clock=time.monotonic):
        self.hello = hello or WindowsHello()
        self._protector = protector or ProtectedSessionKey
        self._clock = clock
        self._pin_bundle = None
        self._hello_key = None
        self.failures = 0
        self.retry_at = 0.0

    @property
    def pin_enabled(self) -> bool:
        return self._pin_bundle is not None

    @property
    def hello_enabled(self) -> bool:
        return self._hello_key is not None

    def configure(self, key: bytes, *, pin: str | None, hello: bool) -> None:
        bundle = None
        protected = None
        if pin is not None:
            if not re.fullmatch(r"[0-9]{6,12}", pin):
                raise ValueError("Use 6–12 digits for the MasterCrypt PIN.")
            salt = crypto.generate_salt()
            pin_key = crypto.derive_key(pin, salt, crypto.KdfParams())
            nonce, ciphertext = crypto.encrypt(pin_key, key, PIN_AAD)
            bundle = (salt, nonce, ciphertext)
        if hello:
            available, reason = self.hello.availability()
            if not available:
                raise WindowsSecurityError(reason)
            protected = self._protector(key)
        self.clear()
        self._pin_bundle = bundle
        self._hello_key = protected

    def unlock_pin(self, pin: str) -> bytes:
        if not self.pin_enabled:
            raise PinUnlockError("PIN unlock is disabled. Use the master password.")
        remaining = self.retry_at - self._clock()
        if remaining > 0:
            raise PinUnlockError(f"Wait {int(remaining) + 1} seconds before trying again.")
        salt, nonce, ciphertext = self._pin_bundle
        key = crypto.derive_key(pin, salt, crypto.KdfParams())
        try:
            result = crypto.decrypt(key, nonce, ciphertext, PIN_AAD)
        except crypto.AuthenticationFailed as exc:
            self.failures += 1
            self.retry_at = self._clock() + 2 ** self.failures
            if self.failures >= 5:
                self.clear()
                raise PinUnlockError("Five incorrect attempts. Use the master password.") from exc
            raise PinUnlockError(f"Incorrect PIN. {5 - self.failures} attempts left.") from exc
        self.failures = 0
        self.retry_at = 0.0
        return result

    def unlock_hello(self, window_id: int) -> bytes:
        if not self.hello_enabled:
            raise WindowsSecurityError("Windows Hello is disabled.")
        if not self.hello.verify(window_id):
            raise WindowsSecurityError("Windows verification did not succeed.")
        return self._hello_key.reveal()

    def clear(self) -> None:
        self._pin_bundle = None
        if self._hello_key is not None:
            self._hello_key.clear()
        self._hello_key = None
        self.failures = 0
        self.retry_at = 0.0


class Inactivity:
    def __init__(self, minutes: int = 5):
        self.set_minutes(minutes)
        self.last_activity = time.time()

    def set_minutes(self, minutes: int) -> None:
        if minutes not in (1, 5, 10, 15):
            raise ValueError("Choose 1, 5, 10, or 15 minutes.")
        self.seconds = minutes * 60

    def touch(self, now: float | None = None) -> None:
        self.last_activity = time.time() if now is None else now

    def expired(self, now: float | None = None) -> bool:
        elapsed = (time.time() if now is None else now) - self.last_activity
        return elapsed < 0 or elapsed >= self.seconds
