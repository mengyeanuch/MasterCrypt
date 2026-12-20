import pytest

from session import Inactivity, PinUnlockError, SessionUnlock
from windows_security import ProtectedSessionKey, WindowsSecurityError


class HelloStub:
    allowed = True

    def availability(self):
        return True, "Ready"

    def verify(self, window_id):
        return self.allowed


class ProtectorStub:
    def __init__(self, key):
        self.key = key

    def reveal(self):
        return self.key

    def clear(self):
        self.key = None


def test_pin_and_hello_are_alternative_session_methods():
    session = SessionUnlock(HelloStub(), ProtectorStub)
    key = b"k" * 32
    session.configure(key, pin="867530", hello=True)
    assert session.unlock_pin("867530") == key
    assert session.unlock_hello(123) == key
    session.hello.allowed = False
    with pytest.raises(WindowsSecurityError):
        session.unlock_hello(123)
    assert session.pin_enabled
    session.clear()
    assert not session.pin_enabled and not session.hello_enabled


def test_pin_retry_delays_and_five_failures_discard_both_methods():
    now = [0.0]
    session = SessionUnlock(HelloStub(), ProtectorStub, clock=lambda: now[0])
    session.configure(b"k" * 32, pin="867530", hello=True)
    for attempt in range(5):
        with pytest.raises(PinUnlockError):
            session.unlock_pin("000000")
        if attempt < 4:
            with pytest.raises(PinUnlockError, match="Wait"):
                session.unlock_pin("867530")
        now[0] += 100
    assert not session.pin_enabled and not session.hello_enabled


@pytest.mark.parametrize("pin", ["123", "abcdef", "1234567890123", "１２３４５６"])
def test_invalid_pins_rejected(pin):
    with pytest.raises(ValueError):
        SessionUnlock().configure(b"k" * 32, pin=pin, hello=False)


def test_inactivity_policy_checks_elapsed_time_and_clock_changes():
    idle = Inactivity(1)
    idle.touch(100)
    assert not idle.expired(159)
    assert idle.expired(160)
    assert idle.expired(99)
    idle.touch(160)
    assert not idle.expired(160)
    with pytest.raises(ValueError):
        idle.set_minutes(0)


def test_windows_memory_protection_roundtrip():
    import sys

    if sys.platform != "win32":
        pytest.skip("Windows DPAPI memory API")
    key = b"unique-test-key-material-32bytes!"[:32]
    protected = ProtectedSessionKey(key)
    assert protected._buffer.raw != key
    assert protected.reveal() == key
    assert protected._buffer.raw != key
    protected.clear()
    assert protected._buffer.raw == bytes(32)
