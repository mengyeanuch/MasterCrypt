"""Windows Hello verification and Windows key protection helpers."""

from __future__ import annotations

import ctypes
import sys
import time
import uuid
from contextlib import contextmanager


class WindowsSecurityError(RuntimeError):
    pass


def protect_window(window_id: int, enabled: bool) -> bool:
    if sys.platform != "win32":
        return False
    function = ctypes.WinDLL("user32", use_last_error=True).SetWindowDisplayAffinity
    function.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    if not enabled:
        return bool(function(window_id, 0))
    return bool(function(window_id, 0x11) or function(window_id, 1))


def protect_account_key(value: bytes, *, decrypt: bool = False) -> bytes:
    """Wrap or unwrap a vault key using Windows current-user DPAPI."""
    if sys.platform != "win32":
        raise WindowsSecurityError("Persistent Windows Hello requires Windows.")

    class Blob(ctypes.Structure):
        _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.c_void_p)]

    buffer = ctypes.create_string_buffer(value)
    source = Blob(len(value), ctypes.addressof(buffer))
    output = Blob()
    library = ctypes.WinDLL("crypt32", use_last_error=True)
    transform = library.CryptUnprotectData if decrypt else library.CryptProtectData
    transform.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p,
                          ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32,
                          ctypes.POINTER(Blob)]
    free = ctypes.WinDLL("kernel32").LocalFree
    free.argtypes = [ctypes.c_void_p]
    free.restype = ctypes.c_void_p
    try:
        if not transform(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(output)):
            raise WindowsSecurityError("Windows could not access the saved vault key.")
        return ctypes.string_at(output.data, output.size)
    finally:
        ctypes.memset(buffer, 0, len(value))
        if output.data:
            ctypes.memset(output.data, 0, output.size)
            free(output.data)


def _check(result: int) -> None:
    if result < 0:
        raise WindowsSecurityError(f"Windows verification failed (0x{result & 0xffffffff:08x}).")


def _guid(value: str) -> ctypes.Array:
    return (ctypes.c_ubyte * 16).from_buffer_copy(uuid.UUID(value).bytes_le)


def _method(pointer, index: int, *argument_types):
    table = ctypes.cast(pointer, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))).contents
    return ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, *argument_types)(table[index])


def _release(pointer) -> None:
    if pointer:
        _method(pointer, 2)(pointer)


@contextmanager
def _runtime():
    if sys.platform != "win32":
        raise WindowsSecurityError("Windows Hello is only available on Windows.")
    api = ctypes.WinDLL("combase")
    _check(api.RoInitialize(1))
    try:
        yield api
    finally:
        api.RoUninitialize()


@contextmanager
def _hstring(api, text: str):
    handle = ctypes.c_void_p()
    api.WindowsCreateString.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32,
                                       ctypes.POINTER(ctypes.c_void_p)]
    api.WindowsDeleteString.argtypes = [ctypes.c_void_p]
    _check(api.WindowsCreateString(text, len(text), ctypes.byref(handle)))
    try:
        yield handle
    finally:
        api.WindowsDeleteString(handle)


@contextmanager
def _factory(api, iid: str):
    pointer = ctypes.c_void_p()
    with _hstring(api, "Windows.Security.Credentials.UI.UserConsentVerifier") as name:
        api.RoGetActivationFactory.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                              ctypes.POINTER(ctypes.c_void_p)]
        _check(api.RoGetActivationFactory(name, _guid(iid), ctypes.byref(pointer)))
    try:
        yield pointer
    finally:
        _release(pointer)


def _await_enum(operation, timeout: float = 90) -> int:
    """Read an IAsyncOperation<enum> using IAsyncInfo, with a bounded wait."""
    info = ctypes.c_void_p()
    try:
        _check(_method(operation, 0, ctypes.c_void_p, ctypes.c_void_p)(
            operation, _guid("00000036-0000-0000-c000-000000000046"), ctypes.byref(info)))
        deadline = time.monotonic() + timeout
        status = ctypes.c_int32()
        while True:
            _check(_method(info, 7, ctypes.c_void_p)(info, ctypes.byref(status)))
            if status.value != 0:
                break
            if time.monotonic() >= deadline:
                _method(info, 9)(info)  # IAsyncInfo.Cancel
                raise WindowsSecurityError("Windows verification timed out. Try again.")
            time.sleep(0.05)
        if status.value != 1:
            raise WindowsSecurityError("Windows verification was canceled or failed.")
        value = ctypes.c_int32()
        _check(_method(operation, 8, ctypes.c_void_p)(operation, ctypes.byref(value)))
        return value.value
    finally:
        _release(info)
        _release(operation)


class WindowsHello:
    def availability(self) -> tuple[bool, str]:
        if sys.platform != "win32" or sys.getwindowsversion().build < 22000:
            return False, "Windows Hello requires Windows 11 for this desktop integration."
        try:
            with _runtime() as api:
                with _factory(api, "af4f3f91-564c-4ddc-b8b5-973447627c65") as factory:
                    operation = ctypes.c_void_p()
                    _check(_method(factory, 6, ctypes.c_void_p)(factory, ctypes.byref(operation)))
                    available = _await_enum(operation, 15) == 0
            return available, "Ready" if available else "Set up Windows Hello in Windows Settings."
        except (OSError, WindowsSecurityError) as exc:
            return False, str(exc)

    def verify(self, window_id: int) -> bool:
        if not window_id:
            raise WindowsSecurityError("A visible application window is required.")
        # WinRT parameterized interface IDs use UUIDv5 over the type signature.
        signature = ("pinterface({9fc2b0bb-e446-44e2-aa61-9cab8f636af2};"
                     "enum(Windows.Security.Credentials.UI.UserConsentVerificationResult;i4))")
        iid = uuid.uuid5(uuid.UUID("11f47ad5-7b73-42c0-abae-878b1e16adee"), signature)
        with _runtime() as api:
            with _factory(api, "39e050c3-4e74-441a-8dc0-b81104df949c") as factory:
                with _hstring(api, "Unlock your MasterCrypt vault") as message:
                    operation = ctypes.c_void_p()
                    _check(_method(factory, 6, ctypes.c_void_p, ctypes.c_void_p,
                                   ctypes.c_void_p, ctypes.c_void_p)(
                        factory, ctypes.c_void_p(window_id), message,
                        _guid(str(iid)), ctypes.byref(operation)))
                    return _await_enum(operation) == 0


class ProtectedSessionKey:
    def __init__(self, key: bytes):
        if sys.platform != "win32" or len(key) != 32:
            raise WindowsSecurityError("Windows session protection is unavailable.")
        self._buffer = ctypes.create_string_buffer(key, len(key))
        self._transform("CryptProtectMemory")

    def _transform(self, name: str) -> None:
        function = getattr(ctypes.WinDLL("crypt32", use_last_error=True), name)
        function.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32]
        if not function(self._buffer, 32, 0):  # SAME_PROCESS
            raise WindowsSecurityError("Windows could not protect the session key.")

    def reveal(self) -> bytes:
        self._transform("CryptUnprotectMemory")
        try:
            return self._buffer.raw
        finally:
            self._transform("CryptProtectMemory")

    def clear(self) -> None:
        ctypes.memset(self._buffer, 0, 32)
