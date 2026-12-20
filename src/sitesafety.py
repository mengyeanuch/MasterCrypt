"""Validation shared by the desktop URL launcher and browser integration."""

import ipaddress
import re
from urllib.parse import urlsplit


def web_destination(value: str) -> tuple[str, str]:
    if not value or any(char.isspace() or ord(char) < 32 or char == "\\" for char in value):
        raise ValueError("Enter a valid HTTP or HTTPS URL.")
    url = urlsplit(value)
    if url.scheme not in {"http", "https"} or not url.hostname or url.username is not None:
        raise ValueError("Only HTTP and HTTPS URLs without embedded credentials can be opened.")
    if url.port is not None and not 1 <= url.port <= 65535:
        raise ValueError("Invalid URL port.")
    if not url.hostname.isascii():
        raise ValueError("Use the ASCII (Punycode) form of an international hostname.")
    host = url.hostname.rstrip(".").lower()
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not host or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                           for label in host.split(".")):
            raise ValueError("Invalid website hostname.") from None
    return url.scheme, host
