"""Native messaging transport and per-vault browser authorization."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import struct
import sys
from urllib.parse import urlsplit

from PySide6.QtCore import QCoreApplication, QTimer
from PySide6.QtNetwork import QLocalServer, QLocalSocket

from password_generator import generate_password
from sitesafety import web_destination
from storage import parse_json

HOST = "com.mastercrypt.browser"
LIMIT = 64 * 1024


def socket_name() -> str:
    account = os.path.normcase(os.path.expanduser("~"))
    return HOST + "." + hashlib.sha256(os.fsencode(account)).hexdigest()[:24]


def encode(message: dict) -> bytes:
    return json.dumps(message, ensure_ascii=True, separators=(",", ":")).encode()


def token_digest(token) -> str | None:
    if isinstance(token, str) and re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        return hashlib.sha256(token.encode("ascii")).hexdigest()
    return None


def pair(vault) -> str:
    token = secrets.token_urlsafe(32)
    vault.browser["token_hash"] = token_digest(token)
    return token


def request(vault, message: dict, *, enabled: bool) -> dict:
    if not enabled:
        return {"state": "disconnected"}
    if not vault or not vault.is_unlocked:
        return {"state": "locked"}
    digest = token_digest(message.get("token"))
    expected = vault.browser.get("token_hash")
    if not isinstance(expected, str) or not digest or not secrets.compare_digest(expected, digest):
        return {"state": "unauthorized"}
    action = message.get("action")
    if action == "status":
        return {"state": "connected", "saveEnabled": vault.browser.get("save_prompt") is True}
    url = message.get("url")
    if not isinstance(url, str) or len(url) > 4096:
        return {"state": "blocked"}
    try:
        scheme, host = web_destination(url)
    except (ValueError, UnicodeError):
        return {"state": "blocked"}
    if scheme != "https" or host in vault.browser.get("blocked", []):
        return {"state": "blocked"}
    allowed = vault.browser.get("allowed", [])
    if allowed and host not in allowed:
        return {"state": "blocked"}
    if action == "generate":
        return {"state": "connected", "password": generate_password()}
    matches = []
    for entry in vault.entries:
        if not entry.password:
            continue
        try:
            if web_destination(entry.url) != (scheme, host):
                continue
            if vault.browser.get("match_port") is True:
                if (urlsplit(entry.url).port or 443) != (urlsplit(url).port or 443):
                    continue
        except (ValueError, UnicodeError):
            continue
        matches.append(entry)
    if action == "search":
        query = message.get("query", "")
        if not isinstance(query, str) or len(query) > 256:
            return {"state": "blocked"}
        query = query.casefold()
        return {"state": "connected", "saveEnabled": vault.browser.get("save_prompt") is True,
                "entries": [{"id": entry.id, "title": entry.title[:256], "username": entry.username[:256]}
                            for entry in matches if query in (entry.title + "\n" + entry.username).casefold()][:25]}
    if action == "fill":
        for entry in matches:
            if entry.id == message.get("id"):
                return {"state": "connected", "username": entry.username, "password": entry.password}
    if action == "save" and vault.browser.get("save_prompt") is True:
        username, password = message.get("username"), message.get("password")
        if (isinstance(username, str) and isinstance(password, str)
                and len(username) <= 4096 and 0 < len(password) <= 4096):
            matching = [entry for entry in matches if entry.username == username]
            if len(matching) <= 1:
                port = urlsplit(url).port
                authority = host if ":" not in host else f"[{host}]"
                if port and port != 443:
                    authority += f":{port}"
                return {"state": "pending", "id": matching[0].id if matching else None,
                        "host": authority, "url": f"https://{authority}",
                        "username": username, "password": password}
    return {"state": "blocked"}


class BrowserServer(QLocalServer):
    def __init__(self, parent, handle):
        super().__init__(parent)
        self.handle = handle
        self.setSocketOptions(QLocalServer.SocketOption.UserAccessOption)
        self.setMaxPendingConnections(8)
        self.newConnection.connect(self._accept)

    def _accept(self):
        while self.hasPendingConnections():
            self._receive(self.nextPendingConnection())

    def _receive(self, connection):
        connection.setReadBufferSize(LIMIT + 2)

        def read():
            if connection.bytesAvailable() > LIMIT:
                connection.abort()
            elif connection.canReadLine():
                data = bytes(connection.readLine())
                try:
                    response = encode(self.handle(parse_json(data)))
                except (ValueError, TypeError, OSError):
                    response = encode({"state": "blocked"})
                if len(response) > LIMIT:
                    response = encode({"state": "blocked"})
                connection.write(response + b"\n")
                connection.disconnectFromServer()

        connection.readyRead.connect(read)
        connection.disconnected.connect(connection.deleteLater)
        timer = QTimer(connection)
        timer.setSingleShot(True)
        timer.timeout.connect(connection.abort)
        timer.start(3000)
        read()


def relay(message: bytes) -> bytes:
    socket = QLocalSocket()
    socket.connectToServer(socket_name())
    if not socket.waitForConnected(700):
        return encode({"state": "disconnected"})
    socket.setReadBufferSize(LIMIT + 2)
    socket.write(message + b"\n")
    socket.flush()
    while not socket.canReadLine():
        if socket.bytesAvailable() > LIMIT or not socket.waitForReadyRead(3000):
            return encode({"state": "disconnected"})
    return bytes(socket.readLine()).strip()


def main():
    app = QCoreApplication([])
    source, output = sys.stdin.buffer, sys.stdout.buffer
    header = source.read(4)
    if len(header) != 4:
        return
    size, = struct.unpack("=I", header)
    if not 0 < size <= LIMIT:
        return
    try:
        message = source.read(size)
        if len(message) != size:
            return
        reply = relay(encode(parse_json(message)))
    except (OSError, ValueError):
        reply = encode({"state": "disconnected"})
    output.write(struct.pack("=I", len(reply)) + reply)
    output.flush()


if __name__ == "__main__":
    main()
