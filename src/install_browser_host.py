"""Register the source checkout as a current-user Chromium native host."""

import argparse
import json
import os
from pathlib import Path
import re
import shlex
import sys

ROOT = Path(__file__).resolve().parents[1]

from browser_bridge import HOST
from storage import _restrict_access


def write(path, value):
    with path.open("w", encoding="utf-8", newline="") as stream:
        _restrict_access(path)
        stream.write(value)


def register_host(extension_id: str, browser: str) -> Path:
    if not re.fullmatch(r"[a-p]{32}", extension_id):
        raise ValueError("Copy the extension ID from your browser’s extensions page.")
    if browser not in {"chrome", "chromium", "edge"}:
        raise ValueError("Choose Chrome, Edge or Chromium.")
    script = ROOT / "src" / "browser_bridge.py"
    if os.name == "nt":
        if browser == "chromium":
            raise ValueError("Choose Chrome or Edge on Windows.")
        import winreg
        directory = Path(os.environ["LOCALAPPDATA"]) / "MasterCrypt" / "NativeHost" / browser
        launcher = directory / "mastercrypt.cmd"
        if any(char in str(script) + sys.executable for char in '%"\r\n!'):
            raise ValueError("The launcher paths contain unsupported command characters.")
        command = f'@echo off\r\n"{sys.executable}" "{script}"\r\n'
    elif sys.platform == "darwin":
        names = {"chrome": "Google/Chrome", "edge": "Microsoft Edge", "chromium": "Chromium"}
        directory = Path.home() / "Library/Application Support" / names[browser] / "NativeMessagingHosts"
        launcher = directory / "mastercrypt-host"
    else:
        names = {"chrome": "google-chrome", "edge": "microsoft-edge", "chromium": "chromium"}
        config = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
        directory = config / names[browser] / "NativeMessagingHosts"
        launcher = directory / "mastercrypt-host"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name != "nt":
        command = f"#!/bin/sh\nexec {shlex.quote(sys.executable)} {shlex.quote(str(script))}\n"
    write(launcher, command)
    if os.name != "nt":
        launcher.chmod(0o700)
    manifest = directory / (HOST + ".json")
    write(manifest, json.dumps({"name": HOST, "description": "MasterCrypt desktop bridge",
                                "path": str(launcher), "type": "stdio",
                                "allowed_origins": [f"chrome-extension://{extension_id}/"]}))
    if os.name == "nt":
        base = "Microsoft\\Edge" if browser == "edge" else "Google\\Chrome"
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"SOFTWARE\{base}\NativeMessagingHosts\{HOST}") as key:
            winreg.SetValueEx(key, "", 0, winreg.REG_SZ, str(manifest))
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("extension_id")
    parser.add_argument("--browser", choices=("chrome", "chromium", "edge"), default="chrome")
    args = parser.parse_args()
    try:
        print(register_host(args.extension_id, args.browser))
    except (ValueError, OSError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
