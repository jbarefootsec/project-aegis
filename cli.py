"""Local password-based file encryption command-line interface."""
from __future__ import annotations

import argparse
import getpass
import os
from pathlib import Path
import sys
import tempfile
import warnings

from cryptography.exceptions import UnsupportedAlgorithm

from .core import AegisError, MAX_ENCRYPTED, MAX_PLAINTEXT, decrypt_bytes, encrypt_bytes


def _read_bounded(path: Path, limit: int) -> bytes:
    with path.open("rb") as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise AegisError("Input exceeds the supported size limit.")
    return data


def _write_new(path: Path, data: bytes) -> None:
    """Write a private temporary file, then create destination without replacing it."""
    fd, temporary = tempfile.mkstemp(prefix=".aegis-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        # A hard link creates a name atomically and fails if destination exists.
        os.link(temporary, path)
    finally:
        os.unlink(temporary)


def _prompt(label: str) -> str:
    # Never allow getpass to fall back to an echoing password prompt.
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        return getpass.getpass(label)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="aegis", description="Experimental password-based file encryption")
    sub = parser.add_subparsers(dest="command", required=True)
    for action in ("encrypt", "decrypt"):
        command = sub.add_parser(action, help=f"{action.capitalize()} a local file")
        command.add_argument("input", type=Path)
        command.add_argument("output", type=Path)
    args = parser.parse_args(argv)
    try:
        # Read within an explicit bound before asking for a password.
        data = _read_bounded(args.input, MAX_PLAINTEXT if args.command == "encrypt" else MAX_ENCRYPTED)
        password = _prompt("Password: ")
        if args.command == "encrypt":
            if password != _prompt("Confirm password: "):
                raise AegisError("Passwords do not match.")
            result = encrypt_bytes(data, password)
        else:
            result = decrypt_bytes(data, password)
        _write_new(args.output, result)
    except getpass.GetPassWarning:
        print("aegis: Cannot read a password without terminal echo; use an interactive terminal.", file=sys.stderr)
        return 1
    except UnsupportedAlgorithm:
        print("aegis: This cryptography/OpenSSL installation does not support Argon2id.", file=sys.stderr)
        return 1
    except (AegisError, OSError, EOFError, KeyboardInterrupt) as exc:
        print(f"aegis: {exc or 'cancelled'}", file=sys.stderr)
        return 1
    return 0
