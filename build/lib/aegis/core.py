"""Version 1 file format and password-based authenticated encryption.

The interface operates in memory and enforces a size limit. It is experimental
and has not undergone a security audit.
"""
from __future__ import annotations

import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

MAGIC = b"AEGISENC"
VERSION = 1
HEADER = struct.Struct(">8sB16s12s")
TAG_SIZE = 16
MAX_PLAINTEXT = 64 * 1024 * 1024
MAX_ENCRYPTED = HEADER.size + MAX_PLAINTEXT + TAG_SIZE


class AegisError(Exception):
    """Input, format, or authentication failure."""


def _key(password: str, salt: bytes) -> bytes:
    if not isinstance(password, str) or not password:
        raise AegisError("Password must not be empty.")
    try:
        encoded = password.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise AegisError("Password cannot be encoded as UTF-8.") from exc
    return Argon2id(salt=salt, length=32, iterations=3, lanes=1,
                    memory_cost=65536).derive(encoded)


def encrypt_bytes(plaintext: bytes, password: str) -> bytes:
    """Encrypt up to 64 MiB of bytes; return a complete v1 file."""
    if len(plaintext) > MAX_PLAINTEXT:
        raise AegisError("Input exceeds the 64 MiB plaintext limit.")
    salt, nonce = os.urandom(16), os.urandom(12)
    header = HEADER.pack(MAGIC, VERSION, salt, nonce)
    return header + AESGCM(_key(password, salt)).encrypt(nonce, plaintext, header)


def decrypt_bytes(data: bytes, password: str) -> bytes:
    """Authenticate and decrypt a complete v1 file before returning plaintext."""
    if len(data) > MAX_ENCRYPTED:
        raise AegisError("Input exceeds the encrypted-file size limit.")
    if len(data) < HEADER.size + TAG_SIZE:
        raise AegisError("Invalid or truncated AEGIS file.")
    header = data[:HEADER.size]
    magic, version, salt, nonce = HEADER.unpack(header)
    if magic != MAGIC or version != VERSION:
        raise AegisError("Invalid file magic or unsupported format version.")
    try:
        return AESGCM(_key(password, salt)).decrypt(nonce, data[HEADER.size:], header)
    except InvalidTag as exc:
        raise AegisError("Authentication failed: wrong password or altered file.") from exc
