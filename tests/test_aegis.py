"""Behavioral tests for the experimental v1 format and CLI."""
import contextlib
import io
import os
from pathlib import Path
import tempfile
import unittest
import warnings
from unittest import mock

from aegis import cli, core


class FormatTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password = "a long test passphrase ☃"
        cls.plaintext = b"\x00AEGIS test data\xff\n" * 512
        cls.encrypted = core.encrypt_bytes(cls.plaintext, cls.password)

    def test_round_trip_and_header(self):
        self.assertEqual(core.decrypt_bytes(self.encrypted, self.password), self.plaintext)
        magic, version, salt, nonce = core.HEADER.unpack(self.encrypted[:core.HEADER.size])
        self.assertEqual((magic, version, len(salt), len(nonce)), (b"AEGISENC", 1, 16, 12))
        self.assertEqual(len(self.encrypted), core.HEADER.size + len(self.plaintext) + 16)

    def test_empty_and_unicode_password(self):
        self.assertEqual(core.decrypt_bytes(core.encrypt_bytes(b"", self.password), self.password), b"")
        with self.assertRaises(core.AegisError):
            core.encrypt_bytes(b"data", "")

    def test_randomness(self):
        second = core.encrypt_bytes(self.plaintext, self.password)
        self.assertNotEqual(self.encrypted[:core.HEADER.size], second[:core.HEADER.size])
        self.assertNotEqual(self.encrypted, second)

    def test_wrong_password(self):
        with self.assertRaises(core.AegisError):
            core.decrypt_bytes(self.encrypted, "wrong password")

    def test_tampering_and_truncation(self):
        # Alter magic, version, salt, nonce, ciphertext and tag independently.
        for offset in (0, 8, 9, 25, core.HEADER.size, len(self.encrypted) - 1):
            with self.subTest(offset=offset):
                changed = bytearray(self.encrypted)
                changed[offset] ^= 1
                with self.assertRaises(core.AegisError):
                    core.decrypt_bytes(bytes(changed), self.password)
        for altered in (self.encrypted[:10], self.encrypted[:-1], self.encrypted + b"x"):
            with self.assertRaises(core.AegisError):
                core.decrypt_bytes(altered, self.password)

    def test_size_limits(self):
        with mock.patch.object(core, "MAX_PLAINTEXT", 3):
            with self.assertRaises(core.AegisError):
                core.encrypt_bytes(b"four", self.password)
        with mock.patch.object(core, "MAX_ENCRYPTED", len(self.encrypted) - 1):
            with self.assertRaises(core.AegisError):
                core.decrypt_bytes(self.encrypted, self.password)


class CliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.original = self.root / "original"
        self.encrypted = self.root / "encrypted"
        self.decrypted = self.root / "decrypted"
        self.original.write_bytes(b"private test content\x00")

    def run_cli(self, args, passwords):
        with mock.patch.object(cli.getpass, "getpass", side_effect=passwords), contextlib.redirect_stderr(io.StringIO()):
            return cli.main(args)

    def test_file_round_trip_and_permissions(self):
        self.assertEqual(self.run_cli(["encrypt", str(self.original), str(self.encrypted)], ["passphrase", "passphrase"]), 0)
        self.assertEqual(self.run_cli(["decrypt", str(self.encrypted), str(self.decrypted)], ["passphrase"]), 0)
        self.assertEqual(self.decrypted.read_bytes(), self.original.read_bytes())
        if os.name == "posix":
            self.assertEqual(self.decrypted.stat().st_mode & 0o077, 0)

    def test_wrong_password_does_not_create_output(self):
        self.encrypted.write_bytes(core.encrypt_bytes(b"secret", "correct"))
        self.assertEqual(self.run_cli(["decrypt", str(self.encrypted), str(self.decrypted)], ["wrong"]), 1)
        self.assertFalse(self.decrypted.exists())
        self.assertEqual(list(self.root.glob(".aegis-*")), [])

    def test_tampering_does_not_create_output(self):
        data = bytearray(core.encrypt_bytes(b"secret", "correct"))
        data[-1] ^= 1
        self.encrypted.write_bytes(data)
        self.assertEqual(self.run_cli(["decrypt", str(self.encrypted), str(self.decrypted)], ["correct"]), 1)
        self.assertFalse(self.decrypted.exists())
        self.assertEqual(list(self.root.glob(".aegis-*")), [])

    def test_refuses_echoing_password_prompt(self):
        def warning(*args):
            warnings.warn("password may be echoed", cli.getpass.GetPassWarning)
        with mock.patch.object(cli.getpass, "getpass", side_effect=warning), contextlib.redirect_stderr(io.StringIO()):
            result = cli.main(["encrypt", str(self.original), str(self.encrypted)])
        self.assertEqual(result, 1)
        self.assertFalse(self.encrypted.exists())

    def test_reports_unsupported_backend(self):
        with mock.patch.object(cli, "encrypt_bytes", side_effect=cli.UnsupportedAlgorithm("unsupported")):
            self.assertEqual(self.run_cli(["encrypt", str(self.original), str(self.encrypted)], ["passphrase", "passphrase"]), 1)
        self.assertFalse(self.encrypted.exists())

    def test_refuses_existing_output(self):
        self.encrypted.write_bytes(b"do not overwrite")
        self.assertEqual(self.run_cli(["encrypt", str(self.original), str(self.encrypted)], ["passphrase", "passphrase"]), 1)
        self.assertEqual(self.encrypted.read_bytes(), b"do not overwrite")
        self.assertEqual(list(self.root.glob(".aegis-*")), [])

    def test_password_mismatch_does_not_create_output(self):
        self.assertEqual(self.run_cli(["encrypt", str(self.original), str(self.encrypted)], ["one", "two"]), 1)
        self.assertFalse(self.encrypted.exists())

    def test_bounded_read(self):
        with self.assertRaises(core.AegisError):
            cli._read_bounded(self.original, 2)


if __name__ == "__main__":
    unittest.main()
