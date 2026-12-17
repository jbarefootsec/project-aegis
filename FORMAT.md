# AEGIS file format, version 1

This document describes the implemented password-encrypted file format. It is a
prototype specification and can change in later versions. A version 1 file has
exactly one recipient: anyone who knows its password. There is no public-key or
hybrid recipient format in this implementation.

All lengths are in bytes. The file is a 37-byte header followed by ciphertext
and a 16-byte authentication tag. There are no integer fields wider than one
byte in this version.

| Offset | Length | Meaning |
| --- | ---: | --- |
| 0 | 8 | ASCII `AEGISENC` magic |
| 8 | 1 | Version, `0x01` |
| 9 | 16 | Random Argon2id salt |
| 25 | 12 | Random AES-GCM nonce |
| 37 | variable | AES-256-GCM ciphertext, same length as plaintext |
| final 16 bytes | 16 | AES-GCM authentication tag |

The salt and nonce are independently generated from the operating system's
cryptographically secure random source for each encryption. Version 1 fixes the
algorithms and KDF parameters; the header does not contain tunable parameters.
Implementations must reject an unknown magic or version, malformed input, and
authentication failure. No plaintext should be released as a successful result
until authentication has succeeded.

## Derivation and encryption

1. Encode the nonempty password as UTF-8 without Unicode normalization. Derive a
   32-byte key from the resulting bytes and salt using Argon2id version 19
   (`0x13`), memory cost 65,536 KiB, time cost 3, and parallelism 1.
2. Encrypt the plaintext with AES-256-GCM using that key and the 12-byte nonce.
   Use the complete 37-byte header, exactly as stored, as associated data.
3. Store the header followed by the ciphertext and the full 16-byte tag, as
   produced by the AES-GCM API. An empty plaintext has an empty ciphertext and
   still has a tag, so the shortest valid file is 53 bytes.

The reference CLI limits plaintext to 64 MiB (67,108,864 bytes). This limit is
an implementation restriction, not a general property of AES-GCM. The format
exposes plaintext length and does not pad it. A wrong password and tampering
both lead to authentication failure; neither can be reliably distinguished from
the other. Authentication does not prevent deletion or rollback.

Changing parameters or algorithms requires a new, separately specified format
version. The version byte, salt, and nonce are authenticated through the
associated-data input. Authentication uses a single tag for the entire file,
not independent streaming chunks.
