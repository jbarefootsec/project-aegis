# Project AEGIS

Project AEGIS is an open-source **experimental prototype** for encrypting local
files with a password. It uses established library primitives: Argon2id to
derive a key and AES-256-GCM to encrypt and authenticate each file. It is not
independently audited, production-ready, or guaranteed unbreakable. Do not rely
on it to protect sensitive or irreplaceable data.

## Install

Clone or download this repository, then from its root create a virtual
environment and install the package:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
```

Python 3.10 or later is required. On Windows, activate the environment with
`.venv\Scripts\activate` instead. The package depends on `cryptography` for
Argon2id and AES-GCM; package metadata declares supported versions. Argon2id
requires a `cryptography` backend with OpenSSL 3.2 or later. Prebuilt wheels
usually bundle a compatible OpenSSL; other installations must provide one.

## Use

```sh
aegis encrypt report.pdf report.pdf.aegis
aegis decrypt report.pdf.aegis restored-report.pdf
```

The CLI prompts for a password without echoing it; encryption asks for it twice.
Use a strong, unique passphrase and keep a secure backup. Anyone with the
encrypted file can try passwords offline, and a forgotten password cannot be
recovered. Plaintext is limited to 64 MiB, and files are processed in memory.
Output files are created without overwriting an existing destination. The tool
does not erase source files. Output creation requires hard-link support in the
destination directory. A temporary file is normally removed after writing; a
crash can leave one behind, including decrypted plaintext after decryption.

## Design and status

Each encryption creates a fresh random 16-byte salt and 12-byte nonce. Argon2id
derives a 256-bit key; AES-256-GCM authenticates the complete header and file
contents. Decryption checks the authentication tag before it releases a
successful output. Passwords are not stored in the file. See the
[format specification](docs/FORMAT.md) and [threat model](docs/THREAT_MODEL.md)
for parameters, assumptions, and limitations.

Hybrid X25519/ML-KEM-1024 recipient encryption is **planned, not implemented**.
It requires a separately specified and reviewed combiner, interoperable format,
and suitable library support. No public-key or post-quantum protection is
provided by the current version.

## Development

Install the package in editable mode and run the standard-library test suite:

```sh
python -m pip install -e .
python -m unittest discover -s tests -v
```

See [SECURITY.md](SECURITY.md) for vulnerability reporting and [LICENSE](LICENSE)
for the MIT license.
