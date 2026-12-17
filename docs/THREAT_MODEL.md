# Threat model

## Scope and objective

AEGIS is an experimental local file encryption tool. Its password mode is
intended to make the contents of an encrypted file difficult to recover without
the password, and to reject corrupted or modified ciphertext. It depends on the
security and correct operation of its cryptographic libraries, operating system,
random number generator, and underlying hardware. This is not a proof of
security or a substitute for independent review.

An attacker may read, copy, delete, truncate, replace, or modify encrypted
files, including their headers. Authentication is designed to detect changes,
but cannot prevent deletion or replacement with an older valid file. Do not use
an encrypted file's apparent contents until decryption succeeds.

## Out of scope and limitations

- An attacker who controls the machine, process, terminal, or account can capture
  plaintext or passwords. Encryption does not protect a compromised endpoint.
- Password guessing remains possible offline. Argon2id increases guessing cost,
  but weak, reused, or exposed passwords are still vulnerable. Choose a strong,
  unique passphrase and keep a secure backup: a lost password cannot be reset.
- File size and the existence of the encrypted file remain visible, as can local
  filenames, timestamps, filesystem metadata, backups, and access patterns.
- Decrypted files, temporary files, swap, application caches, cloud sync, and
  backups may expose plaintext. Secure deletion cannot be guaranteed on modern
  filesystems and storage devices.
- Authentication does not establish the sender's identity or prevent rollback,
  replay, deletion, or denial of service. It does not protect files after they
  have been decrypted.
- A successful decryption only proves integrity under the password-derived key;
  it does not make the resulting content safe to open or execute.
- This prototype does not implement recipient-based public-key encryption,
  post-quantum key exchange, key rotation, identity management, or recovery.

Keep software and dependencies updated, verify backups by restoring them, and
avoid treating this prototype as a security boundary for sensitive data.
