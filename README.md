# Cyber Hector

Cyber Hector is a local C++ proof of concept for hybrid post-quantum file encryption. It is inspired by the file-locking workflow used by ransomware, but built for personal, legitimate, offline use: encrypting your own files with your own keys, under your own control.

It is not production or enterprise software, and it has not been independently audited or formally certified.

## How it works

Cyber Hector splits key management and file processing into two separate binaries:

- **`cyberhector.exe`** — encrypts and decrypts the files themselves.
- **`cyberhector_keys.exe`** — generates the password-protected ML-KEM key pair and unwraps the session key before decryption.

This separation means the private key never has to sit next to the files it protects. The public key is embedded in `cyberhector.exe` at build time; the private key stays wherever you choose to keep it, ideally offline.

### Encryption flow (option 1)

1. `cyberhector.exe` generates a random 32-byte session key. If an unwrapped capsule already exists, its key is reused, so older encrypted files stay readable.
2. The key is wrapped: encapsulated with ML-KEM-1024 against the embedded public key, then sealed with HKDF-derived XChaCha20-Poly1305. The result is written as a Base64 capsule to an `.ewk` file.
3. Every eligible file inside `Private Folder` (recursively) is streamed through libsodium's `crypto_secretstream_xchacha20poly1305` in 4 MB chunks and written with a `.cybr` extension.
4. Only after the encrypted file is written successfully, the original's first 2 MB are overwritten and it is deleted.
5. The session key is wiped from memory.

If the capsule is still sealed, encryption is refused until it is unwrapped.

### Decryption flow (option 2)

1. `cyberhector_keys.exe` asks for the private key password and unwraps the `.ewk` capsule.
2. `cyberhector.exe` asks for a file name inside `Private Folder` (with or without `.cybr`), or decrypts everything if you just press Enter.
3. Each file is decrypted to a temporary `.part` file. It is renamed, and the `.cybr` removed, only if every chunk is authentic and the final chunk is present. Existing files are never overwritten.
4. The capsule is kept.

### Sealing the capsule (option 3)

After unwrapping, the `.ewk` file holds the session key **in plain text**. Option 3 wraps it again with the public key without touching any file. Encrypting again (option 1) also seals it.

## Cryptography

- **Key encapsulation:** ML-KEM-1024, via OpenSSL's native `EVP_PKEY` KEM interface.
- **Key derivation:** HKDF-SHA512 (RFC 5869), via OpenSSL's `EVP_KDF`, with a random 12-byte salt per wrap.
- **Key protection:** XChaCha20-Poly1305 (AEAD), sealing the session key with the HKDF-derived wrapping key. Authenticated data includes a fixed `MAGIC | VERSION` header.
- **File encryption:** libsodium's `crypto_secretstream_xchacha20poly1305`, streamed in 4 MB chunks with proper final-chunk tagging.
- **Random generation:** libsodium's `randombytes_buf` for keys, salts, and nonces.
- **Private key:** PKCS#8 encrypted with AES-256-CBC, with PBKDF2 (600,000 iterations).
- **Key handling:** `sodium_memzero` clears the session key and intermediate secrets after use in the normal (non-error) path.

## File workflow

| Item | Default |
|---|---|
| Target directory | `Private Folder` (recursive) |
| Encrypted file extension | `.cybr` |
| Key capsule file | `00000000.ewk` |
| Max file size | 20 GB |
| Chunk size | 4 MB |

<<<<<<< HEAD
Set `REMOVE_KEY_CAPSULE` to `true` to destroy the capsule after all files are decrypted successfully. It is `false` by default.

Files are matched by the configured constants in `src/config.hpp`, not hardcoded — changing the target directory, extension, or key filename only requires editing that file.
=======
Files are matched by the configured constants in `src/config.hpp`— changing the target directory, extension, or key filename only requires editing that file.
>>>>>>> e94b6afafa2b3ecc50dc78318dbfc52519f73053

### Secure deletion

After a file is encrypted, `secure_shred_head` overwrites the first 2 MB of the original (or the whole file, if smaller) with cryptographically random bytes before removing it. This is a best-effort step, not a guarantee: whether the underlying bytes are actually unrecoverable depends on the filesystem, the storage device (SSDs with wear leveling in particular), and OS-level caching. The same caveat applies to the capsule when `REMOVE_KEY_CAPSULE` is enabled.

## Requirements

- **OpenSSL 3.6 or newer** (currently developed with 4.1.1) — required for ML-KEM support and PEM key handling.
- **libsodium** — authenticated streaming encryption, secure randomness, and memory-clearing utilities.
- **C++20 compiler** — developed and tested with `g++` via MSYS2 (MinGW `ucrt64`).

## Building

First generate your key pair, put the public key in `PUBLIC_KEY_PEM` in `cyberhector/src/config.hpp`, then build. Run `make` in each folder:

```sh
cd cyberhector-keys
make
cd ../cyberhector
make
```

With static OpenSSL 4.x on Windows, `-lbcrypt` must be listed after `-lcrypto` in `LIBS`.

Build flags enable `-O3`, stack protection and a statically linked, stripped executable with no external DLLs. They are not a substitute for the cryptography.

## Important warnings

- **Back up your private key and remember its password.** If either is lost, or the `.ewk` capsule is damaged, encrypted files are unrecoverable. There is no backdoor and no recovery path by design.
- **Seal the capsule when you finish.** While unwrapped, anyone who copies it can decrypt your files.
- **Non-ASCII file names** may not match when typed for single-file decryption on Windows; decrypt all instead.
- **Test the full round trip on nonessential files first.** Encrypt, then decrypt, before trusting this with anything you care about.
- **This is a learning project.** It has not been reviewed by a third party and should not be treated as hardened against a determined, well-resourced attacker. It is built for personal, offline use against your own files.

CyberHector is provided as-is, without guarantees of maintenance, security, or fitness for any particular purpose.