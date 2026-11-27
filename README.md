# guha

Password-based file encryption for the command line: AES-256-GCM, PBKDF2-SHA256, streaming, tamper-evident.

## The name

*Guha* (गुहा) is Sanskrit for a cave, a hidden or secret place.

Somewhere to put things where only you can get them back out.

## Features

- AES-256-GCM authenticated encryption with a key derived by PBKDF2-HMAC-SHA256 (Go's standard `crypto/pbkdf2`), 600,000 iterations by default.
- Fresh random 128-bit salt and nonce prefix for every file, so encrypting the same file twice gives unrelated output.
- Streaming, chunked format (64 KiB chunks by default): constant memory whatever the file size.
- Every chunk is authenticated on its own, with a nonce that encodes its position and whether it is the last one, and with the header as associated data. Bit flips, reordered chunks, truncation (even on a chunk boundary), appended bytes and swapped headers are all detected.
- A key-check value in the header tells a wrong password apart from a damaged file.
- Decryption writes to a temporary file and only renames it into place once the whole file has authenticated: a failed decrypt never leaves partial plaintext behind.
- Versioned header so the format can evolve; `info` shows the parameters without needing the password.
- Password from a hidden prompt (echo disabled via the Windows console API, or `stty` elsewhere), `-pass-file`, the `GUHA_PASSWORD` environment variable, or piped stdin.
- Standard library only.

## Install

```sh
go install github.com/Linuxboii/guha@latest
# or from a clone
git clone https://github.com/Linuxboii/guha && cd guha && go build .
```

Requires Go 1.24 or newer (for `crypto/pbkdf2`).

## Usage

```
guha encrypt [-o OUT] [-iterations N] [-chunk KiB] [-pass-file F] [-force] FILE
guha decrypt [-o OUT] [-pass-file F] [-force] FILE
guha verify  [-pass-file F] FILE
guha info    FILE
```

Interactive:

```
$ guha encrypt backup.tar
Password:
Confirm password:
encrypted backup.tar -> backup.tar.cgh (747ms)

$ guha info backup.tar.cgh
Format      guha v1
Cipher      AES-256-GCM, chunked (STREAM-style nonces)
KDF         PBKDF2-HMAC-SHA256, 600000 iterations
Chunk size  65536 bytes
Salt        2c3dc8de9e9a856451c0ecb111163e04
File size   5001285 bytes
Plaintext   5000000 bytes in 77 chunk(s) (unverified; run verify)

$ guha verify backup.tar.cgh
Password:
OK  backup.tar.cgh: authentic, 5000000 plaintext bytes in 77 chunk(s)

$ guha decrypt backup.tar.cgh
Password:
decrypted backup.tar.cgh -> backup.tar (649ms)
```

A damaged or tampered file, and a wrong password:

```
$ guha decrypt bad.cgh
error: authentication failed: file is corrupted, tampered with, or truncated
$ echo $?
1

$ GUHA_PASSWORD=wrong guha verify backup.tar.cgh
error: wrong password, or the header has been modified
```

Scripted use (keep pass files out of version control and readable only by you):

```sh
guha encrypt -pass-file ~/.secrets/backup.pass -q db.dump
echo "$PASS" | guha decrypt db.dump.cgh -o - | psql restore_db
```

With `-o -` plaintext is streamed to stdout as each chunk authenticates, so a tampered file can emit some verified chunks before failing; check the exit code. Writing to a file (the default) is all-or-nothing.

Defaults: `encrypt` writes `FILE.cgh`; `decrypt` strips `.cgh` (or appends `.dec`). Existing files are never overwritten without `-force`.

### Exit codes

| code | meaning |
|------|---------|
| 0 | success |
| 1 | wrong password or authentication failure |
| 2 | usage error, unreadable input, existing output, etc. |

## File format (v1)

| offset | size | field |
|--------|------|-------|
| 0 | 4 | magic `CRGH` |
| 4 | 1 | format version (1) |
| 5 | 1 | KDF id (1 = PBKDF2-HMAC-SHA256) |
| 6 | 4 | iterations (big-endian) |
| 10 | 4 | plaintext chunk size (big-endian) |
| 14 | 16 | salt |
| 30 | 7 | nonce prefix |
| 37 | 16 | key check: HMAC-SHA256(check key, bytes 0-36), truncated |
| 53 | ... | chunks: AES-GCM ciphertext + 16-byte tag |

PBKDF2 derives 64 bytes: an AES-256 key and a separate HMAC key for the key check. Chunk *i* is sealed with nonce `prefix(7) || uint32(i) || final(1)` and the 53-byte header as additional data. Overhead is 53 bytes plus 16 bytes per chunk. Iteration counts and chunk sizes in headers are range-checked before any work is done.

## Limitations

- The security of the file is the security of the password. Use a long passphrase.
- File names, sizes (to within a chunk) and timestamps are not hidden.
- The prompt hides input on Windows consoles and on systems with `stty`; elsewhere it warns that input will be visible.

## Development

```sh
go vet ./...
go test ./...
```

Tests cover round trips at chunk-boundary sizes, wrong passwords, single-bit tampering across header, bodies and tags, truncation, appended data, chunk reordering, header splicing, an RFC 7914 PBKDF2 test vector, and the CLI's no-partial-output guarantee.

## License

MIT, see [LICENSE](LICENSE).
