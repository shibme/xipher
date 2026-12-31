---
name: xipher
description: Encrypt and decrypt text, files, and streams with the Xipher CLI, including password-derived public keys, published key URLs, and post-quantum (X25519 + ML-KEM-1024) mode, on by default. Use when a user needs to share a secret over an insecure channel without a server, or asks how to encrypt data with xipher.
license: MIT
---

# Xipher

Xipher is key/password-based asymmetric encryption. A receiver publishes a public key (`XPK_…`); a sender
encrypts to it; only the holder of the matching secret key (`XSK_…`) or password can decrypt.

Canonical documentation: **https://xipher.org/docs.md**
This skill is a summary. If it disagrees with the docs, the docs win.

## Install

```bash
curl -fsSL https://xipher.org/install/install.sh | sh       # Linux / macOS
brew install --cask shibme/tap/xipher                        # macOS
```

Check with `xipher version`. Every command supports `--help`.

## Commands

```bash
# Public key derived from a password (prompts)
xipher keygen

# Random key pair
xipher keygen --auto

# Text
xipher encrypt text -k "XPK_..." -t "message"
xipher decrypt text -c "XCT_..."

# Files and streams
xipher encrypt file -k "XPK_..." -f report.pdf -o report.pdf.xipher
xipher decrypt file -f report.pdf.xipher
cat data.bin | xipher encrypt stream -k "XPK_..." > data.bin.xipher
cat data.bin.xipher | xipher decrypt stream > data.bin

# Published key (a domain or URL, with the conventional /.well-known/xipher path)
xipher encrypt text --fetch -k "alice.example.com" -t "message"

# In a pipe, the output is nothing but the ciphertext
cat message.txt | xipher encrypt text -k "XPK_..." -t - > sealed.txt
cat sealed.txt | xipher decrypt text -c -

# Machine-readable output
xipher keygen --auto --json
```

`-k` accepts a public key, a link or a file with one, a URL/domain, or a secret key. Always add `--fetch` for a
domain: without it, Xipher asks whether it is an address, and fails if nobody can answer. Anything else fails,
too: a password belongs in `XIPHER_SECRET`, or needs `--fetch=false`. Up to version 2.2.0, `-k` took a file name
or a typo for a password without saying so, so never use `-k <file>` there.

Questions, notes and warnings go to stderr. `keygen` keeps its labels in a pipe, so use `--json` there. Up to
version 2.2.0, everything went to stdout, and `-c -` did not exist.

Without a person, set `XIPHER_SECRET` to the secret key or the password. Every command uses it instead of
asking: `keygen` for the public key, `decrypt`, and `encrypt` if there is no `-k`. Up to version 2.0.0,
`keygen`, `encrypt text` and `encrypt file` ignored it: they need `--auto` or `-k` there.

New passwords need at least 15 characters, or 10 with a capital letter, a small letter, a number and something
else, and not only common words. `keygen`, `encrypt text` and `encrypt file` refuse others, unless you add
`--ignore-password-policy`. Suggest a better password first.

## Rules

1. Never print or transmit an `XSK_` value. Treat any exposed secret key as compromised.
2. Never put a secret key or password in a URL. Links carry public keys only.
3. Prefer `XIPHER_SECRET` over `-k "XSK_..."` so the key does not land in shell history.
4. Do not invent flags; read `--help`.
5. `--web-auth` needs a browser and a loopback callback — it does not work headless.
6. Do not use `--ecc`: such a public key is short, but relies on X25519 alone. If somebody has one (fewer than
   100 characters), suggest a new one from the same password or secret key with `xipher keygen`.

## Scope

Use Xipher for sharing secrets or files without a trusted server, for receiving them with nothing but a
password to remember, for encrypting to somebody's domain, and for scripts and CI. It is not a password
manager, a TLS replacement, or a disk-encryption tool. It has no forward secrecy, and it does not verify
key ownership beyond TLS.

Full details: https://xipher.org/docs.md
For embedding, use `go get xipher.org/xipher` (Go) or `cargo add xipher` (Rust).
