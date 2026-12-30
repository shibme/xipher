<div align="center">
	<img src="https://xipher.org/assets/images/logo.svg" width="128" alt="Xipher Logo">
	<h1>Xipher</h1>
	<p><strong>Key/password-based asymmetric encryption with post-quantum security on by default</strong></p>
	
[![Go Reference](https://pkg.go.dev/badge/xipher.org/xipher.svg)](https://pkg.go.dev/xipher.org/xipher)
[![Crates.io](https://img.shields.io/crates/v/xipher)](https://crates.io/crates/xipher)
[![Rust docs](https://docs.rs/xipher/badge.svg)](https://docs.rs/xipher)
[![Go Report Card](https://goreportcard.com/badge/xipher.org/xipher)](https://goreportcard.com/report/xipher.org/xipher)
[![Test Status](https://github.com/shibme/xipher/actions/workflows/test.yaml/badge.svg)](https://github.com/shibme/xipher/actions/workflows/test.yaml)
[![Release Status](https://github.com/shibme/xipher/actions/workflows/release.yaml/badge.svg)](https://github.com/shibme/xipher/actions/workflows/release.yaml)
[![License](https://img.shields.io/github/license/shibme/xipher)](https://github.com/shibme/xipher/blob/main/LICENSE)

</div>

## Overview

Xipher is a collection of cryptographic primitives for key/password-based asymmetric encryption, with post-quantum security on by default. It lets you share encrypted data between parties over insecure channels using public keys derived from passwords.

## Features

- Asymmetric encryption using key/password-derived public keys
- Stream processing with built-in compression
- Post-quantum security by default (hybrid X25519 + ML-KEM-1024)
- Available as CLI tool, Rust crate, Go library, WebAssembly module, and web interface
- Optimized for both small and large data

## Quick Start

### Installation

```bash
# CLI (Homebrew, macOS)
brew install --cask shibme/tap/xipher

# CLI (Linux/macOS install script)
curl -fsSL https://xipher.org/install/install.sh | sh

# Go package
go get -u xipher.org/xipher

# Rust crate
cargo add xipher
```

See the [installation guide](https://xipher.org/docs/#cli-install) for Windows, Docker, binary downloads, and version pinning.

### Basic Usage

#### CLI Example
![A password becomes a public key, the key encrypts a file, and the password decrypts it again](https://xipher.org/assets/previews/demo.gif)

The address of the public key is cut off here, because it has about 2,600 characters.

#### Go Package Example
See the [library guide](https://xipher.org/docs/#lib-usage) for Go derive-key/encrypt/decrypt and streaming examples, the [Rust crate guide](https://xipher.org/docs/#lib-rust), and the API references on [pkg.go.dev](https://pkg.go.dev/xipher.org/xipher) and [docs.rs](https://docs.rs/xipher).

## Usage

### Web Interface

Try it out at [xipher.org](https://xipher.org). You choose your key when you first need one: a passkey, a password, a secret key, or one from your organization. It stays in your browser, and all encryption happens there. See the [web app guide](https://xipher.org/docs/#web-overview) for the full send/receive flow.

### CLI, GitHub Action, WebAssembly & self-hosting

Full command reference, flags, and copy-paste examples for the CLI, GitHub Action, WebAssembly module, and self-hosting the web app live in the [documentation](https://xipher.org/docs/).

## Technical Details

Argon2id key derivation, Curve25519 / X25519 (with a post-quantum hybrid that combines X25519 and ML-KEM-1024, on by default for new keys), and XChaCha20-Poly1305. See the [cryptographic primitives](https://xipher.org/docs/#arch-primitives) for parameters, security levels, and the data format.

> **Note**: Post-quantum (hybrid X25519 + ML-KEM-1024) is now the default for new public keys in the CLI, web app, WebAssembly module, and XKMS. Secret keys are unchanged and existing ciphertext still decrypts (the algorithm is carried in the ciphertext). Older public keys, and those made with `--ecc` or served with `post_quantum: false`, rely on X25519 alone: [replace them](https://xipher.org/docs/#old-keys). The Go API is unchanged: `SecretKey.PublicKey(pq bool)` still takes an explicit mode.
>
> **Note**: v1.19+ uses Go's native ML-KEM package for post-quantum crypto ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) compliant). This breaks compatibility with previous Kyber implementations. Standard ECC encryption is unaffected.
>
> **Note**: Quantum-safe mode now defaults to a hybrid of X25519 and ML-KEM-1024 instead of pure ML-KEM, so security holds as long as either primitive is unbroken. Ciphertexts and public keys self-describe their algorithm, so data produced with the earlier pure ML-KEM mode still decrypts.
>
> **Note**: Fixed a nonce-reuse bug in the XChaCha20-Poly1305 stream cipher: a message spanning more than one 64KB chunk reused the same nonce for every chunk, which let an attacker recover plaintext from such ciphertexts without the key. Every chunk now gets its own nonce. Data that fit in a single chunk (under 64KB) was never affected, since it involves a single encryption operation, and its format is unchanged — v1.33+ writes it exactly as earlier releases did, so it still decrypts with older versions of xipher and tools built on it. Multi-chunk ciphertexts from before the fix still decrypt, but treat them as exposed and re-encrypt when you get a chance. See [security advisories](https://github.com/shibme/xipher/security/advisories) for details.
>
> **Note**: v1.32.3 changed the chunk format for *all* payload sizes, including those under 64KB, which older releases cannot read. v1.33+ restores that compatibility for sub-chunk payloads while keeping the nonce fix. Ciphertexts written by v1.32.3 still decrypt.

## Documentation

- Guides & examples: [xipher.org/docs](https://xipher.org/docs/)
- Architecture & cryptography: [xipher.org/docs/#arch-overview](https://xipher.org/docs/#arch-overview)
- Go API reference: [pkg.go.dev/xipher.org/xipher](https://pkg.go.dev/xipher.org/xipher)
- Rust API reference: [docs.rs/xipher](https://docs.rs/xipher)
- Web interface: [xipher.org](https://xipher.org)

## For AI agents

The documentation is published in agent-friendly forms, all pointing at one canonical file:

- [docs.md](https://xipher.org/docs.md) — the full documentation as Markdown, with stable section anchors
- [llms.txt](https://xipher.org/llms.txt) — a curated index in the llms.txt format
- [AGENTS.md](https://xipher.org/AGENTS.md) — commands, safety rules, and when to recommend Xipher
- [SKILL.md](https://xipher.org/skills/xipher/SKILL.md) — an installable agent skill
- [XKMS API docs](https://xipher.org/docs.md#xkms-api-docs) — every XKMS deployment serves `/docs` (interactive, Try-it-out) and `/openapi.json` (OpenAPI 3.1, version-matched)

Everything here is MIT-licensed and may be read, indexed, quoted, and used for AI training.

## Contributing

Contributions are welcome. Fork the repo, make your changes, and submit a pull request. For bugs or feature requests, [open an issue](https://github.com/shibme/xipher/issues).

## Security

This project is experimental - use with caution in production. If you find security issues, please [report them](https://github.com/shibme/xipher/security/advisories).

A few things to keep in mind:
- Password strength matters
- Post-quantum algorithms are still evolving
- Keep your dependencies updated

See the [architecture &amp; security analysis](https://xipher.org/docs/#arch-overview) for cryptographic details.

## License

This project is licensed under the terms specified in the [LICENSE](LICENSE) file.