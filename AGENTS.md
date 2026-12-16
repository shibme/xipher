# AGENTS.md

Repository guide for coding agents. For using Xipher (the CLI, library, or web app), read
https://xipher.org/AGENTS.md instead — this file is about changing the code.

## Layout

- `xipher_*.go` — the Go library (`package xipher`, kept for existing Go consumers). `xipher_doc.go` is
  the godoc source of truth.
- `internal/crypto/{asx,ecc,hyb,kyb,xcp}` — the Go implementation of key exchange, hybrid PQ, ML-KEM,
  and the chunked AEAD.
- `rust/` — the Rust workspace. The CLI, XKMS server, WASM, C shared library, and Rust `xipher` crate live here.
  - `rust/crates/xipher/` — core library and published crate (`cargo add xipher`).
  - `rust/crates/xipher-runtime/` — key-reference resolution and shared encrypt/decrypt helpers.
  - `rust/crates/xipher-cli/` — the `xipher` binary and CLI commands.
  - `rust/crates/xipher-kms/` — XKMS server (`src/server.rs` route table, `src/config.rs` schema,
    `src/credential.rs` derivation, `assets/openapi.json`; docs UI embedded from `assets/rapidoc/`).
  - `rust/crates/xipher-wasm/` — WASM entry points and `loader.js`.
  - `rust/crates/xipher-capi/` — C shared-library entry points and `xipher.h`.
- `testdata/compat/vectors.json` — Go-generated compatibility vectors consumed by Go and Rust tests.
- `web/` — the static site (served by Cloudflare Pages). `web/docs/index.html` is the documentation page,
  `web/docs.md` is its Markdown twin. `web/wasm/` contains the built Rust WASM and loader glue.
- `action/` — GitHub Action wrapper (Node).

## Commands

```bash
go test -v ./...                                      # Go library unit tests
go build ./...
go vet ./...
cargo test --manifest-path rust/Cargo.toml --workspace --locked
cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets -- -D warnings
cargo fmt --manifest-path rust/Cargo.toml --all -- --check
sh rust/scripts/build-wasm.sh web/wasm                 # rebuild web/wasm/xipher.{wasm,js} (needs wasm-bindgen + wasm-opt)
node rust/test-wasm.cjs                                # WASM smoke test
sh rust/scripts/gen-capi-header.sh                     # regenerate C header (needs cbindgen)
```

## Invariants — do not break these

1. **Wire-format compatibility.** New releases must decrypt older ciphertext (see the version notes in
   `README.md` and `xipher_doc.go`). Single-chunk ciphertext (under 64 KiB) has a frozen on-the-wire
   representation. Both the Go library and Rust crate implement this format: any wire/format change must
   update both implementations and `testdata/compat/vectors.json`.
2. **Godoc is API truth for Go; rustdoc is API truth for Rust.** Any exported change in `xipher_*.go`
   needs `xipher_doc.go` updated in the same commit (`pkg.go.dev` is linked from the docs and `llms.txt`).
   Any exported change in `rust/crates/xipher` needs matching rustdoc and `docs.rs` metadata.
3. **`web/docs/index.html` is docs truth.** `web/docs.md` is a checked-in Markdown copy; when you change the
   HTML, update `docs.md` in the same change and keep the `<a id="…">` anchors matching the section ids.
4. **No secrets in the site.** `web/` is public and `web/.well-known/xipher` contains only a public key.
5. **CSP stays strict.** `web/index.html` and `web/docs/index.html` use `default-src 'none'`. Inline scripts
   need a CSP hash; prefer external files. The KMS pages use per-request nonces.
6. **XKMS config changes** must update all four places: `rust/crates/xipher-kms/src/config.rs`,
   `rust/crates/xipher-kms/assets/xkms.example.yaml`, the XKMS configuration section in
   `web/docs/index.html`, and (if routes change) `rust/crates/xipher-kms/assets/openapi.json`.
7. **XKMS API docs ship with the server.** `rust/crates/xipher-kms/assets/openapi.json` is the only copy: it
   is embedded (with `rust/crates/xipher-kms/assets/rapidoc/`) and served at `/openapi.json` and `/docs`, so
   the contract always matches the deployed binary. Do not add a copy under `web/`;
   `rust/crates/xipher-kms/src/tests.rs` enforces route parity.

## Site files that agents consume

These are part of the product surface; keep them accurate:

- `web/llms.txt`, `web/docs/llms.txt` — curated indexes; every link must point at `web/docs.md` anchors.
- `web/AGENTS.md` — operator guide served at `/AGENTS.md`.
- `web/docs.md` — canonical documentation URL (Markdown twin of `web/docs/index.html`).
- `web/_redirects`, `web/_headers` — aliases and content types for `.well-known`, Markdown, and indexes.
- `web/robots.txt` — allow-all plus `Content-Signal`.
- `web/skills/xipher/SKILL.md` — installable agent skill.

## Release

Tagging `vX.Y.Z` runs `.github/workflows/release.yaml`. The tag must match the Rust workspace version.
The workflow builds the Rust CLI, WASM, web app, shared libraries, nFPM packages, container images, Helm
chart, and publishes the `xipher` crate. It copies `web/` to `.ignore/web/` and stamps the version into the
HTML; `.github/workflows/pages.yaml` deploys the resulting `xipher-web.zip` to Cloudflare Pages. A change
under `web/` is not live until a release is tagged and Pages redeploys.

Do not commit generated build output (`dist/`, `.ignore/`, `rust/target/`).
