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
    `src/credential.rs` derivation, `src/seed.rs` master seed, `assets/openapi.json`; docs UI embedded from
    `assets/rapidoc/`). `src/pages.rs` puts the pages for people together: `assets/page.*` is what all have in common, and
    `home`, `login`, `consent` and `problem` are the pages. `assets/effects.js` and `assets/fonts/` come from the website: change
    `web/src/client/effects.ts` and what it imports, and then run `npm --prefix web run xkms`. A sign-in has to work without them.
  - `rust/crates/xipher-wasm/` — WASM entry points and `loader.js`.
  - `rust/crates/xipher-capi/` — C shared-library entry points and `xipher.h`.
- `testdata/compat/vectors.json` — Go-generated compatibility vectors consumed by Go and Rust tests.
- `testdata/passwords.json` — examples for the rule about weak passwords. It exists twice, in
  `rust/crates/xipher-cli/src/password.rs` and `web/app/password.ts`, and both have to agree.
- `web/` — the static site and the web app (served by Cloudflare Pages), built with Node 24 or later into `web/build/`.
  - `web/content/docs.md` — the documentation: the only source for `/docs/`, `/docs.md`, and the search.
  - `web/src/` — page templates (`pages/`), styles (`styles/`), scripts for all pages (`client/`), and the checks (`check.ts`).
  - `web/app/` — the web app. `xipher.js`, `datastore.js`, `passkey.js`, and `provider.js` are classic scripts that share
    globals (declared in `globals.d.ts`); everything else is TypeScript modules.
  - `web/static/` — files that are copied as they are, including `_headers`, `_redirects`, and `.well-known/`.
  - `web/test/` — tests for old links, the built site, and the app in a real Chrome.
  - `web/wasm/` — the built Rust WASM and loader glue (not in git).
- `action/` — GitHub Action wrapper (Node).
- `scripts/` — what Linux needs to build the files for macOS, and to check them.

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
npm --prefix web ci                                    # once, for everything below
npm --prefix web start                                 # preview on http://localhost:4382/, rebuilds on every change
npm --prefix web run check                             # types
npm --prefix web run build                             # web/build; fails on broken links, missing ids, or inline code
npm --prefix web run xkms                              # gives XKMS the effects and the typeface of the website
npm --prefix web test                                  # needs web/wasm and Chrome for the browser test, else skips it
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
3. **`web/content/docs.md` is docs truth.** The page and the search are built from it. Never remove or rename an
   `<a id="…">` anchor: others link to them (`web/test/site.test.ts` knows all of them). `0.0.0` becomes the version.
   `<!-- widget: … -->` stands for a figure from `web/src/widgets.ts`. It takes the place of the text after it on the page, so the
   text has to say the same. `<!-- also: … -->` below a heading lists other words that lead there in the search.
4. **No secrets in the site.** `web/` is public and `web/static/.well-known/xipher` contains only a public key.
5. **CSP stays strict.** Every page uses `default-src 'none'` without `unsafe-*` (`web/src/layout.ts`), so there are no inline
   scripts and no `style` attributes. The WASM module only runs in a worker. The KMS pages use per-request nonces.
6. **XKMS config changes** must update all four places: `rust/crates/xipher-kms/src/config.rs`,
   `rust/crates/xipher-kms/assets/xkms.example.yaml`, the XKMS configuration section in
   `web/content/docs.md`, and (if routes change) `rust/crates/xipher-kms/assets/openapi.json`.
7. **XKMS API docs ship with the server.** `rust/crates/xipher-kms/assets/openapi.json` is the only copy: it
   is embedded (with `rust/crates/xipher-kms/assets/rapidoc/`) and served at `/openapi.json` and `/docs`, so
   the contract always matches the deployed binary. Do not add a copy under `web/`;
   `rust/crates/xipher-kms/src/tests.rs` enforces route parity.
8. **Links to the app never stop working.** `web/app/address.ts` reads the formats of all versions (`#XPK_…`, `#XCT_…`,
   `?xk=`, `?xt=`, `?xn=`, `?xe=`, `?provider=`, `#xck=`). Released CLIs and people's messages contain them.
9. **The web app never creates a key on its own.** `getXipherSecret()` and `getPublicKey()` do that when there is none, so
   check `hasXipherSession()` or call `ensureKey()` first.
10. **A seed file never changes its meaning.** If XKMS reads one in another way than before, everybody gets other keys.
    `rust/crates/xipher-kms/src/seed.rs` refuses files that older versions have read differently, and `fingerprint()` has
    to stay the same because people put its result into their configuration.

## Site files that agents consume

These are part of the product surface; keep them accurate:

- `web/static/llms.txt`, `web/static/docs/llms.txt` — curated indexes; every link must point at `docs.md` anchors.
- `web/static/AGENTS.md` — operator guide served at `/AGENTS.md`.
- `web/content/docs.md` — served at the canonical documentation URL `/docs.md`.
- `web/static/index.md` — Markdown twin of the start page.
- `web/static/_redirects`, `web/static/_headers` — aliases and content types for `.well-known`, Markdown, and indexes.
- `web/static/robots.txt` — allow-all plus `Content-Signal`.
- `web/static/skills/xipher/SKILL.md` — installable agent skill.

## Release

Tagging `vX.Y.Z` runs `.github/workflows/release.yaml`. The tag must match the Rust workspace version.
The workflow builds the Rust CLI, WASM, web app, shared libraries, nFPM packages, container images, Helm
chart, and publishes the `xipher` crate. `XIPHER_VERSION` puts the version into the web app;
`.github/workflows/pages.yaml` deploys the resulting `xipher-web.zip` to Cloudflare Pages. A change
under `web/` is not live until a release is tagged and Pages redeploys.

The release on GitHub is a draft until all its files are there. If GitHub cancels a job, start only this job again with
`gh run rerun --job <job-id>`, and the ones that depend on it follow. Never do that for a version that isn't the newest one:
it would put the old version into Homebrew, the `latest` images, and the major tag.

Do not commit generated build output (`dist/`, `web/build/`, `web/wasm/`, `rust/target/`).

### macOS files

GitHub often has no Mac runner available, so nothing that a push, a pull request, or a tag starts may use one. The files for
macOS are built on Linux: `scripts/setup-macos-cross.sh` sets up the system's clang, the LLD that ships with Rust, and a
pinned SDK from Apple. Linux cannot start the result, so `scripts/verify-macho.py` reads the files. It fails if parts of a file
are cut off or in the wrong place, or if one of these is wrong: the architecture, the oldest supported macOS, the libraries it
needs, the signature, or the install name and the exports of the C library.

The job "macOS Build" in `.github/workflows/test.yaml` does the same on every push, so a problem shows up before there is a
tag. It keeps its files for a week. To start them on a Mac (`xipher_darwin_amd64.zip` needs an Intel Mac or Rosetta):

```bash
gh run download <run-id> -n macos-arm64 -D /tmp/macos
unzip -o /tmp/macos/xipher_darwin_arm64.zip -d /tmp/macos
/tmp/macos/xipher --version
```

To test the Action and the released versions on GitHub's own Macs, start the tests by hand:

```bash
gh workflow run test.yaml
```
