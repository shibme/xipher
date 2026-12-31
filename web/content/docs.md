<!-- Canonical: https://xipher.org/docs.md · The same content as a page: https://xipher.org/docs/ -->

# Xipher

Xipher encrypts text and files for somebody else, or for yourself, with nothing but a key or a password. It runs in your browser, in your terminal and in your own programs, and there is no server that has to be trusted.

| What do you want to do? | Start here |
| --- | --- |
| Send or receive a secret right now | [Quick start](#quickstart) |
| Encrypt files and pipelines in a terminal | [Command line](#cli) |
| Let people write to me at my own domain | [Key references](#keyref-overview) |
| Give everybody in a company a key | [Xipher KMS](#xkms-overview) |
| Encrypt inside my own program | [Libraries](#libraries) |
| Check how the encryption works | [Architecture](#arch-overview) |

<a id="introduction"></a>

## Introduction

Two people want to exchange something confidential, and all they have is a chat, a mail or a ticket that others can read. The **receiver** shares a public key. The **sender** encrypts with it. From then on, only the receiver can read it, with the matching secret key or the password that the public key was made from.

Xipher comes in several forms. They all speak the same format, so what one of them encrypts, every other one can decrypt:

- **Web app**: [xipher.org](https://xipher.org), with nothing to install. Everything happens inside your browser.
- **Command line**: one program for Linux, macOS and Windows.
- **Go package** and **Rust crate**: for your own programs.
- **WebAssembly module**: for your own websites.
- **C library**: for every language that can call C.
- **GitHub Action**: for your pipelines.

<a id="concepts"></a>

### Keys and ciphertext

<!-- also: terms, glossary, secret key, private key, XSK, XPK, XCT -->

Everything that Xipher hands you is a piece of text, and its first letters say what it is:

| It starts with | It is | What to do with it |
| --- | --- | --- |
| `XSK_` | A secret key | Keep it to yourself. It decrypts everything that was encrypted for you. |
| `XPK_` | A public key | Give it to anybody. Others encrypt with it. |
| `XCT_` | Ciphertext | Send it any way you like. Without the key, it is only noise. |

There are two ways to get a secret key:

- **From a password.** Argon2id turns the password into a key. There is nothing to store, and the password works on every device. Its public key looks different each time that you create one, because it contains a random salt. The password opens what was encrypted for any of them.
- **From chance.** Xipher takes 64 random bytes and gives you an `XSK_…` key. Nobody can guess it, but if you lose it, nobody can bring it back either.

> [!NOTE]
> **Post-quantum encryption is on by default.** Public keys combine X25519 with ML-KEM-1024, so what somebody records today stays safe from the quantum computers of tomorrow. The price is a longer public key. If yours has fewer than 100 characters, it is an old one without this protection, and you should [replace it](#old-keys).

<a id="symmetric"></a>

### For others, or for yourself

What you encrypt with decides who can read it:

- With a **public key** (`XPK_…`), you encrypt for somebody else. You can't decrypt it again yourself. This is called asymmetric encryption.
- With a **secret key** (`XSK_…`) or a **password**, you encrypt for yourself: the same key decrypts it. This is called symmetric encryption, and it is faster.

Only ever give away the public key. Nobody needs your secret key or your password to send you something.

<a id="quickstart"></a>

## Quick start

<!-- also: getting started, tutorial, example -->

<!-- tabs -->

**In the browser**

1. Open [xipher.org](https://xipher.org/) and choose a key: a passkey, a password or a random secret key.
2. Copy your link and send it to the person who has something for you.
3. They open it, write their message or pick a file, and press **Encrypt**.
4. They send you the result, by mail, by chat or any other way.
5. You paste it below **Encrypt or decrypt** and press **Decrypt**.

**In the terminal**

```bash
# Encrypt a message with a password. Xipher asks for it.
xipher encrypt text -t "Secret message"

# Decrypt it again with the same password
xipher decrypt text -c "XCT_..."
```

<!-- /tabs -->

<a id="web-overview"></a>

## Web app

<!-- also: browser, website, PWA -->

The app at [xipher.org](https://xipher.org) does all of its work on your device, with the same code as the command line, compiled to WebAssembly. Your text, your files and your secret key never leave the browser.

> [!TIP]
> It works without a network, too. Open it once, and after that you can encrypt and decrypt offline. Most browsers can also install it as an app of its own.

<a id="web-receive"></a>

### Receive a secret

<!-- also: share a link -->

Below **Receive** you find your link. It contains your public key and, if you have set one, your name. Whoever opens it can encrypt something that only you can read.

1. Copy the link, or share it from your phone.
2. When you get something back, open it if it is a link. If it is a text that starts with `XCT_`, paste it below **Encrypt or decrypt** and press **Decrypt**.

Such a link is long, and some programs on Windows can't open links of more than 2,081 characters. If nothing happens, copy the link into the address bar of your browser.

The first time, the app asks which key you want to use. See [keys and passwords](#web-keys).

<a id="web-send"></a>

### Send a secret

When you open the link of somebody else, the app shows who you are writing to. You don't need a key of your own. Instead of opening the link, you can also paste it below **Encrypt or decrypt** and press **Write to …**. That works with a public key (`XPK_…`), too.

1. Write your message, or pick a file.
2. Press **Encrypt**.
3. Copy the result and send it back.

The result is a link that decrypts itself when the receiver opens it. Only a very long message, with more than about 40 KB after it was compressed, becomes a text that starts with `XCT_`.

> [!WARNING]
> The name comes from the link, and whoever made the link could write anything there. If you are not sure who sent it to you, ask them in another way.

<a id="web-keys"></a>

### Keys and passwords

<!-- also: passphrase, import a key -->

The app never creates a key behind your back. When something needs one, it asks you to choose:

- **Passkey**: your device creates the key each time, after your fingerprint, your face or your PIN. Nothing is stored. See [passkeys](#web-passkeys).
- **Password**: the same one works in every browser and on the command line, so there is nothing to carry around.
- **Secret key**: paste an `XSK_…` key that you already have, or let the app create a random one.
- **Credential provider**: your organization gives you a key after you sign in. See [credential providers](#provider-overview).

A password or a secret key stays in this browser for a while, so that you don't have to type it again. You decide for how long: one day unless you change it, and never more than seven. Each visit starts the time again. Later on you can make it shorter. To make it longer, set the key again.

> [!WARNING]
> The browser does not keep the key as plain text, but whoever can use your browser can also use your key. On a computer that you share, choose a passkey or a short time.

With a new key, you also get a new link. What was encrypted for the old one can only be decrypted with the old one.

<a id="web-passwords"></a>

#### How strong is strong enough

<!-- also: policy, weak, strength, length -->

Whoever has your public key can try to guess your password, as often as they want. So the app and the command line have the same rule for a new one:

- At least 15 characters, for example four or five words that have nothing to do with each other. With a capital letter, a small letter, a number and something else in it, 10 are enough. Every character counts, also a space.
- At least 5 different characters, and not only numbers and signs.
- Not only common words or rows of the keyboard. Numbers and signs around them or in place of letters don't help, so `P@ssw0rd2026!` is a bad password.

The app warns you about any other password. If you have used it before, take it anyway, because you need it for the messages that you already have. The command line refuses it, unless you add `--ignore-password-policy`. Nothing ever stops you from decrypting with it.

<a id="web-passkeys"></a>

### Passkeys

<!-- also: fingerprint, biometrics, FIDO2, WebAuthn, YubiKey, security key -->

With a passkey, Touch ID, Face ID, Windows Hello or your password manager takes the place of a typed password. The passkey calculates a secret value of 32 bytes that never changes (the PRF extension of WebAuthn), and Xipher expands it to its 64-byte seed with HKDF-SHA-256. The same passkey always leads to the same key.

Choose **Passkey** and create a new one, or use one that you already have. From then on, the app always asks for this one, and **Take another one** leads to all the others.

On a Mac without Touch ID, Safari's list of passkeys may not react when you choose one. This is a bug in macOS. Chrome has its own list, and there it works.

<a id="stay-unlocked"></a>

#### Nothing is stored

<!-- also: lock, log out, localStorage -->

The key from a passkey is never written to the browser's storage. It only exists in memory, in the tab that you have open. After you close or reload the tab, the app asks for the passkey again as soon as it needs the key.

> [!NOTE]
> Passkeys need Chrome 108, Safari 17 or Firefox 119, or later, and an authenticator that supports the PRF extension. A passkey belongs to the website that created it, so your own copy of the web app has its own passkeys.

<a id="post-quantum"></a>

### Post-quantum encryption

<!-- also: PQC, Kyber, quantum computer, quantum-safe -->

Below your link is a switch for post-quantum encryption, and it is on by default. Then two methods protect everything that is encrypted for you: X25519, which the web has used for many years, and ML-KEM-1024 (FIPS 203), which also withstands quantum computers. Somebody would have to break both.

That matters today already, because messages can be recorded now and decrypted as soon as somebody finds a way.

You can turn it off and on at any time. Your secret key or password stays the same, only the link changes. The price is size: a post-quantum public key has about 1.6 KB instead of a few dozen bytes, and so everything that is encrypted for you gets about 1.6 KB longer.

<a id="old-keys"></a>

#### Replace old public keys

<!-- also: NSA, ECC, Curve25519, broken, outdated -->

Before version 1.33, most public keys only used X25519. New ones still do with `--ecc`, or if somebody turns the switch off. You recognize all of them by their length: they have fewer than 100 characters, and post-quantum ones more than 2,500.

Don't rely on X25519 alone any more. In December 2026, the NSA [called for](https://therecord.media/cisa-oncd-nsa-cryptography-warnings-quantum-resistance-guidance) an immediate move to post-quantum methods. It doesn't say that X25519 is broken, and nobody has published an attack. But cryptographers [suspect](https://words.filippo.io/nsa-advisory/) that curves of this size are weaker than everybody thought, and from March 2027, Chrome [no longer trusts](https://blog.google/security/keeping-https-connections-safe-in-chrome/) certificate authorities that use one.

1. Create a new public key with the same password or secret key. In the web app, that is your link with the switch turned on. On the command line, it is `xipher keygen`.
2. Give it to everybody who has the old one. The old one still works, so ask them to delete it.
3. Encrypt again whatever you still have for the old one and want to keep secret. That can't help with copies that somebody else has already.

What you encrypt for yourself, with your password or your secret key, has never used X25519. You can leave it as it is.

<a id="web-files"></a>

### Files

<!-- also: attachment, large file, StreamSaver -->

Drop a file anywhere on the page, or press **Pick a file**. The app reads and encrypts it piece by piece, so it can be larger than the memory of your device. Only Safari saves a file as a whole, so there the result has to fit into memory.

- Encrypted files end with `.xipher`.
- To decrypt one, drop it on the page as well and press **Decrypt**.
- If your browser can ask where to save the result, it does. If you close that dialog, or if there is none, the file goes to your downloads.

<a id="cli"></a>

## Command line

<!-- also: CLI, terminal, console, shell -->

Every command explains itself with `--help`.

<a id="cli-install"></a>

### Installation

<!-- also: update, upgrade, uninstall, remove, Mac, Ubuntu, Debian, winget, container, Podman -->

<!-- tabs -->

**Linux and macOS**

```bash
# The latest version
curl -fsSL https://xipher.org/install/install.sh | sh

# A specific version
curl -fsSL https://xipher.org/install/install.sh | sh -s v0.0.0
```

**Homebrew**

```bash
brew install --cask shibme/tap/xipher
```

**Windows**

```powershell
# The latest version
irm https://xipher.org/install/install.ps1 | iex

# A specific version
$v="0.0.0"; irm https://xipher.org/install/install.ps1 | iex
```

**Linux packages**

```bash
# Debian, Ubuntu and others with APT
curl -fsSLO https://github.com/shibme/xipher/releases/download/v0.0.0/xipher_0.0.0_linux_amd64.deb
sudo apt install ./xipher_0.0.0_linux_amd64.deb

# Fedora, RHEL and others with DNF
sudo dnf install https://github.com/shibme/xipher/releases/download/v0.0.0/xipher_0.0.0_linux_amd64.rpm

# Alpine, as root
wget https://github.com/shibme/xipher/releases/download/v0.0.0/xipher_0.0.0_linux_amd64.apk
apk add --allow-untrusted ./xipher_0.0.0_linux_amd64.apk
```

For ARM processors, write `arm64` or `armv7` instead of `amd64`. The packages have no signature, but you can [check them](#cli-download).

**Docker**

```bash
docker run --rm -v $PWD:/data -it shibme/xipher help
```

<!-- /tabs -->

The install scripts compare what they download with the checksums of the release. Then they put the program into `.xipher/bin` in your home folder. On Windows, they also add this folder to your `Path`.

To update Xipher later, run the script again. To remove it, delete the folder `.xipher`.

<a id="cli-download"></a>

#### Download it yourself

<!-- also: binary, archive, Raspberry Pi, SHA-256 -->

Each archive contains the program, and completions for Bash, Zsh and Fish:

| System | Intel and AMD | ARM |
| --- | --- | --- |
| macOS | [`xipher_darwin_amd64.zip`](https://github.com/shibme/xipher/releases/download/v0.0.0/xipher_darwin_amd64.zip) | [`xipher_darwin_arm64.zip`](https://github.com/shibme/xipher/releases/download/v0.0.0/xipher_darwin_arm64.zip) |
| Linux | [`xipher_linux_amd64.zip`](https://github.com/shibme/xipher/releases/download/v0.0.0/xipher_linux_amd64.zip) | [`xipher_linux_arm64.zip`](https://github.com/shibme/xipher/releases/download/v0.0.0/xipher_linux_arm64.zip), or [`xipher_linux_arm.zip`](https://github.com/shibme/xipher/releases/download/v0.0.0/xipher_linux_arm.zip) for 32 bits (ARMv7) |
| Windows | [`xipher_windows_amd64.zip`](https://github.com/shibme/xipher/releases/download/v0.0.0/xipher_windows_amd64.zip) | [`xipher_windows_arm64.zip`](https://github.com/shibme/xipher/releases/download/v0.0.0/xipher_windows_arm64.zip) |

The file [`xipher_checksums.txt`](https://github.com/shibme/xipher/releases/download/v0.0.0/xipher_checksums.txt) has the SHA-256 checksum of everything in the release. This command says `OK` if yours is right. On macOS, write `shasum -a 256` instead of `sha256sum`:

```bash
grep xipher_linux_amd64.zip xipher_checksums.txt | sha256sum -c
```

All the other versions are on the page with the [releases](https://github.com/shibme/xipher/releases).

<a id="cli-keygen"></a>

### Create keys

<!-- also: keygen, generate, key pair -->

```bash
# The public key for a password. Xipher asks for it.
xipher keygen

# A random secret key, together with its public key
xipher keygen --auto

# Write the public key to a file
xipher keygen --public-key-file mykey.xpk
```

| Option | Short | What it does |
| --- | --- | --- |
| `--auto` | `-a` | Creates a random secret key |
| `--quantum-safe` | `-q` | Uses X25519 together with ML-KEM-1024 (the default) |
| `--ecc` | `-e` | Uses only X25519. The public key is short, but [you shouldn't rely on it](#old-keys). |
| `--public-key-file` | `-p` | Writes the public key to this file. Its name gets `.xpk` at its end. |
| `--ignore-password-policy` | | Accepts weak passwords |

A new password has to be [good enough](#web-passwords), unless you add `--ignore-password-policy`.

If the variable [`XIPHER_SECRET`](#cli-env) contains a secret key or a password, `keygen` doesn't ask. It creates the public key for that one, and says so.

<a id="cli-encrypt"></a>

### Encrypt

```bash
# Text for yourself. Xipher asks for your key or your password.
xipher encrypt text -t "Secret message"

# Text for somebody else, with their public key
xipher encrypt text -k "XPK_..." -t "Secret message"

# The same with a file that contains their public key
xipher encrypt text -k alice.xpk -t "Secret message"

# Text from another program
echo "piped secret" | xipher encrypt text -t -

# Straight to the clipboard, here on a Mac
xipher encrypt text -k "XPK_..." -t "Secret message" | pbcopy

# A file. Without -o, the name gets .xipher at its end.
xipher encrypt file -k "XPK_..." -f report.pdf -o report.pdf.xipher

# A stream, from one program to the next
cat backup.tar | xipher encrypt stream -k "XPK_..." > backup.tar.xipher
```

| Option | Short | What it does |
| --- | --- | --- |
| `--key` | `-k` | [Whose key it is](#cli-key): a public key, a link or a file with one, the [address of one](#keyref-overview), or a secret key. Without it, Xipher uses the variable [`XIPHER_SECRET`](#cli-env), or asks. |
| `--text` | `-t` | The text to encrypt, or `-` for the standard input (`text` only) |
| `--file` | `-f` | The file to encrypt (`file` only) |
| `--out` | `-o` | The file to write (`file` only) |
| `--overwrite` | | Replaces the output file if there is one (`file` only) |
| `--fetch` | | Takes `--key` as an [address](#keyref-overview) and loads the public key without asking. With `--fetch=false`, it is a key or a password, and Xipher doesn't look for anything else. |
| `--compress` | | Compresses before it encrypts (`file` and `stream`; text is always compressed) |
| `--xiphertext` | | Writes `XCT_…` text instead of bytes (`file` and `stream`) |
| `--web-auth` | `-w` | Gets your own key [from the browser](#cli-webauth) |
| `--ignore-password-policy` | | Accepts weak passwords |

<a id="cli-key"></a>

#### What --key can be

<!-- also: recipient, xpk file -->

Xipher takes the first of these that fits:

1. **A key**, public or secret, or a link that contains a public key.
2. **An address** that starts with `https://`. Xipher [loads the public key](#keyref-overview) from there.
3. **A file** with a public key, for example from `keygen --public-key-file`. It can contain the same as [an address](#keyref-format). Xipher says which file it has used. If the name looks like a domain and doesn't end with `.xpk`, write `./` in front of it.
4. **A domain** such as `alice.example.com`. Xipher asks first, unless you add `--fetch`.

Everything else is an error, and so is a key that isn't complete. Otherwise, a file that doesn't exist would become a password that anybody can guess. If you really mean a password, put it into the variable [`XIPHER_SECRET`](#cli-env), or add `--fetch=false`.

<a id="cli-decrypt"></a>

### Decrypt

Xipher asks for the secret key or the password, unless the variable [`XIPHER_SECRET`](#cli-env) contains it.

```bash
# Text
xipher decrypt text -c "XCT_..."

# Text from the clipboard, here on a Mac
pbpaste | xipher decrypt text -c -

# A file. The result loses the .xipher at its end.
xipher decrypt file -f report.pdf.xipher

# A file with another name
xipher decrypt file -f report.pdf.xipher -o report.pdf

# A stream. This one needs XIPHER_SECRET or --web-auth.
cat backup.tar.xipher | xipher decrypt stream > backup.tar
```

| Option | Short | What it does |
| --- | --- | --- |
| `--ciphertext` | `-c` | The ciphertext, a link that contains it, or `-` for the standard input. Line breaks in it don't matter. (`text` only) |
| `--file` | `-f` | The file to decrypt (`file` only) |
| `--out` | `-o` | The file to write. You need it if the input doesn't end with `.xipher`. (`file` only) |
| `--overwrite` | | Replaces the output file if there is one (`file` only) |
| `--web-auth` | `-w` | Gets your key [from the browser](#cli-webauth) |

<a id="cli-webauth"></a>

### Use the key from your browser

<!-- also: web-auth, sign in -->

If your key lives in the browser, as a passkey for example, the command line can get it from there. You don't have to type or paste anything. Add `--web-auth`, or `-w`:

```bash
# Encrypt for yourself with the key from the browser
xipher encrypt text --web-auth -t "Secret message"

# Decrypt with the key from the browser
xipher decrypt text --web-auth -c "XCT_..."

# Use your own copy of the web app
xipher decrypt text --web-auth --xipher-url "https://xipher.example.com" -c "XCT_..."
```

1. The command creates a pair of keys for this one exchange, and a random code. It waits for an answer on your own computer.
2. It opens the web app and shows the code in the terminal.
3. You compare the code and press **Approve**. The browser encrypts your key for this one exchange and hands it over.
4. The command checks the code, decrypts your key and does its work.

| Option | What it does |
| --- | --- |
| `--web-auth`, `-w` | Asks the browser instead of asking for a key or a password |
| `--xipher-url` | The address of the web app (`https://xipher.org` unless you change it) |

> [!NOTE]
> The command only listens on your own computer (`127.0.0.1`), and it gives up after three minutes. Your secret key is never written to a disk. `--web-auth` always gets your own key, so it can't be combined with `--key` or `--fetch`.

<a id="cli-env"></a>

### Scripts and JSON

<!-- also: CI, CD, pipeline, cron, automation, stdin, environment variables -->

Scripts and pipelines can't answer questions. So put the secret key or the password into the variable `XIPHER_SECRET`, and Xipher takes it from there:

| Command | What it does with `XIPHER_SECRET` |
| --- | --- |
| `keygen` | Creates the public key for it |
| `encrypt text`, `encrypt file` and `encrypt stream` | Encrypts with it, if there is no `--key` |
| `decrypt text`, `decrypt file` and `decrypt stream` | Decrypts with it |

```bash
export XIPHER_SECRET="XSK_..."   # or a password

# The public key that others need to encrypt for you
xipher keygen --public-key-file mykey.xpk

# What they have encrypted for you
xipher decrypt file -f report.pdf.xipher

# A backup that only you can open
tar -cz documents | xipher encrypt stream > documents.tar.gz.xipher

# Something for somebody else, with their public key
xipher encrypt file -k "XPK_..." -f config.env

# Results, and also errors, as JSON
xipher keygen --auto --json

# Completion for your shell: bash, zsh, fish, powershell or elvish
source <(xipher completion zsh)

xipher version
```

- **What you say in the command counts more** than the variable: `--key`, `--fetch`, `--web-auth`, and `--auto` for `keygen`.
- **You can see where a key came from.** If they use the variable, `keygen`, `encrypt text` and `encrypt file` say so. With `--json`, `keygen` answers with `"derivedFrom": "XIPHER_SECRET"`.
- **[Weak passwords](#web-passwords)** are refused by these three, the same as if you type one. `--ignore-password-policy` accepts them. `encrypt stream` always does, so that no backup stops because of it.
- **Only results go to the standard output.** Questions, notes and warnings go to the standard error, so they never end up in a pipe or a file. There, `encrypt text` writes nothing but the `XCT_…` text. `keygen` keeps its labels, because it can have more than one result.
- `--json`, or `-j`, works with every command. If something goes wrong, the exit code is `1`.

> [!WARNING]
> **Don't put secrets into the options of a command.** While it runs, others on the same computer can see them, and your shell remembers them. A public key in `--key` is fine. A secret key or a password belongs in `XIPHER_SECRET`. Confidential text can come from the standard input, with `-t -`.

<a id="keyref-overview"></a>

## Key references

<!-- also: DNS, domain, URL -->

A public key is long and nobody can remember it. So wherever Xipher wants a public key, you can also give it an **HTTPS address** that serves the key. Then your domain is all that others need to know:

```bash
# The full address of a public key
xipher encrypt text -k "https://alice.example.com/.well-known/xipher" -t "Secret message"

# Only the domain. --fetch says that this is an address and not a password.
xipher encrypt text --fetch -k "alice.example.com" -t "Secret message"

# Without --fetch, Xipher asks first. So a password never gets sent anywhere by accident.
xipher encrypt text -k "alice.example.com" -t "Secret message"
# > 'alice.example.com' looks like a domain. Fetch the public key from it? [y/N]:
```

- In a **script**, nobody can answer that question. There, a domain without `--fetch` is an error. If it really is a password, say so with `--fetch=false`. [What `--key` can be](#cli-key) lists everything else.
- For a **domain** such as `alice.example.com`, Xipher looks at the [well-known path](#keyref-format) of that domain.
- For an **address with a path** such as `example.com/alice`, it first looks exactly there, and then at the well-known path below it: `example.com/alice/.well-known/xipher`.
- Only `https://` is allowed. The one exception is your own computer (`localhost`, `127.0.0.1` and `::1`), for development.
- In the **web app**, a link such as `https://xipher.org/?xk=alice.example.com` does the same. Links can only carry public keys. The app never reads a secret key or a password from an address.

> [!WARNING]
> An address proves who runs the server, not who owns the key. Whoever controls the server or its DNS decides which key you get.

<a id="keyref-format"></a>

### What the address has to serve

Either JSON, which can also name the owner of the key:

```json
{
  "name": "Alice",
  "publicKey": "XPK_..."
}
```

Or plain text with nothing but the key:

```text
XPK_...
```

| Field | Required | What it is |
| --- | --- | --- |
| `publicKey` | Yes | A public key that starts with `XPK_` |
| `name` | No | A name for the sender to see, with at most 64 characters |

The answer has to come over HTTPS within 10 seconds, with the status `200 OK` and at most 8 KiB. Up to 5 redirects are fine. For a whole domain, this is the well-known path:

```text
https://your-domain/.well-known/xipher
```

<a id="keyref-hosting"></a>

### Publish your key

<!-- also: host a key, own domain, well-known, CORS -->

Put the file at `/.well-known/xipher` on any host for static files, such as GitHub Pages, Cloudflare Pages, S3 or your own server. For several people on one domain, use `/<name>/.well-known/xipher` and share `example.com/<name>`.

> [!WARNING]
> **The web app needs a CORS header.** Without it, browsers don't let the app read the file, and the sender sees that your address could not be reached. Send these headers with the file:

```text
Access-Control-Allow-Origin: *
Content-Type: application/json
```

The command line and the libraries don't need the header.

<a id="provider-overview"></a>

## Credential providers

<!-- also: SSO, single sign-on, identity provider, OAuth, enterprise, company -->

A credential provider signs people in and gives them their Xipher key. That way an organization can hand every member a key that is the same on all of their devices. [Xipher KMS](#xkms-overview) is a provider that you can run yourself, and this part describes how to build one of your own.

> [!WARNING]
> **A provider knows the keys that it hands out.** It can read everything that is encrypted for its members. That is a decision to make on purpose, so it never happens by itself: the flow only starts when somebody chooses a provider or opens the app with `?provider=`. The app asks before it leaves for a provider, unless somebody has told it to remember this one or it is on the same origin as the app. It asks again before the new key replaces one from somewhere else.

<a id="provider-flow"></a>

### The exchange

<!-- also: redirect, handshake -->

It works like signing in with OAuth, but at the end there is a key instead of a token. The browser creates a pair of keys for this one exchange, so only this browser can open the answer, even if somebody else sees the address.

<!-- widget: exchange -->

1. **Start.** The app opens with `https://xipher.org/?provider=<your-provider-url>` and asks for confirmation. It creates the one-time keys and a random `state`, keeps the secret half in this tab, and goes to your provider with three parameters.
2. **Sign in and seal.** Your provider signs the person in, checks that the callback is allowed, and encrypts their secret key with the one-time public key.
3. **Return.** Your provider sends the browser back to the callback. The sealed key and the `state` are in the fragment of the address.
4. **Install.** The app checks the `state`, which works once and for 15 minutes, and decrypts the key. If it would replace another key, the app asks first.

```text
Browser (xipher app)                         Credential provider
  |                                                   |
  |  create one-time keys and state                   |
  |  redirect: ?xpk=…&state=…&xcb=…                   |
  |-------------------------------------------------->|
  |                                          sign the person in
  |                                          check the callback
  |                                          encrypt their key with xpk
  |  redirect back: #xck=…&state=…                    |
  |<--------------------------------------------------|
  |  check state, decrypt with the one-time key       |
  |  ask if needed, then use the key                  |
  v                                                   v
```

<a id="provider-open"></a>

### Open the app

Send people to the app with your address in `provider`:

```text
https://xipher.org/?provider=https%3A%2F%2Fyour-provider.example%2Fissue
```

| Parameter | Required | What it is |
| --- | --- | --- |
| `provider` | Yes | The address of your provider. A bare host such as `auth.example.com` becomes an HTTPS address. Only `https://` is allowed, except on your own computer. |
| `xecc` | No | With `xecc=1`, the app sends the short X25519 key right away. Use this if your server doesn't accept addresses of about 4 KB. |

<a id="provider-request"></a>

### What your provider gets

The app adds these parameters to your address and leaves the ones that are already there alone:

| Parameter | What it is |
| --- | --- |
| `xpk` | The public key (`XPK_…`) for this one exchange. Encrypt the secret key of the person with it. |
| `state` | A code for this one exchange. Send it back unchanged. |
| `xcb` | The address to send the browser back to. **Compare it with your list of allowed addresses** before you do anything else. |

```text
https://your-provider.example/issue
    ?xpk=XPK_...
    &state=Yk9f...Q
    &xcb=https%3A%2F%2Fxipher.org%2F
```

`xpk` is usually the post-quantum key. If that makes the address too long, the app takes the short X25519 key instead. You don't have to tell them apart: just encrypt with the key that you get.

<a id="provider-seal"></a>

### Seal the key

Sealing is ordinary encryption with a public key, and the result is ordinary `XCT_…` ciphertext. What you encrypt is a small JSON document:

```json
{
  "key": "XSK_...",
  "name": "Alice Example",
  "id": "alice@acme.com",
  "type": "user",
  "timeout": 604800
}
```

| Field | Required | What it is |
| --- | --- | --- |
| `key` | This or `seed` | The secret key (`XSK_…`) of the person |
| `seed` | This or `key` | The 64 bytes that the key is made from, as Base64. If both are there, `key` counts. |
| `name` | No | A name to show, with at most 64 characters |
| `id` | No | Whom the key belongs to, such as a mail address or the name of a service, also with at most 64 characters. People see it in the app, but can't change it. |
| `type` | No | What the `id` names: `user`, `group` or `service`. With anything else, the app just calls it "ID". |
| `timeout` | No | How many seconds the browser keeps the key without being used, up to 7 days. Without it, or with `0`, the key only lives in the open tab. People can shorten this, but not extend it. |

A `seed` is useful if your provider stores or calculates seeds instead of keys. It has to be exactly 64 random bytes, and it is just as secret as the key:

```json
{
  "seed": "<88 characters of Base64>",
  "name": "Alice Example"
}
```

This is how it looks in Go. Every other form of Xipher can do it, too:

```go
import (
    "encoding/json"
    "xipher.org/xipher"
)

// pubKeyStr is the xpk from the request.
pubKey, err := xipher.ParsePublicKeyStr(pubKeyStr)
if err != nil { /* reject: invalid public key */ }

payload, _ := json.Marshal(map[string]any{
    "key":     userSecretKey, // the XSK_… key of this person
    "name":    "Alice Example",
    "id":      "alice@acme.com",
    "type":    "user", // "user", "group" or "service"
    "timeout": 604800, // seconds, at most 7 days. 0 keeps it in the tab only.
})
// Or, with a seed instead of the key (seedBytes is [64]byte):
//   "seed": base64.StdEncoding.EncodeToString(seedBytes[:]),

sealed, err := pubKey.Encrypt(payload, true, true)
if err != nil { /* handle */ }
// string(sealed) is an XCT_… value. Send it back as #xck=…
```

For older providers, the app also accepts a sealed `XSK_…` key without a document around it.

> [!NOTE]
> A secret key is worth protecting for a long time, so the app prefers its post-quantum key, which makes the address about 2.7 KB long. If your server accepts addresses of up to 4 KB, you always get the stronger one.

<a id="provider-callback"></a>

### Send the browser back

Redirect to exactly the address in `xcb` and put the answer in the **fragment**, after the `#`. Browsers never send the fragment to a server, so the sealed key doesn't end up in logs or `Referer` headers. Never use a query parameter for it.

If it worked, send the sealed key and the `state`:

```text
https://xipher.org/#xck=XCT_...&state=Yk9f...Q
```

If it didn't, send a reason and the `state`, so that the app can explain it:

```text
https://xipher.org/#xe=denied&state=Yk9f...Q
```

| Field | What it is |
| --- | --- |
| `xck` | The sealed secret key (`XCT_…`) |
| `xe` | What went wrong: `denied`, `auth` or `callback`. For anything else, the app shows a general message. |
| `state` | The code from the request, always |

<a id="provider-security"></a>

### Rules for safe providers

<!-- also: phishing, open redirect -->

- **Only allow callbacks that you know.** Treat `xcb` like the `redirect_uri` of OAuth. Otherwise, somebody could trick your provider into sealing a key for them. Refuse unknown addresses with `#xe=callback`.
- **Always seal the key** with the public key from the request. Never put a secret key into an address as it is.
- **Answer in the fragment**, never in a query parameter.
- **Answer soon.** The app accepts each `state` once and for 15 minutes.
- If people use their own copy of the web app, its address is the callback. Add it to your list.

The app never loads anything from your provider in the background. It only opens it as a page, so its strict content security policy stays as it is.

<a id="xkms-overview"></a>

## Xipher KMS

<!-- also: XKMS, SSO, OIDC, single sign-on, Okta, Keycloak, Entra ID, Azure AD, SAML, LDAP, key management, enterprise, company -->

Xipher KMS, or XKMS, is a [credential provider](#provider-overview) that you run yourself. People and services sign in with the identity provider that you already have, such as Google, Okta, Keycloak or Dex (anything that speaks OpenID Connect), and get their Xipher key.

XKMS calculates every key from one master seed and from who somebody is. The same user, group or service always gets the same key, and there is no database with keys that could leak.

The seed comes from you. [Drop it in](#xkms-seed) before XKMS starts, from a KMS, an HSM, a secret manager or a script of your own. XKMS doesn't care which of them it is.

> [!WARNING]
> Whoever has the master seed can calculate the key of everybody. Run XKMS where that much trust is acceptable, and read [what it can't do](#xkms-limits) before others rely on it.

It is part of the command line:

```bash
xipher kms --config /path/to/xkms.yaml
```

<a id="xkms-config"></a>

### Configuration

<!-- also: xkms.yaml, settings, proxy, TLS -->

There is one YAML file. This one shows every setting:

```yaml
server:
  host: 0.0.0.0
  port: 8080

# Where XKMS finds the master seed when it starts. It deletes the file (see below).
seed_file: /run/xkms/seed

# Refuse any other seed. XKMS shows the fingerprint when it starts. Optional.
# seed_fingerprint: b2a0-494e-0418-2545-aa32-7e6a-6ce9-b179

# Where the public keys are served. Optional, /xpk/ unless you change it.
# This only affects addresses, not the keys.
# pubkey_path: /xpk/

# The identity providers. Give each one a name of letters, digits and hyphens.
# It is part of the addresses below /xpk/{id}/… and of the calculation of keys,
# so the same person gets another key from another provider. With only one
# provider to sign in with, nobody has to choose.
providers:
  corp-sso:
    name: "Corporate SSO"
    issuer_url: "https://accounts.example.com"
    client_id: "xkms"
    client_secret:
      env: XKMS_OIDC_CLIENT_SECRET   # from a variable, OR
      # file: /run/secrets/oidc_secret  # from a file that is deleted afterwards
    redirect_uri: "https://xkms.example.com/callback"
    scopes: [openid, profile, email, groups]
    # Makes the code of a sign-in useless for whoever steals it. This is the
    # default. Only turn it off if your provider fails because of it.
    use_pkce: true
    # Which claim says who somebody is. Leave one out to turn that kind off.
    claims:
      user: email      # one value  → one user
      group: groups    # a list     → one key for each group
      service: sub     # one value  → one service
    # Examples in the fields of the homepage. Optional.
    placeholders:
      user: alice@example.com
      group: engineering-team
      service: payment-api

  # More providers are optional, and each can allow other kinds. This one is only
  # for services (see "Keys for GitHub Actions" below).
  # github:
  #   name: "GitHub Actions"
  #   issuer_url: "https://token.actions.githubusercontent.com"
  #   client_id: "xkms-gh"   # the audience that the workflow asks for
  #   claims:
  #     service: sub
  #   placeholders:
  #     service: repo:ORG/REPO:ref:refs/heads/main

# The header with the token, for services that call the API themselves.
auth_header:
  type: bearer          # "bearer" (Authorization: Bearer …) or "custom"
  name: Authorization   # only used with "custom"

# What the API returns. At least one of seed and key has to be true.
credential:
  seed: true            # the seed, as Base64
  key: true             # the secret key (XSK_…)
  timeout: 604800       # seconds that the browser keeps the key; 0 = only in the open tab

# The page where people choose their identity provider.
login:
  redirect_delay: 3     # seconds before the page moves on; 0 = right away
  remember: true        # offer to remember the choice on this device

# Serve post-quantum public keys at /xpk/…. This is the default.
# Sealed keys are not affected, because the app that asks decides about those.
post_quantum: true

# Your copies of the Xipher app. Whoever opens XKMS without anything else can go
# from there to the default one. It is also allowed as a callback, like all the
# addresses in allowed. default is optional if allowed contains at least one.
xipher_urls:
  default: https://xipher.org
  allowed:
    - https://xipher.int.example.com
```

<a id="xkms-seed"></a>

### Drop in the seed

<!-- also: master key, root of trust, HashiCorp Vault, Azure Key Vault, AWS KMS, PKCS#11, TPM, secret manager -->

All keys come from one master seed. Something has to put it into the file `seed_file` before XKMS starts, and what that is doesn't matter to XKMS: a KMS, an HSM, a secret manager or a script of your own. XKMS reads the file, keeps the seed in memory, and **deletes the file** as soon as it is ready.

<!-- widget: seed -->

Only three things matter:

- **The seed is random** and has at least 64 bytes. Write them as they are, or as hexadecimal text or Base64 on one line.
- **It is the same at every start.** With another seed, everybody gets other keys.
- **The file is in memory**, for example below `/run` on Linux, and nobody else can read it. From a disk, somebody could restore it after XKMS has deleted it.

Here are a few ways to do it:

<!-- tabs -->

**AWS KMS**

KMS calculates the seed from a key that never leaves it. The result is always the same, so the seed isn't stored anywhere.

```bash
# Once: create the key and note its ARN
aws kms create-key --key-spec HMAC_512 --key-usage GENERATE_VERIFY_MAC

# Before every start
aws kms generate-mac --key-id "$KEY_ARN" --mac-algorithm HMAC_SHA_512 \
  --message "$(printf %s xkms | base64)" \
  --query Mac --output text > /run/xkms/seed
```

**Google Cloud KMS**

Cloud KMS calculates the seed from a key that never leaves it. The result is always the same, so the seed isn't stored anywhere.

```bash
# Once: create the key
gcloud kms keys create xkms --keyring prod --location europe-west1 \
  --purpose mac --default-algorithm hmac-sha512

# Before every start, always with the same version of the key
printf %s xkms | gcloud kms mac-sign --version 1 \
  --key xkms --keyring prod --location europe-west1 \
  --input-file - --signature-file /run/xkms/seed
```

**HSM**

Every HSM that speaks PKCS#11 can calculate the seed from a key that never leaves it. This is how it works with the tools of OpenSC.

```bash
# Once: create the key
pkcs11-tool --module /usr/lib/hsm.so --login --pin env:PIN \
  --keygen --key-type GENERIC:64 --label xkms --usage-sign --sensitive

# Before every start
printf %s xkms | pkcs11-tool --module /usr/lib/hsm.so --login --pin env:PIN \
  --sign --mechanism SHA512-HMAC --label xkms --output-file /run/xkms/seed
```

**Secret manager**

You create the seed once, and the secret manager keeps it. This is how it works with HashiCorp Vault.

```bash
# Once: create the seed
openssl rand -hex 96 | vault kv put -mount=secret xkms seed=-

# Before every start
vault kv get -mount=secret -field=seed xkms > /run/xkms/seed
```

**By hand**

This is enough to try XKMS. Keep a copy if you want to start it again with the same keys, because XKMS deletes the file.

```bash
openssl rand -hex 96 > /run/xkms/seed
```

<!-- /tabs -->

> [!WARNING]
> Whoever can get the seed can calculate the key of everybody, so only XKMS should have the right to do that. And if the seed is lost, so are all keys. Protect a key in a KMS or an HSM from being deleted, and keep a safe copy of a seed that you have made yourself.

#### Before every start

On [Kubernetes](#xkms-helm), an init container drops the seed in. On a server, systemd can do it, also after a crash. The script in `ExecStartPre` is yours and contains one of the ways above:

```ini
# /etc/systemd/system/xkms.service
[Unit]
Description=Xipher KMS
Wants=network-online.target
After=network-online.target

[Service]
DynamicUser=yes
# Creates /run/xkms, which only exists in memory
RuntimeDirectory=xkms
RuntimeDirectoryMode=0700
ExecStartPre=/usr/local/bin/xkms-seed
ExecStart=/usr/local/bin/xipher kms --config /etc/xkms.yaml
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

#### Never another seed

When XKMS starts, it shows a fingerprint of the seed, which gives nothing away about the seed itself. Put it into the configuration as `seed_fingerprint`, and XKMS refuses any other seed from then on.

#### What XKMS does with it

XKMS refuses a seed that is too short or obviously not random, such as a file full of zeros. It can't notice more than that. The hash of a password looks perfectly random, for example, but somebody could guess the password.

If the start fails, for example because an identity provider doesn't answer, the file stays there for the next one. As soon as XKMS runs, the file is gone, and there is one copy of the seed in memory. All others are wiped. On Linux and macOS, XKMS keeps this copy out of swap and crash dumps, and writes a warning to its log if the system doesn't allow that. When it stops, it wipes this copy as well. On Linux, XKMS also warns you if the file was on a disk.

<a id="xkms-auth"></a>

### How people and services sign in

<!-- also: login, SSO, JWT, bearer, machine identity -->

- **People, in the browser.** `/login` starts the sign-in. If there is more than one identity provider, a page asks which one. After that, a page shows who they are signed in as, and they choose the key they want.
- **Services, with a token.** A service sends its OpenID Connect token in a header (`Authorization: Bearer …`). XKMS checks it against each identity provider and takes the first one that fits. No browser is involved.

Both use the same endpoints. If the request has a `state`, XKMS seals the key and sends the browser back. Otherwise it answers with JSON.

Each identity provider only gives out the kinds of keys that have a claim in its configuration. Without `claims.group`, for example, nobody gets the key of a group from it, whatever their token says.

For a sign-in in the browser, XKMS uses PKCE (RFC 7636). The code that the identity provider sends back is then useless for everybody who doesn't have a one-time secret from XKMS. Providers that don't know PKCE ignore it. If yours refuses the sign-in because of it, set `use_pkce: false`. The log of XKMS says why a sign-in has failed.

#### Which tokens are good enough

<!-- also: JWS, RS256, signature -->

A token has to be signed, still valid, and made for the `client_id` in the configuration. XKMS learns from the identity provider how it signs its tokens, and accepts all of these:

- **RSA:** RS256, RS384, RS512, PS256, PS384 and PS512, with keys of at least 2048 bits.
- **Elliptic curves:** ES256, ES384, ES512 and EdDSA (Ed25519).
- **ML-DSA:** ML-DSA-44, ML-DSA-65 and ML-DSA-87 (RFC 9964). These are made to withstand quantum computers.

If your provider lets you choose, take ML-DSA. The next best are RSA with at least 3072 bits, ES384 and ES512. ES256 and EdDSA use curves of the size that is [in doubt](#old-keys).

A token with ML-DSA is long, and many servers in front of XKMS only take 8 KB for a header. ML-DSA-44 leaves 3.6 KB of that for the claims, and ML-DSA-87 only 1.4 KB. If your tokens are longer, for example because of many groups, allow longer headers there. In nginx, that is `large_client_header_buffers`.

The identity provider can replace its keys at any time. XKMS asks for the new ones as soon as a token needs them, but at most every five seconds, so that a flood of forged tokens doesn't reach the provider. Once the provider has removed a key, XKMS accepts it for five more minutes at most.

#### Keys for GitHub Actions

<!-- also: workflow identity, sub, subject, workload -->

Nobody can sign in with GitHub Actions, but every workflow can [ask GitHub for a token](https://docs.github.com/en/actions/reference/security/oidc) that says who it is. So this provider needs no `client_secret`, `redirect_uri` or `scopes`. XKMS notices that by itself, says so when it starts, and never offers it for a sign-in. The same goes for every other provider that only makes tokens.

The claim `sub` is the name of the service. This is what it looks like for the branch `main`:

| Repository | `sub` |
| --- | --- |
| Created after 15 July 2026 | `repo:ORG@ORG-ID/REPO@REPO-ID:ref:refs/heads/main` |
| Older | `repo:ORG/REPO:ref:refs/heads/main` |

A job with an environment has `environment:NAME` instead of `ref:…`, and one for a pull request has `pull_request`. Every `sub` has a key of its own. So a workflow gets another key if its `sub` changes, for example because somebody renames the repository.

The homepage makes a link from it. If you write [the address](#xkms-pubkeys) yourself, every `/` in the `sub` has to be `%2F`.

<a id="xkms-api-docs"></a>

### API documentation

<!-- also: Swagger, REST, OpenAPI -->

Every XKMS describes its own API, so the description always fits the version that you run:

- `/docs` is an interactive reference. Paste a token and try the endpoints right there.
- `/openapi.json` is the OpenAPI 3.1 description. Tools on every origin can load it.
- `/.well-known/api-catalog` lists both (RFC 9727).

All of it is part of the program and works without the internet.

<a id="xkms-credentials"></a>

### Get a key

All of these need a valid token that contains the claim for the kind of key:

| Method | Path | What the token needs |
| --- | --- | --- |
| `POST` | `/api/v1/credential/user` | The claim from `claims.user`, for example `email` |
| `POST` | `/api/v1/credential/group/:name` | `:name` has to be one of the groups in the token |
| `POST` | `/api/v1/credential/service` | The claim from `claims.service`, for example `sub` |

```bash
curl -X POST https://xkms.example.com/api/v1/credential/service \
  -H "Authorization: Bearer $OIDC_ID_TOKEN"
```

This is the answer:

```json
{
  "seed": "<88 characters of Base64>",
  "key": "XSK_...",
  "id": "payment-service",
  "type": "service",
  "timeout": 604800
}
```

`seed` and `key` are only there if the configuration says so, and a `name` is only there if the token contains one. The seed is the result of HKDF-SHA-256 with the master seed and the text `xkms:<provider>:<type>:<id>`.

<a id="xkms-pubkeys"></a>

### Find a public key

Everybody can load the public key of everybody else, without signing in. The answers have the [usual format](#keyref-format), so the command line and the web app can use the addresses directly.

| Path | Example |
| --- | --- |
| `/xpk/<provider>/user/<id>/.well-known/xipher` | `/xpk/corp-sso/user/alice@example.com/.well-known/xipher` |
| `/xpk/<provider>/group/<name>/.well-known/xipher` | `/xpk/corp-sso/group/cloud-engineering/.well-known/xipher` |
| `/xpk/<provider>/service/<id>/.well-known/xipher` | `/xpk/corp-sso/service/payment-service/.well-known/xipher` |

```json
{
  "name": "Group - cloud-engineering",
  "publicKey": "XPK_..."
}
```

So you can write to a whole team without asking anybody for a key first:

```bash
# For everybody in a group
xipher encrypt text --fetch \
  -k "xkms.example.com/xpk/corp-sso/group/cloud-engineering" \
  -t "Secret for the cloud team"

# For one person, with the full address
xipher encrypt text \
  -k "https://xkms.example.com/xpk/corp-sso/user/alice@example.com/.well-known/xipher" \
  -t "Hi Alice"
```

`pubkey_path` in the configuration changes `/xpk/`, and `post_quantum` decides which kind of key is served. Websites on other origins can only read the addresses below `/xpk/` and the API description. Everything else is closed to them.

> [!WARNING]
> **Look for `post_quantum: false` in your configuration.** It was in our example until version 1.32, and with it, all public keys [rely on X25519 alone](#old-keys). Remove that line, and XKMS serves better ones right away. The secret keys stay the same, so everybody can still read what they have.

<a id="xkms-browser"></a>

### Use it with the web app

Send people to the app with your XKMS as the [provider](#provider-flow):

```text
https://xipher.org/?provider=https://xkms.example.com
```

If `xipher_urls.default` is set, they can also just open `https://xkms.example.com`. The homepage offers two things: get your key in this browser, or make a link to encrypt something for a user, a group or a service.

1. The app creates its one-time keys and goes to `/login?xpk=…&state=…&xcb=…`.
2. XKMS compares `xcb` with `xipher_urls` and starts the sign-in.
3. After the sign-in, a page lists everything that the token allows: the user, the service, and the groups with a search.
4. When somebody confirms, XKMS calculates the key, seals it and sends the browser back to the app.
5. The app decrypts the key and uses it.

> [!WARNING]
> Register the `redirect_uri` with your identity provider, and only list web apps in `xipher_urls` that you know. These two lists keep others from getting keys that aren't theirs.

<a id="xkms-limits"></a>

### What XKMS can't do for you

<!-- also: revoke, rotate, rotation, offboarding, leaver, escrow, compromised key, leaked key -->

- **It can't keep secrets from those who run it.** With the seed, somebody can calculate every key and read everything that was encrypted for it.
- **It can't take a key back.** Whoever leaves can't get it again, but may have kept a copy. The web app also keeps a key for as long as somebody uses it, and then for `credential.timeout`. With `0`, it forgets the key together with the tab.
- **It can't replace a single key.** A key only depends on the seed, the provider and the name of its owner. If the key of a group gets into the wrong hands, make a group with another name. With another seed, everybody gets another key.
- **It can't help with old messages after that.** Nobody gets the old key any more, so decrypt whatever you still need first.

<a id="xkms-helm"></a>

### Run it on Kubernetes

<!-- also: k8s, Helm chart, EKS, GKE, AKS, OpenShift -->

There is a Helm chart. It turns its values into the configuration file.

```bash
helm repo add xipher https://xipher.org/charts
helm install xkms xipher/xkms -f values.yaml
```

Your settings are in `values.yaml`. The chart makes each `redirect_uri` from `external_url`, so register `<external_url>/callback` with your identity providers:

```yaml
config:
  external_url: https://xkms.example.com

  # Where the public keys are served. Optional, /xpk/ if it is empty.
  pubkey_path: ""

  providers:
    corp-sso:
      name: "Corporate SSO"
      issuer_url: https://accounts.example.com
      client_id: xkms
      # From a Kubernetes secret. The chart does the rest.
      clientSecretRef:
        name: xkms-oidc
        key: client_secret
      scopes: [openid, profile, email, groups]
      claims:
        user: email
        group: groups
        service: sub

    # A second provider (optional):
    # github:
    #   name: "GitHub Actions"
    #   issuer_url: https://token.actions.githubusercontent.com
    #   client_id: xkms-gh
    #   claims:
    #     service: sub
    #   placeholders:
    #     service: repo:ORG/REPO:ref:refs/heads/main

  xipher_urls:
    default: https://xipher.org
    allowed: []
```

#### Bring in the seed

<!-- also: External Secrets, init container, sidecar -->

The chart mounts a volume named `xipher-run` that only exists in memory. Let an init container [drop the seed](#xkms-seed) in there, as `/var/run/xkms/seed`. Any image that can get your seed will do:

<!-- tabs -->

**AWS KMS**

```yaml
initContainers:
  - name: seed
    image: amazon/aws-cli:2.44.10
    command: ["sh", "-ec"]
    args:
      - |
        aws kms generate-mac --key-id "$KEY_ARN" --mac-algorithm HMAC_SHA_512 \
          --message "$(printf %s xkms | base64)" \
          --query Mac --output text > /var/run/xkms/seed
    env:
      - name: KEY_ARN
        value: arn:aws:kms:eu-central-1:111122223333:key/...
      # The AWS CLI writes temporary credentials there.
      - name: HOME
        value: /var/run/xkms
    volumeMounts:
      - name: xipher-run
        mountPath: /var/run/xkms

# On EKS, this role may use the key, with kms:GenerateMac and nothing else.
serviceAccount:
  create: true
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::111122223333:role/xkms
```

**Kubernetes Secret**

```yaml
# kubectl create secret generic xkms-seed --from-literal=seed="$(openssl rand -hex 96)"
initContainers:
  - name: seed
    image: busybox:1.37
    command: ["cp", "/seed/seed", "/var/run/xkms/seed"]
    volumeMounts:
      - name: xipher-run
        mountPath: /var/run/xkms
      - name: seed
        mountPath: /seed
        readOnly: true

extraVolumes:
  - name: seed
    secret:
      secretName: xkms-seed
```

<!-- /tabs -->

If you set `config.seed_fingerprint`, an update with a wrong seed can't do any harm: the new XKMS doesn't start, and Kubernetes keeps the old one running.

> [!NOTE]
> After a crash, XKMS needs its seed again. From version 1.36 on, Kubernetes then runs the init containers once more, because the chart asks for it. In an older version, delete the pod, and Kubernetes makes a new one. If only some of your nodes are older, set `reseedAfterCrash` to `false`. Otherwise Kubernetes doesn't start XKMS on them.

#### Make it reachable

<!-- also: ingress, load balancer, reverse proxy, HTTPS -->

Use an Ingress or an HTTPRoute, but not both. The service listens on port 8080.

<!-- tabs -->

**Ingress**

```yaml
ingress:
  enabled: true
  className: nginx
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt
  hosts:
    - host: xkms.example.com
      paths:
        - path: /
          pathType: Prefix
  tls:
    - secretName: xkms-tls
      hosts:
        - xkms.example.com
```

**Gateway API**

```yaml
httpRoute:
  enabled: true
  parentRefs:
    - name: prod-gateway
      namespace: gateway
  hostnames:
    - xkms.example.com
```

<!-- /tabs -->

> [!NOTE]
> With more than one replica (`replicaCount`), a sign-in in the browser has to stay with the same one, because only that one knows about it. Load balancers call this sticky sessions or session affinity. Services that send a token don't need it.

<a id="libraries"></a>

## Libraries

<!-- also: SDK, API, package -->

All of them read and write the same format as the command line and the web app.

<a id="lib-install"></a>

### Go

<!-- also: golang -->

```bash
go get -u xipher.org/xipher
```

The full reference is on [pkg.go.dev](https://pkg.go.dev/xipher.org/xipher).

<a id="lib-usage"></a>

#### Encrypt and decrypt

```go
package main

import (
	"fmt"
	"xipher.org/xipher"
)

func main() {
	// A secret key from a password
	secretKey, err := xipher.NewSecretKeyForPassword([]byte("your-secure-password"))
	if err != nil {
		panic(err)
	}

	// Its public key: true for post-quantum, false for X25519 only
	publicKey, err := secretKey.PublicKey(true)
	if err != nil {
		panic(err)
	}

	// Encrypt with the public key: compressed, and as text
	ciphertext, err := publicKey.Encrypt([]byte("Hello, World!"), true, true)
	if err != nil {
		panic(err)
	}

	// Decrypt with the secret key
	plaintext, err := secretKey.Decrypt(ciphertext)
	if err != nil {
		panic(err)
	}

	fmt.Printf("Decrypted: %s\n", plaintext)
}
```

With a random key instead of a password:

```go
secretKey, _ := xipher.NewSecretKey()
keyStr, _ := secretKey.String()                 // "XSK_..."
imported, _ := xipher.ParseSecretKeyStr(keyStr) // and back
```

<a id="lib-streams"></a>

#### Large data

<!-- also: streaming, io.Reader -->

Streams need little memory, however much data there is:

```go
// From src to dst: compressed, and as text
err = publicKey.EncryptStream(dst, src, true, true)

// And back
err = secretKey.DecryptStream(dst, src)
```

<a id="lib-rust"></a>

### Rust

<!-- also: cargo, crate -->

```bash
cargo add xipher
```

```rust
use xipher::SecretKey;

fn main() -> xipher::Result<()> {
    let secret_key = SecretKey::new()?;
    let public_key = secret_key.public_key(true)?; // true = post-quantum
    let ciphertext = public_key.encrypt(b"Hello, World!", true, true)?;
    let plaintext = secret_key.decrypt(&ciphertext)?;
    println!("Decrypted: {}", String::from_utf8_lossy(&plaintext));
    Ok(())
}
```

The full reference is on [docs.rs](https://docs.rs/xipher).

<a id="wasm"></a>

### JavaScript and WebAssembly

<!-- also: JS, TypeScript, Node.js, npm, WASM, React -->

Download `xipher_js_wasm.zip` from the [latest release](https://github.com/shibme/xipher/releases/latest) and put its two files on your website. Every function returns an object with either a `result` or an `error`.

```html
<script src="/wasm/xipher.js"></script>
<script>
  // Where the module is. Without this, it is wasm/xipher.wasm, as seen from your page.
  window.XIPHER_WASM_PATH = "/wasm/xipher.wasm";

  initXipherWasm().then(async () => {
    const { result, error } = await xipherNewSecretKey();
    console.log(error ?? result); // "XSK_..."
  });
</script>
```

```javascript
// A random secret key
const secret = await xipherNewSecretKey(); // { result: "XSK_..." }

// Its public key. The second argument turns post-quantum on or off, and it is on by default.
const pub = await xipherGetPublicKey(secret.result, true);

// Encrypt and decrypt a text
const sealed = await xipherEncryptStr(pub.result, "Hello, World!");
const opened = await xipherDecryptStr(secret.result, sealed.result);
console.log(opened.result); // "Hello, World!"
```

| Function | What it does |
| --- | --- |
| `xipherNewSecretKey()` | Creates a random secret key |
| `xipherSecretKeyFromSeed(seed)` | Makes the secret key for a seed, a `Uint8Array` with 64 bytes |
| `xipherGetPublicKey(secret, quantumSafe)` | Makes the public key for a secret key or a password |
| `xipherEncryptStr(key, text)` | Encrypts a text with a public key, a secret key or a password |
| `xipherDecryptStr(secret, ciphertext)` | Decrypts a text with a secret key or a password |

<a id="lib-c"></a>

### C and other languages

<!-- also: Python, Java, C++, C#, .NET, Ruby, PHP, Swift, Kotlin, FFI, DLL, dylib, shared library -->

Every [release](https://github.com/shibme/xipher/releases/latest) also has a shared library for Linux, macOS and Windows, together with its header `xipher.h`. Every language that can call C can use it.

```c
#include <stdio.h>
#include <stdlib.h>
#include "xipher.h"

int main(void) {
  char *secret = 0, *public = 0, *sealed = 0, *opened = 0, *error = 0;
  int secret_len, public_len, sealed_len, opened_len, error_len;

  XipherNewSecretKey(&secret, &secret_len, &error, &error_len);
  XipherGetPublicKey(secret, 1, &public, &public_len, &error, &error_len); /* 1 = post-quantum */
  XipherEncryptData(public, "Hello, World!", &sealed, &sealed_len, &error, &error_len);
  XipherDecryptData(secret, sealed, &opened, &opened_len, &error, &error_len);
  printf("%s\n", opened);

  /* Everything that you get belongs to you. */
  free(secret); free(public); free(sealed); free(opened);
}
```

If something goes wrong, the result stays empty and `error` says why. Check it after every call.

Put the library next to your program, so that it is found there:

```bash
# Linux
cc main.c -L. -l:xipher.so -Wl,-rpath,'$ORIGIN' -o main

# macOS
cc main.c xipher.dylib -Wl,-rpath,@loader_path -o main

# Windows
cl main.c xipher.lib
```

<a id="action"></a>

## GitHub Action

<!-- also: CI, CD, workflow, pipeline, runner -->

The action installs the command line, so that all the steps after it can use it:

```yaml
steps:
  - name: Set up Xipher
    uses: shibme/xipher@v2
    with:
      version: 0.0.0  # optional

  - name: Decrypt a secret
    env:
      XIPHER_SECRET: ${{ secrets.XIPHER_SECRET }}
    run: xipher decrypt file -f config.env.xipher -o config.env
```

Now the repository can contain the encrypted file, and GitHub only needs to know one secret.

<a id="selfhost"></a>

## Host the web app yourself

<!-- also: self-host, on-premises, air-gapped, intranet, own server, nginx -->

The web app is a folder with static files. Download [`xipher-web.zip`](https://github.com/shibme/xipher/releases/latest/download/xipher-web.zip) from the latest release, unpack it and serve it from wherever you like:

```bash
curl -fsSL -o xipher-web.zip \
  https://github.com/shibme/xipher/releases/latest/download/xipher-web.zip
unzip xipher-web.zip -d xipher-web

# Try it on your own computer
cd xipher-web
python3 -m http.server 8080
```

> [!WARNING]
> Use HTTPS as soon as others can reach it. Browsers only allow the clipboard, passkeys and the offline mode on `https://` and on `localhost`.

If your copy runs next to an XKMS on the same origin, tell the app where to sign in, and nobody has to type the address of the provider. Add this line to the head of `index.html`:

```html
<meta name="xipher-same-origin-provider" content="/login">
```

The same files also work on GitHub Pages, Cloudflare Pages, S3 and every other host for static files.

<a id="security"></a>

## Security

<!-- also: encryption, algorithm, safe -->

What protects your data:

- **XChaCha20-Poly1305** encrypts it and notices every change.
- **X25519 and ML-KEM-1024** agree on a new key for every message that you encrypt for somebody.
- **Argon2id** makes it slow and expensive to guess passwords.

The [architecture](#arch-overview) has the details.

<a id="limits"></a>

### What Xipher can't do for you

<!-- also: forward secrecy, PFS, signature, sender, threat model, limitations, authenticity -->

- **It can't make a weak password strong.** Somebody who has your public key can try passwords. Take a long one, or a random key.
- **It can't bring back a lost key.** Nobody has a copy.
- **It can't protect old messages from somebody who has your key.** They can read everything that was ever encrypted for it, also what they recorded long ago.
- **It doesn't tell you who wrote a message.** Everybody who has your public key can write to you, under any name.
- **It doesn't tell you whose link you have.** Somebody who can change your messages on their way could also replace the link in them. If that matters, compare the public key with its owner in another way, or take it from a [domain](#keyref-overview) that you know.
- **It doesn't hide that you exchange something**, when you do it, or how much it is.
- **It can't protect a device that somebody else controls.**

Compression can also give something away, because the size of the result depends on the content. That matters if an attacker can add text of their own to what you encrypt, again and again.

<a id="report"></a>

### Report a problem

<!-- also: vulnerability, CVE, bug, disclosure, audit -->

> [!WARNING]
> This project is experimental.

If you find a weakness, please report it as a [GitHub security advisory](https://github.com/shibme/xipher/security/advisories). If it is too sensitive for that, encrypt it at [xipher.org/?xk=xipher.org](https://xipher.org/?xk=xipher.org) and put the result into the advisory.

<a id="arch-overview"></a>

## Architecture

Xipher combines two steps, like most modern encryption. A key exchange agrees on a secret for this one message (a KEM), and a fast cipher encrypts the data with it (a DEM). There are no certificates and no authorities.

| Step | How it works |
| --- | --- |
| Make the secret key | Argon2id for passwords, or 64 random bytes |
| Agree on a key (only for others) | X25519 together with ML-KEM-1024, or X25519 alone |
| Encrypt the data | XChaCha20-Poly1305 in chunks of 64 KB, with optional zlib compression |
| Turn it into text | Base32 after `XCT_`, if you need text |

<a id="arch-primitives"></a>

### Building blocks

<!-- also: AES, GCM, RSA, algorithms, cipher, ChaCha20, elliptic curve -->

| Purpose | Algorithm | Details |
| --- | --- | --- |
| Encryption | XChaCha20-Poly1305 | 256-bit key, 192-bit nonce, 128-bit tag |
| Classical key exchange | X25519 (Curve25519) | 32-byte keys, a new pair for every message |
| Post-quantum key exchange | ML-KEM-1024 (Kyber) | NIST level 5, 1568-byte key and ciphertext |
| Two results into one key | HKDF-SHA-256 | Only for X25519 together with ML-KEM-1024 |
| Passwords | Argon2id | 16 iterations, 64 MB of memory, 1 thread |
| Compression | zlib (DEFLATE) | Best compression, before the encryption |

| Kind of key | Classical security | Quantum security | Public key |
| --- | --- | --- | --- |
| X25519 | about 128 bits, but [in doubt](#old-keys) | none | 35 bytes |
| X25519 with ML-KEM-1024 (default) | about 256 bits | about 230 bits | 1603 bytes |

The public key of a password is 19 bytes longer, because it also says how to get from the password to the key.

Everything starts with the 64 bytes of the secret key:

- **For others.** Their SHA-256 hash is the secret key for X25519, and ML-KEM uses all 64 bytes as its seed. If both work together, HKDF-SHA-256 makes one key out of the two results. The public X25519 keys and the ML-KEM ciphertext go into it as well, so nobody can exchange a part of it.
- **For yourself.** The same hash encrypts the data right away. There is nobody to agree with, so there is no key exchange.

A secret key that comes from a password can't be exported. You only get its public key.

<a id="arch-format"></a>

### Data format

<!-- also: wire format, header, overhead, bytes, specification, versions -->

A ciphertext starts with everything that is needed to decrypt it, except for the key. What that is depends on what it was encrypted with:

<!-- widget: format -->

```text
[type] [password details?] [key exchange?] [nonce] [compressed?] [chunks…]

type               1 byte: 0 = public key, 1 = public key of a password,
                           2 = secret key, 3 = password
password details   only if a password is involved (types 1 and 3), 19 bytes:
                   iterations, memory in MB, threads, 16-byte salt
key exchange       only for public keys (types 0 and 1)
                   X25519        : 0 + 32-byte one-time public key
                   ML-KEM        : 1 + 1568-byte encapsulation
                   both (default): 2 + 32 bytes for X25519 + 1568 bytes for ML-KEM
nonce              24 bytes
compressed         1 byte: 0 = no, 1 = yes
chunk              64 KB of ciphertext + 16-byte tag (the last one is shorter)
```

Without the chunks, that is 1627 bytes for a public key, or 59 without post-quantum encryption. For a secret key, it is 26. A password adds 19.

Text is `XCT_` and the Base32 of all of it, which makes it about 1.6 times as long. Keys are made in the same way:

```text
XSK_   [version] [type] [64 bytes]
XPK_   [version] [type] [password details?] [algorithm] [public key]
```

A message below 64 KB fits into one chunk, and that uses the nonce exactly as it is stored. This part of the format never changes, so old and new versions understand each other. They only have to know the key exchange in the message: X25519 together with ML-KEM-1024 is there since version 1.23. The post-quantum mode from before version 1.19 used a draft of ML-KEM, and no later version can read that.

Longer messages have a nonce of its own for every chunk. Its first 16 bytes are the same for the whole message, and the rest counts the chunks and marks the last one. So Xipher notices when chunks are missing or in the wrong order, and a shortened message can't pass as a complete one.

> [!WARNING]
> **Encrypt old, large files again.** Older versions used one nonce for all chunks of a message. With that, somebody could recover text from messages above 64 KB without the key. Smaller ones were never affected. Xipher still decrypts the old ones, but treat them as if they had been exposed.

Messages from version 1.32.3, which used the counter for small messages as well, can still be decrypted.

<a id="arch-analysis"></a>

### Security analysis

<!-- also: brute force, Grover, proof -->

- **Secrecy and integrity.** Every chunk has a tag that is checked before anything of it is used. A changed message is noticed at once, not only at its end.
- **A new key for every message.** Encryption with a public key uses a new one-time key each time. Somebody who learns the key of one message can't read another one.
- **Key exchange.** X25519 alone falls to a large quantum computer with Shor's algorithm, and [maybe sooner](#old-keys). Together with ML-KEM-1024, a message stays safe as long as one of the two holds.
- **Passwords.** Argon2id needs a lot of memory, which slows down graphics cards and special hardware. Weak passwords can be guessed anyway.
- **Compression.** Its result depends on the content, and with it the size of the ciphertext, as in the CRIME attack.

The standards behind it: FIPS 203 (ML-KEM), RFC 8439 (ChaCha20-Poly1305), RFC 7748 (X25519) and RFC 9106 (Argon2).

<a id="faq"></a>

## Questions

### Do both sides need Xipher?

<!-- also: account, sign up, register -->

They need the web app, and that is only a website. Nobody has to install anything or create an account.

### Does anything go to a server?

<!-- also: privacy, tracking, telemetry, analytics, cookies, logs, upload -->

Nothing that you write, no file and no key. The website only delivers the app, and your browser does all the work. That is why it also works without a network.

### Where does the web app keep my key?

<!-- also: stored, localStorage, IndexedDB, delete my key, forget my key -->

A password or a secret key is saved in the storage of your browser, on your device, until the time that you have chosen runs out. A key from a passkey is never saved. None of them is ever sent to a server.

### Can I decrypt on another device?

<!-- also: phone, iPhone, iPad, Android, iOS, mobile, sync, move my key -->

Yes, with the same password, the same secret key, or a passkey that your devices share. A random secret key only exists where you created it, so keep a copy if you need it elsewhere.

### What if I lose my key?

<!-- also: backup, recover, recovery, lost key, forgot password, reset password -->

Then nobody can read what was encrypted for it, and nobody can bring it back. A password works again on every device, as long as you remember it. Of a random secret key, you have to keep a copy yourself.

### How do I know whose link I have?

<!-- also: verify, trust, impersonate, phishing, fake link -->

A link can contain a name, but whoever made it could write anything there. Ask the person in another way, or use the address of a website that you know. With [xipher.org/?xk=xipher.org](https://xipher.org/?xk=xipher.org), for example, you always write to whoever runs xipher.org. See [key references](#keyref-overview).

### How large can files be?

<!-- also: file size, maximum, max size, gigabyte, GB -->

There is no limit. Xipher works on them piece by piece, so your disk and your browser decide.

### Can the command line decrypt what the web app encrypts?

Yes, and the other way round. All forms of Xipher use the same format.

### What does it cost?

<!-- also: price, free, license, open source, commercial use -->

Nothing. Xipher is free software under the [MIT license](https://github.com/shibme/xipher/blob/main/LICENSE).

<a id="agents"></a>

## For AI agents

<!-- also: LLM, MCP, ChatGPT, Claude, Copilot -->

This page is also one Markdown file, and everything that is made for machines points to it. It doesn't matter where an agent starts.

| What | Where | What it is for |
| --- | --- | --- |
| Documentation | `/docs.md` | This page as Markdown, with the same anchors |
| Index | `/llms.txt` | A short list of everything, in the `llms.txt` format |
| Guide | `/AGENTS.md` | Commands, rules for safety, and when to recommend Xipher |
| Skill | `/skills/xipher/SKILL.md` | A skill to install, about the command line |
| XKMS reference | `<deployment>/docs` | An interactive reference on every XKMS |
| XKMS API | `<deployment>/openapi.json` | The OpenAPI 3.1 description for the running version |
| API catalog | `/.well-known/api-catalog` | A list of links after RFC 9727, here and on every XKMS |

The HTML pages name their Markdown version with `<link rel="alternate" type="text/markdown">`, and the index with `rel="describedby"`.

<a id="acknowledgments"></a>

## Acknowledgments

Xipher builds on the ideas and the work of others:

- [Retriever](https://retriever.corgea.io/), for the idea of exchanging secrets with a website.
- [StreamSaver.js](https://github.com/jimmywarting/StreamSaver.js), which saves large files in browsers that can't do it on their own.
- [age](https://github.com/FiloSottile/age), for its use of X25519 and ChaCha20-Poly1305.
- [Mona Sans](https://github.com/github/mona-sans), the typeface of this website and of XKMS.
