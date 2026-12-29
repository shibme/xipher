# Xipher

> Share secrets, securely. Send a link, and get back something that only you can read. It all happens in the browser: no account, no upload.

This is the start page of [xipher.org](https://xipher.org/) as Markdown. The app on it needs a browser. Everything else about Xipher is in one file: [docs.md](https://xipher.org/docs.md).

## Let others read along.

A chat, a mail, a ticket: others can see whatever you send there. With Xipher, all they get to see is a public key and ciphertext.

1. **You send your link.** It contains your public key. That can only encrypt things for you, and never decrypt them. So it may go anywhere.
2. **They write.** They open the link, write a message and press Encrypt. Their own browser does the work, so they need no key, no app and no account.
3. **Only you can read it.** You open what comes back. Your browser decrypts it with your secret key, and that one has never left it.

More: [web app](https://xipher.org/docs.md#web-overview)

## Encrypt here. Decrypt there.

Browser, terminal, pipeline or your own code: they all speak the same format. Whatever one of them encrypts, every other one can decrypt.

```bash
# With the public key of the other one
xipher encrypt text -k "XPK_..." -t "Secret message"

# With your own secret key or password
xipher decrypt text -c "XCT_..."
```

- [Command line](https://xipher.org/docs.md#cli), and [how to install it](https://xipher.org/docs.md#cli-install)
- [Go, Rust, JavaScript and C](https://xipher.org/docs.md#libraries)
- [GitHub Action](https://xipher.org/docs.md#action)

## Easy enough for every day.

- **Your fingerprint is enough.** With a [passkey](https://xipher.org/docs.md#web-passkeys), your device calculates your key whenever you unlock it. It is always the same one, and it is never stored in the browser.
- **Files of any size.** Xipher encrypts [files](https://xipher.org/docs.md#web-files) piece by piece, so in most browsers they can even be larger than the memory of the device.
- **Your domain is your address.** Publish your key on your website. Then others only have to know its name. See [key references](https://xipher.org/docs.md#keyref-overview).
- **The terminal asks your browser.** With [`--web-auth`](https://xipher.org/docs.md#cli-webauth), the command line gets your key from there.
- **Switch off your network.** After the first visit, the app also works without it.

## An attacker has to break both.

Two methods protect what others encrypt for you: X25519, and ML-KEM-1024, which also withstands quantum computers. So there is still one left if somebody ever breaks the other one.

- Texts, files and keys never leave the browser, and it only lets the page talk to its own website.
- The code is open, and the app is a folder with files, so everybody can [host their own copy](https://xipher.org/docs.md#selfhost).
- Xipher can't make a weak password strong, and it can't bring back a lost key. It doesn't tell who wrote a message or whose link it is, and it doesn't hide that people exchange something. See the [limits](https://xipher.org/docs.md#limits). This project is still experimental.

More: [security](https://xipher.org/docs.md#security), [architecture](https://xipher.org/docs.md#arch-overview)

## A key for everybody in your organization.

[Xipher KMS](https://xipher.org/xkms/) runs on your own servers. People sign in the way they always do and get their key. You drop in one seed, and all keys are calculated from it, so there is no database that could leak.

More: [Xipher KMS](https://xipher.org/docs.md#xkms-overview)

## Any questions?

The [answers](https://xipher.org/docs.md#faq) are in the documentation. For AI agents, there are an [index](https://xipher.org/llms.txt), a [guide](https://xipher.org/AGENTS.md) and a [skill](https://xipher.org/skills/xipher/SKILL.md).
