//! `--key` could be a key, a file, an address or a password. Taking one of the others for a password encrypts with
//! something that everybody can guess, so the command line must never do that on its own.

mod common;
#[cfg(unix)]
mod terminal;

use common::error_of;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Output;
use xipher::SecretKey;

const DOMAIN: &str = "no-such-domain.example.com";
const SECRET: &str = "first line\nsecond line\n";

fn xipher(args: &[&str], input: &str) -> Output {
    common::xipher(args, input.as_bytes(), None)
}

fn public_key_of(secret_key: &SecretKey) -> String {
    let public_key = secret_key.public_key(true).unwrap();
    public_key.try_to_string().unwrap()
}

fn new_folder(name: &str) -> PathBuf {
    let folder = std::env::temp_dir().join(format!("xipher-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    folder
}

/// A website with a public key at the well-known path. Returns its address.
fn publish(secret_key: &SecretKey) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let public_key = public_key_of(secret_key);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut request = [0u8; 2048];
            let read = stream.read(&mut request).unwrap_or(0);
            let is_found = request[..read].starts_with(b"GET /.well-known/xipher ");
            let (status, body) = if is_found {
                (
                    "200 OK",
                    format!(r#"{{"name":"Alice","publicKey":"{public_key}"}}"#),
                )
            } else {
                ("404 Not Found", String::new())
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    address
}

#[test]
fn a_stream_is_encrypted_with_the_key_from_the_address() {
    let alice = SecretKey::new().unwrap();
    let address = publish(&alice);
    let output = xipher(&["encrypt", "stream", "--fetch", "-k", &address], SECRET);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(alice.decrypt(&output.stdout).unwrap(), SECRET.as_bytes());
}

/// Every way to encrypt with `key`. None of them may do it.
fn refuse(key: &str, advice: &str) {
    let folder = new_folder("refused");
    std::fs::write(folder.join("report.txt"), SECRET).unwrap();
    for args in [
        &["encrypt", "stream", "-k", key][..],
        &["encrypt", "text", "-k", key, "-t", "-"],
        &["encrypt", "text", "-k", key, "-t", "secret"],
        &["encrypt", "file", "-k", key, "-f", "report.txt"],
    ] {
        let args = [args, &["--ignore-password-policy"]].concat();
        let output = common::xipher_in(&folder, &args, SECRET.as_bytes(), None);
        let error = error_of(&output);
        assert!(error.contains(advice), "{args:?}: {error}");
        assert!(!error.contains(key), "it could be a password: {error}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
    }
    assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 1);
    std::fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn nothing_becomes_a_password_on_its_own() {
    let alice = SecretKey::new().unwrap();
    let (secret_key, public_key) = (alice.try_to_string().unwrap(), public_key_of(&alice));
    refuse(DOMAIN, "--fetch=false");
    refuse("no-such-file.xpk", "no such file");
    for key in [
        "alice",
        "./no-such-file.xpk",
        "/no/such/file",
        "..",
        "http://alice.com",
        "file:///no/such/file",
        "localhost:8080",
        "Correct_Horse_42!",
        &public_key[1..],
        &secret_key[1..],
    ] {
        refuse(key, "XIPHER_SECRET");
        refuse(key, "--fetch=false");
    }
    for key in [
        &public_key[..1000],
        &secret_key[..60],
        &secret_key.to_lowercase(),
        // The website of Xipher also has a public key, but this link means the one of somebody else.
        &format!("https://xipher.org/#{}", &public_key[..1000]),
        &format!("https://xipher.org/#{}", public_key.to_lowercase()),
    ] {
        refuse(key, "not complete");
    }
    refuse("XCT_AAAA", "ciphertext");
}

#[test]
fn a_link_contains_the_key_of_somebody_else() {
    let alice = SecretKey::new().unwrap();
    let public_key = public_key_of(&alice);
    for link in [
        format!("https://xipher.org/?xn=Alice#{public_key}"),
        format!("https://xipher.org/?xk={public_key}"),
        format!("xipher.org/#{public_key}"),
        format!("http://localhost:4382/#{public_key}"),
        format!("  {public_key}\n"),
    ] {
        for is_password in [&[][..], &["--fetch=false"]] {
            let args = [&["encrypt", "stream", "-k", &link], is_password].concat();
            let output = xipher(&args, SECRET);
            assert!(output.status.success(), "{args:?}: {output:?}");
            assert_eq!(alice.decrypt(&output.stdout).unwrap(), SECRET.as_bytes());
        }
    }
}

#[test]
fn a_file_can_contain_a_public_key() {
    let folder = new_folder("files");
    let alice = SecretKey::new().unwrap();
    let public_key = public_key_of(&alice);
    let write = |name: &str, content: &str| std::fs::write(folder.join(name), content).unwrap();
    let encrypt = |key: &str| {
        let args = ["encrypt", "stream", "-k", key];
        common::xipher_in(&folder, &args, SECRET.as_bytes(), None)
    };
    for name in ["alice", "alice.xpk", "alice.com"] {
        write(name, &format!("{public_key}\n"));
    }
    write(
        "alice.json",
        &format!(r#"{{"name":"Alice","publicKey":"{public_key}"}}"#),
    );
    let complete = folder.join("alice.com");
    for file in [
        "alice",
        "alice.xpk",
        "./alice.com",
        "./alice.json",
        complete.to_str().unwrap(),
    ] {
        let output = encrypt(file);
        assert!(output.status.success(), "{file}: {output:?}");
        assert_eq!(alice.decrypt(&output.stdout).unwrap(), SECRET.as_bytes());
        let note = String::from_utf8(output.stderr).unwrap();
        assert!(note.contains(&format!("the file {file}")), "{note}");
        assert_eq!(note.contains("(Alice)"), file.ends_with("json"), "{note}");
    }
    // Somebody could put this file there to get what is meant for the domain.
    assert!(error_of(&encrypt("alice.com")).contains("looks like a domain"));

    write("note.txt", "Alice's key is XPK_...");
    write("large.xpk", &format!("{public_key}{}", "\n".repeat(8192)));
    write("secret.xpk", &alice.try_to_string().unwrap());
    for file in ["./note.txt", "large.xpk", "secret.xpk"] {
        let output = encrypt(file);
        let error = error_of(&output);
        assert!(error.contains("does not contain a public key"), "{error}");
        assert!(output.stdout.is_empty(), "{output:?}");
    }
    std::fs::remove_dir_all(&folder).unwrap();
}

#[cfg(unix)]
#[test]
fn somebody_who_does_not_want_the_key_of_a_domain_gets_nothing() {
    let question = "looks like a domain. Fetch the public key from it? [y/N]: ";
    let args = ["encrypt", "text", "-k", DOMAIN, "-t", "secret"];
    for (answer, reason) in [("n", "--fetch=false"), ("y", "failed to fetch")] {
        let session = terminal::xipher(&args, &[(question, answer)], false);
        assert_eq!(session.status.code(), Some(1), "{}", session.screen);
        assert!(session.screen.contains(reason), "{}", session.screen);
        assert!(!session.screen.contains("XCT_"), "{}", session.screen);
    }
}

#[test]
fn a_password_may_look_like_something_else() {
    let address = format!("https://{DOMAIN}/key");
    for value in [DOMAIN, &address, "./no-such-file.xpk"] {
        let password = SecretKey::new_for_password(value.as_bytes()).unwrap();
        // All of the text arrives. A question would have taken its first line for the answer.
        let args = ["encrypt", "text", "--fetch=false", "-k", value, "-t", "-"];
        let output = xipher(&[&args[..], &["--json"]].concat(), SECRET);
        let answer: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let ciphertext = answer["encryptedText"].as_str().unwrap();
        let text = password.decrypt(ciphertext.as_bytes()).unwrap();
        assert_eq!(text, SECRET.as_bytes());
    }
}

#[test]
fn the_own_key_and_the_key_of_somebody_else_do_not_mix() {
    let alice = SecretKey::new().unwrap();
    let public_key = public_key_of(&alice);
    let link = format!("https://xipher.org/#{public_key}");
    let secret_key = alice.try_to_string().unwrap();
    for command in ["stream", "text"] {
        for key in [&public_key, &link, &secret_key, "./alice.xpk", DOMAIN, ""] {
            let output = xipher(&["encrypt", command, "--web-auth", "-k", key], SECRET);
            assert!(error_of(&output).contains("--web-auth cannot be used"));
        }
        let output = xipher(&["encrypt", command, "--web-auth", "--fetch"], SECRET);
        assert!(error_of(&output).contains("--web-auth cannot be used"));
    }
    let output = xipher(&["encrypt", "stream", "--fetch"], SECRET);
    assert!(error_of(&output).contains("--fetch needs the address"));
}
