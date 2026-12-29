//! A domain in `--key` could be an address or a password. Taking an address for a password encrypts with something that
//! everybody can guess, so the command line must never do that on its own.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output, Stdio};
use xipher::SecretKey;

const DOMAIN: &str = "no-such-domain.example.com";
const SECRET: &str = "first line\nsecond line\n";

/// Runs the command line like a script would do it: nobody is there to answer questions.
fn xipher(args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_xipher"))
        .args(args)
        .env_remove("XIPHER_SECRET")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // It may end before it has read everything.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait_with_output().unwrap()
}

fn error_of(output: &Output) -> String {
    assert_eq!(output.status.code(), Some(1));
    String::from_utf8_lossy(&output.stderr).to_string()
}

/// A website with a public key at the well-known path. Returns its address.
fn publish(secret_key: &SecretKey) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let public_key = secret_key
        .public_key(true)
        .unwrap()
        .try_to_string()
        .unwrap();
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

#[test]
fn an_address_never_becomes_a_password_on_its_own() {
    let folder = std::env::temp_dir().join(format!("xipher-addresses-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let file = folder.join("report.txt");
    std::fs::write(&file, SECRET).unwrap();
    let path = file.to_str().unwrap();

    for args in [
        &["encrypt", "stream", "-k", DOMAIN][..],
        &["encrypt", "text", "-k", DOMAIN, "-t", "-"],
        &["encrypt", "text", "-k", DOMAIN, "-t", "secret"],
        &["encrypt", "file", "-k", DOMAIN, "-f", path],
    ] {
        let output = xipher(args, SECRET);
        let error = error_of(&output);
        assert!(error.contains("--fetch=false"), "{args:?}: {error}");
        assert!(!error.contains(DOMAIN), "it could be a password: {error}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
    }
    assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 1);
    std::fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn a_password_may_look_like_a_domain() {
    let password = SecretKey::new_for_password(DOMAIN.as_bytes()).unwrap();
    // All of the text arrives. A question would have taken its first line for the answer.
    let output = xipher(
        &[
            "encrypt",
            "text",
            "--fetch=false",
            "-k",
            DOMAIN,
            "-t",
            "-",
            "--json",
        ],
        SECRET,
    );
    let answer: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let ciphertext = answer["encryptedText"].as_str().unwrap();
    assert_eq!(
        password.decrypt(ciphertext.as_bytes()).unwrap(),
        SECRET.as_bytes()
    );
}

#[test]
fn the_own_key_and_the_key_of_somebody_else_do_not_mix() {
    let alice = SecretKey::new()
        .unwrap()
        .public_key(false)
        .unwrap()
        .try_to_string()
        .unwrap();
    for command in ["stream", "text"] {
        let output = xipher(&["encrypt", command, "--web-auth", "-k", &alice], SECRET);
        assert!(error_of(&output).contains("--web-auth cannot be used"));
        let output = xipher(
            &["encrypt", command, "--web-auth", "--fetch", "-k", DOMAIN],
            SECRET,
        );
        assert!(error_of(&output).contains("--web-auth cannot be used"));
    }
    let output = xipher(&["encrypt", "stream", "--fetch"], SECRET);
    assert!(error_of(&output).contains("--fetch needs the address"));
}
