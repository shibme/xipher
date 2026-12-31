//! The variable `XIPHER_SECRET` answers the question for a key. It has to mean the same in every command, so that whatever
//! somebody encrypts with it can also be decrypted with it.

mod common;
#[cfg(unix)]
mod terminal;

use common::error_of;
use serde_json::Value;
use std::path::PathBuf;
use xipher::SecretKey;

const PASSWORD: &str = "Correct_Horse_42!";
const MESSAGE: &str = "first line\nsecond line\n";

fn run(args: &[&str], input: &[u8], secret: &str) -> Vec<u8> {
    let output = common::xipher(args, input, Some(secret));
    assert!(output.status.success(), "{args:?}: {output:?}");
    output.stdout
}

/// Runs a command with `--json`, and returns one part of its answer.
fn ask(args: &[&str], secret: &str, name: &str) -> String {
    let answer: Value = serde_json::from_slice(&run(args, b"", secret)).unwrap();
    answer[name].as_str().unwrap_or_default().into()
}

fn new_folder(name: &str) -> PathBuf {
    let folder = std::env::temp_dir().join(format!("xipher-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    folder
}

fn new_secret_key() -> String {
    SecretKey::new().unwrap().try_to_string().unwrap()
}

#[test]
fn every_command_means_the_same_secret() {
    let folder = new_folder("secret");
    let file = folder.join("report.txt");
    std::fs::write(&file, MESSAGE).unwrap();
    let (path, sealed) = (
        file.to_str().unwrap(),
        format!("{}.xipher", file.to_str().unwrap()),
    );
    let key = new_secret_key();
    for (written, read) in [
        (key.clone(), key.clone()),
        // Files and Kubernetes secrets often end with a line break.
        (format!("{key}\n"), key.clone()),
        (key.clone(), format!("{key}\r\n")),
        (format!("{PASSWORD}\n"), PASSWORD.into()),
        (PASSWORD.into(), format!("{PASSWORD}\n")),
    ] {
        let encrypt = ["encrypt", "text", "--json", "-t", MESSAGE];
        let text = ask(&encrypt, &written, "encryptedText");
        let decrypt = ["decrypt", "text", "--json", "-c", &text];
        assert_eq!(ask(&decrypt, &read, "decryptedText"), MESSAGE);

        let stream = run(&["encrypt", "stream"], MESSAGE.as_bytes(), &written);
        let opened = run(&["decrypt", "stream"], &stream, &read);
        assert_eq!(opened, MESSAGE.as_bytes());

        run(
            &["encrypt", "file", "--overwrite", "-f", path],
            b"",
            &written,
        );
        std::fs::remove_file(&file).unwrap();
        run(&["decrypt", "file", "-f", &sealed], b"", &read);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), MESSAGE);

        let public_key = ask(&["keygen", "--json"], &written, "publicKey");
        let text = ask(
            &[&encrypt[..], &["-k", &public_key]].concat(),
            "",
            "encryptedText",
        );
        let decrypt = ["decrypt", "text", "--json", "-c", &text];
        assert_eq!(ask(&decrypt, &read, "decryptedText"), MESSAGE);
    }
    std::fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn it_says_where_the_key_comes_from() {
    let key = new_secret_key();
    let said = |args: &[&str]| {
        let output = common::xipher(args, b"", Some(&key));
        String::from_utf8(output.stderr).unwrap()
    };
    assert!(said(&["keygen"]).starts_with("Derived from the secret in XIPHER_SECRET.\n"));
    assert_eq!(
        ask(&["keygen", "--json"], &key, "derivedFrom"),
        "XIPHER_SECRET"
    );
    let text = said(&["encrypt", "text", "-t", MESSAGE]);
    assert!(text.starts_with("Using XIPHER_SECRET, because there is no --key.\n"));
}

#[test]
fn whatever_somebody_chooses_counts_more() {
    let (own, alice) = (new_secret_key(), SecretKey::new().unwrap());
    let public_key = alice.public_key(false).unwrap().try_to_string().unwrap();
    let args = ["encrypt", "text", "-t", MESSAGE, "-k", &public_key];
    let output = common::xipher(&args, b"", Some(&own));
    assert!(output.stderr.is_empty(), "{output:?}");
    let text = output.stdout.trim_ascii_end();
    assert_eq!(alice.decrypt(text).unwrap(), MESSAGE.as_bytes());

    let answer: Value =
        serde_json::from_slice(&run(&["keygen", "--auto", "--json"], b"", &own)).unwrap();
    assert!(answer["secretKey"].as_str().unwrap() != own && answer["derivedFrom"].is_null());
}

#[test]
fn a_bad_secret_is_refused() {
    let folder = new_folder("bad-secret");
    let file = folder.join("report.txt");
    std::fs::write(&file, MESSAGE).unwrap();
    let commands = [
        &["keygen"][..],
        &["encrypt", "text", "-t", MESSAGE],
        &["encrypt", "file", "-f", file.to_str().unwrap()],
    ];
    let refuse = |args: &[&str], secret: &str, reason: &str| {
        let output = common::xipher(args, b"", Some(secret));
        let error = error_of(&output);
        assert!(error.contains(reason), "{args:?}: {error}");
        assert!(!error.contains(secret.trim()), "nobody may see it: {error}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
    };
    for command in commands {
        refuse(
            command,
            "hunter2",
            "XIPHER_SECRET: the password is too short",
        );
        refuse(
            command,
            "Summer2026!",
            "XIPHER_SECRET: the password is easy",
        );
        refuse(command, "Summer2026!", "--ignore-password-policy");
        // For `decrypt`, the spaces would be a part of it.
        let spaces = format!(" {PASSWORD} ");
        let careless = [command, &["--ignore-password-policy"]].concat();
        refuse(&careless, &spaces, "starts or ends with a space");
    }
    assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 1);
    std::fs::remove_dir_all(&folder).unwrap();

    let weak = ["keygen", "--ignore-password-policy", "--json"];
    assert!(ask(&weak, "hunter2", "publicKey").starts_with("XPK_"));

    // Everybody knows a public key, so it must never become a password.
    let public_key = ask(&["keygen", "--json"], &new_secret_key(), "publicKey");
    for secret in [
        public_key.clone(),
        format!("https://xipher.org/#{public_key}"),
    ] {
        refuse(&weak, &secret, "contains a public key");
    }
}

/// Somebody who pastes only a part of a key must not get a password that others can guess.
#[test]
fn a_part_of_a_key_is_never_a_password() {
    let folder = new_folder("part");
    let file = folder.join("report.txt");
    std::fs::write(&file, MESSAGE).unwrap();
    let key = new_secret_key();
    let public_key = ask(&["keygen", "--json"], &key, "publicKey");
    let parts = [
        &key[..60],
        &key.to_lowercase(),
        &format!("{key}A"),
        &public_key[..1000],
        "XPK_",
        "xct_AAAA",
    ];
    for part in parts {
        for command in [
            &["keygen"][..],
            &["encrypt", "text", "-t", MESSAGE],
            &["encrypt", "file", "-f", file.to_str().unwrap()],
            &["encrypt", "stream"],
        ] {
            let args = [command, &["--ignore-password-policy"]].concat();
            let output = common::xipher(&args, MESSAGE.as_bytes(), Some(part));
            let error = error_of(&output);
            assert!(error.starts_with("XIPHER_SECRET: "), "{args:?}: {error}");
            assert!(!error.contains(part), "nobody may see it: {error}");
            assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        }
    }
    assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 1);
    std::fs::remove_dir_all(&folder).unwrap();

    // Up to version 2.2.0, some commands accepted it. What they have encrypted can still be read.
    let part = &key[..60];
    let password = SecretKey::new_for_password(part.as_bytes()).unwrap();
    let old = password.encrypt(MESSAGE.as_bytes(), true, true).unwrap();
    let opened = run(&["decrypt", "stream"], &old, part);
    assert_eq!(opened, MESSAGE.as_bytes());
}

#[test]
fn a_password_in_an_option_is_not_better_than_others() {
    let folder = new_folder("option");
    let file = folder.join("report.txt");
    std::fs::write(&file, MESSAGE).unwrap();
    let path = file.to_str().unwrap();
    let text = ["encrypt", "text", "-t", MESSAGE];
    let file = ["encrypt", "file", "--overwrite", "-f", path];
    let encrypt = |command: &[&str], more: &[&str], password: &str| {
        let args = [command, &["--fetch=false", "-k", password], more].concat();
        common::xipher(&args, MESSAGE.as_bytes(), None)
    };
    for command in [&text[..], &file] {
        for (weak, reason) in [("hunter2", "too short"), ("Password1!", "easy to guess")] {
            let error = error_of(&encrypt(command, &[], weak));
            assert!(error.contains(reason) && !error.contains(weak), "{error}");
            assert!(error.contains("--ignore-password-policy"), "{error}");
            let careless = encrypt(command, &["--ignore-password-policy"], weak);
            assert!(careless.status.success(), "{careless:?}");
        }
        // Whoever uses it for `decrypt` would have to leave the spaces out.
        let error = error_of(&encrypt(command, &[], &format!("{PASSWORD} ")));
        assert!(error.contains("ends with a space"), "{error}");
        for good in [PASSWORD, "correct horse battery staple"] {
            assert!(encrypt(command, &[], good).status.success(), "{good}");
        }
    }
    std::fs::remove_dir_all(&folder).unwrap();

    // Nobody may lose a backup because of a weak password.
    let from_option = encrypt(&["encrypt", "stream"], &[], "hunter2").stdout;
    let from_variable = run(&["encrypt", "stream"], MESSAGE.as_bytes(), "hunter2");
    for sealed in [from_option, from_variable] {
        let opened = run(&["decrypt", "stream"], &sealed, "hunter2");
        assert_eq!(opened, MESSAGE.as_bytes());
    }
}

#[cfg(unix)]
#[test]
fn an_answer_is_as_good_as_the_variable() {
    let key = new_secret_key();
    let public_key = ask(&["keygen", "--json", "--ecc"], &key, "publicKey");
    let keygen = &["keygen", "--ignore-password-policy"][..];
    let encrypt = &["encrypt", "text", "--ignore-password-policy", "-t", "text"][..];
    for (args, answer, result) in [
        (keygen, &key[..60], "not complete"),
        (encrypt, &key[..60], "not complete"),
        (keygen, &public_key, "contains a public key"),
        (keygen, &key, "Public Key: XPK_"),
        (encrypt, &key, "Encrypted text: XCT_"),
        (encrypt, &public_key, "Encrypted text: XCT_"),
    ] {
        let session = terminal::xipher(args, &[("password", answer)], false);
        assert!(session.screen.contains(result), "{}", session.screen);
        assert_eq!(session.status.success(), result.contains(": "));
    }

    let encrypt = ["encrypt", "text", "-t", "text"];
    for args in [&["keygen"][..], &encrypt] {
        let screen = terminal::xipher(args, &[("password", "Password1!")], false).screen;
        assert!(screen.contains("easy to guess"), "{screen}");
        let words = "correct horse battery staple";
        let answers = [("password", words), ("Confirm password", words)];
        let session = terminal::xipher(args, &answers, false);
        assert!(session.status.success(), "{}", session.screen);
    }
}

#[test]
fn an_error_says_what_to_do_about_the_output_file() {
    let folder = new_folder("output");
    let (file, sealed) = (folder.join("report.txt"), folder.join("sealed"));
    std::fs::write(&file, MESSAGE).unwrap();
    let (path, sealed) = (file.to_str().unwrap(), sealed.to_str().unwrap());
    let key = new_secret_key();
    let refuse = |args: &[&str], advice: &str| {
        let error = error_of(&common::xipher(args, b"", Some(&key)));
        assert!(error.contains(advice), "{args:?}: {error}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), MESSAGE);
    };
    let encrypt = ["encrypt", "file", "-f", path, "-o", sealed];
    run(&encrypt, b"", &key);
    refuse(&encrypt, "--overwrite");
    refuse(
        &["decrypt", "file", "-f", sealed, "-o", path],
        "--overwrite",
    );
    // Without .xipher at the end, there is no name to guess.
    refuse(&["decrypt", "file", "-f", sealed], "--out");
    std::fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn an_empty_file_comes_back() {
    let folder = new_folder("empty");
    let file = folder.join("empty.txt");
    let path = file.to_str().unwrap();
    let sealed = format!("{path}.xipher");
    let key = new_secret_key();
    std::fs::write(&file, "").unwrap();
    run(&["encrypt", "file", "-f", path], b"", &key);

    std::fs::remove_file(&file).unwrap();
    run(&["decrypt", "file", "-f", &sealed], b"", &key);
    assert_eq!(std::fs::read(&file).unwrap(), b"");

    // It also takes the place of a file with something in it.
    std::fs::write(&file, MESSAGE).unwrap();
    run(
        &["decrypt", "file", "--overwrite", "-f", &sealed],
        b"",
        &key,
    );
    assert_eq!(std::fs::read(&file).unwrap(), b"");
    std::fs::remove_dir_all(&folder).unwrap();
}

#[cfg(unix)]
#[test]
fn if_there_is_nobody_to_ask_an_error_says_what_to_do() {
    for (args, advice) in [
        (&["keygen"][..], "--auto"),
        (&["encrypt", "text", "-t", MESSAGE], "--key"),
        (
            &["encrypt", "text", "--fetch=false", "-k", PASSWORD],
            "--text",
        ),
        (&["decrypt", "text", "-c", "XCT_AAAA"], "--web-auth"),
    ] {
        // Pipelines set a variable to nothing if they don't know the secret.
        for secret in [None, Some("")] {
            let output = common::xipher(args, b"", secret);
            let error = error_of(&output);
            assert!(error.contains("there is no terminal"), "{args:?}: {error}");
            assert!(error.contains(advice), "{args:?}: {error}");
            assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        }
    }
    // An address is something that the variable doesn't contain.
    let fetch = ["encrypt", "text", "--fetch", "-t", MESSAGE];
    let output = common::xipher(&fetch, b"", Some(PASSWORD));
    assert!(error_of(&output).contains("there is no terminal"));
}
