//! The standard output is for results, and everything else goes to the standard error. So a pipe or a file never gets a
//! question or a note.

mod common;
#[cfg(unix)]
mod terminal;

use common::error_of;
use xipher::SecretKey;

const MESSAGE: &str = "first line\nsecond line";
const PASSWORD: &str = "correct horse battery staple";

fn run(args: &[&str], input: &str, secret: Option<&str>) -> (String, String) {
    let output = common::xipher(args, input.as_bytes(), secret);
    assert!(output.status.success(), "{args:?}: {output:?}");
    let text = |bytes| String::from_utf8(bytes).unwrap();
    (text(output.stdout), text(output.stderr))
}

fn is_ciphertext(text: &str) -> bool {
    text.strip_prefix("XCT_").is_some_and(|rest| {
        rest.bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    })
}

#[test]
fn a_text_goes_through_two_pipes() {
    let (sealed, notes) = run(&["encrypt", "text", "-t", "-"], MESSAGE, Some(PASSWORD));
    assert!(
        is_ciphertext(sealed.strip_suffix('\n').unwrap()),
        "{sealed}"
    );
    assert!(notes.starts_with("Using XIPHER_SECRET"), "{notes}");

    let decrypt = ["decrypt", "text", "-c", "-"];
    let opened = (format!("{MESSAGE}\n"), String::new());
    assert_eq!(run(&decrypt, &sealed, Some(PASSWORD)), opened);

    // Mail programs break long lines.
    let sealed = sealed.trim();
    let link = format!("https://xipher.org/#{sealed}");
    for text in [sealed, &link] {
        let (start, end) = text.split_at(60);
        for broken in [
            format!("{start}\n{end}"),
            format!("\r\n  {start}\r\n  {end}\r\n\r\n"),
        ] {
            assert_eq!(run(&decrypt, &broken, Some(PASSWORD)), opened);
            let direct = ["decrypt", "text", "-c", &broken];
            assert_eq!(run(&direct, "", Some(PASSWORD)), opened);
        }
    }
    let empty = common::xipher(&decrypt, b"", Some(PASSWORD));
    assert!(error_of(&empty).contains("invalid ciphertext"));
}

#[test]
fn a_file_gets_the_new_keys_and_nothing_else_is_missing() {
    let (keys, notes) = run(&["keygen", "--auto"], "", None);
    let line = |label: &str| {
        let mut lines = keys.lines();
        lines.find_map(|line| line.strip_prefix(label)).unwrap()
    };
    let key = SecretKey::parse_secret_key_str(line("Secret Key: ")).unwrap();
    let public_key = key.public_key(true).unwrap().try_to_string().unwrap();
    assert_eq!(line("Public Key: "), public_key);
    assert!(!keys.contains("Keep this") && !keys.contains("safe to share"));
    assert!(notes.contains("Keep this") && notes.contains("safe to share"));
}

#[test]
fn a_file_command_says_where_the_result_is() {
    let folder = std::env::temp_dir().join(format!("xipher-output-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("a.txt"), MESSAGE).unwrap();
    let run = |args: &[&str]| {
        let output = common::xipher_in(&folder, args, b"", Some(PASSWORD));
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let encrypt = ["encrypt", "file", "--overwrite", "-f", "a.txt"];
    for _ in 0..2 {
        assert_eq!(run(&encrypt), "Encrypted file: a.txt.xipher\n");
    }
    let decrypt = ["decrypt", "file", "--overwrite", "-f", "a.txt.xipher"];
    assert_eq!(run(&decrypt), "Decrypted file: a.txt\n");
    std::fs::remove_dir_all(&folder).unwrap();
}

#[cfg(unix)]
#[test]
fn questions_do_not_get_into_the_result() {
    let password = SecretKey::new_for_password(PASSWORD.as_bytes()).unwrap();
    let sealed = password.encrypt(MESSAGE.as_bytes(), true, true).unwrap();
    let sealed = String::from_utf8(sealed).unwrap();
    let session = terminal::xipher(
        &["decrypt", "text", "-c", &sealed],
        &[("Enter a password or secret key: ", PASSWORD)],
        true,
    );
    assert!(session.status.success(), "{}", session.screen);
    assert_eq!(session.piped, format!("{MESSAGE}\n"));
    assert!(!session.screen.contains(MESSAGE), "{}", session.screen);

    let questions = [
        ("key, or password: ", PASSWORD),
        ("Confirm password: ", PASSWORD),
        ("Enter text to encrypt: ", "a secret"),
    ];
    let session = terminal::xipher(&["encrypt", "text"], &questions, true);
    let sealed = session.piped.strip_suffix('\n').unwrap();
    assert!(is_ciphertext(sealed), "{sealed}");
    assert_eq!(password.decrypt(sealed.as_bytes()).unwrap(), b"a secret");

    // Somebody who looks at it gets a link, too.
    let session = terminal::xipher(&["encrypt", "text"], &questions, false);
    let (_, shown) = session.screen.split_once("Encrypted text: ").unwrap();
    let lines: Vec<_> = shown.lines().collect();
    assert!(is_ciphertext(lines[0]), "{shown}");
    let link = format!("Encrypted text URL: https://xipher.org/#{}", lines[0]);
    let note = "This encrypted text is safe to share over any medium.";
    assert_eq!(lines[1..], [&link, note]);
}
