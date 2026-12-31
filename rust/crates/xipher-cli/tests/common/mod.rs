//! Runs the command line like a script would do it: nobody is there to answer questions.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

/// `secret` is what the variable `XIPHER_SECRET` contains.
pub fn xipher(args: &[&str], input: &[u8], secret: Option<&str>) -> Output {
    xipher_in(Path::new("."), args, input, secret)
}

pub fn xipher_in(folder: &Path, args: &[&str], input: &[u8], secret: Option<&str>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_xipher"));
    command
        .args(args)
        .current_dir(folder)
        .env_remove("XIPHER_SECRET")
        // Without it, a mistake with --web-auth can't open a browser.
        .env("PATH", "")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(secret) = secret {
        command.env("XIPHER_SECRET", secret);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Otherwise it could still ask on the terminal of whoever runs the tests.
        // SAFETY: after a fork, `setsid` is allowed, and nothing else happens here.
        unsafe {
            command.pre_exec(|| {
                libc::setsid();
                Ok(())
            })
        };
    }
    let mut child = command.spawn().unwrap();
    // It may end before it has read everything.
    let _ = child.stdin.take().unwrap().write_all(input);
    child.wait_with_output().unwrap()
}

pub fn error_of(output: &Output) -> String {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    String::from_utf8_lossy(&output.stderr).to_string()
}
