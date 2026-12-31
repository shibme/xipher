//! Runs the command line in a terminal, like a person would do it.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::Duration;

pub struct Session {
    pub status: ExitStatus,
    /// What somebody sees.
    pub screen: String,
    /// What a pipe or a file gets, if the output doesn't go to the terminal.
    #[allow(dead_code)] // Not all of the tests need it.
    pub piped: String,
}

/// Waits for each of the questions, and answers it.
pub fn xipher(args: &[&str], answers: &[(&str, &str)], is_piped: bool) -> Session {
    let (mut own, mut other) = (0, 0);
    // SAFETY: both descriptors are new, and each of them gets exactly one owner.
    let (mut own, other) = unsafe {
        use std::ptr::null_mut;
        let result = libc::openpty(&mut own, &mut other, null_mut(), null_mut(), null_mut());
        assert_eq!(result, 0);
        (File::from_raw_fd(own), OwnedFd::from_raw_fd(other))
    };
    let mut command = Command::new(env!("CARGO_BIN_EXE_xipher"));
    command
        .args(args)
        .env_remove("XIPHER_SECRET")
        .env("PATH", "")
        .stdin(other.try_clone().unwrap())
        .stderr(other.try_clone().unwrap())
        .stdout(if is_piped {
            // Nobody but the command may hold this end, or the session never ends.
            drop(other);
            Stdio::piped()
        } else {
            other.into()
        });
    // SAFETY: after a fork, both calls are allowed, and nothing else happens here.
    unsafe {
        command.pre_exec(|| {
            libc::setsid();
            libc::ioctl(0, libc::TIOCSCTTY as _, 0);
            Ok(())
        })
    };
    let mut child = command.spawn().unwrap();
    // It holds the other end of the terminal, which has to be closed when the command ends.
    drop(command);

    let (sender, output) = mpsc::channel();
    let mut screen_of_child = own.try_clone().unwrap();
    std::thread::spawn(move || {
        let mut part = [0; 4096];
        while let Ok(length @ 1..) = screen_of_child.read(&mut part) {
            let _ = sender.send(part[..length].to_vec());
        }
    });
    let mut screen = String::new();
    let mut seen = 0;
    let mut answers = answers.iter().peekable();
    loop {
        match output.recv_timeout(Duration::from_secs(60)) {
            Ok(part) => screen.push_str(&String::from_utf8_lossy(&part)),
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = child.kill();
                panic!("{args:?} still waits for something: {screen}");
            }
        }
        while let Some((question, answer)) = answers.peek()
            && let Some(position) = screen[seen..].find(question)
        {
            seen += position + question.len();
            own.write_all(format!("{answer}\n").as_bytes()).unwrap();
            answers.next();
        }
    }
    assert!(answers.next().is_none(), "{args:?}: {screen}");
    let ended = child.wait_with_output().unwrap();
    Session {
        status: ended.status,
        screen: screen.replace("\r\n", "\n"),
        piped: String::from_utf8(ended.stdout).unwrap(),
    }
}
