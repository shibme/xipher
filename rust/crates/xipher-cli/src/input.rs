//! Questions, and what somebody answers. They never go to the standard output, because that is only for results.

use std::io::{self, Read};

pub(crate) fn get_visible_input(prompt: &str) -> Result<String, String> {
    if !prompt.is_empty() {
        eprint!("{prompt}");
    }
    let mut input = String::new();
    let n = io::stdin()
        .read_line(&mut input)
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Err("unexpected EOF".into());
    }
    Ok(input.trim_end_matches(&['\r', '\n'][..]).to_string())
}

pub(crate) fn confirm_input(prompt: &str) -> bool {
    eprint!("{prompt} [y/N]: ");
    let mut response = String::new();
    if io::stdin().read_line(&mut response).is_err() {
        return false;
    }
    let response = response.trim().to_lowercase();
    response == "y" || response == "yes"
}

/// Asks for something that nobody else should see. `otherwise` says what to do if there is nobody to ask.
pub(crate) fn get_hidden_input(prompt: &str, otherwise: &str) -> Result<Vec<u8>, String> {
    // The question would only end up in the output of a script.
    #[cfg(unix)]
    if std::fs::File::open("/dev/tty").is_err() {
        return Err(format!("there is no terminal to ask for it. {otherwise}"));
    }
    eprint!("[Hidden] {prompt}");
    let input = rpassword::read_password().map_err(|e| format!("{e}. {otherwise}"))?;
    eprintln!();
    Ok(input.into_bytes())
}

pub(crate) fn read_stdin_to_end() -> Result<Vec<u8>, String> {
    let mut input = Vec::new();
    io::stdin()
        .read_to_end(&mut input)
        .map_err(|e| e.to_string())?;
    Ok(input)
}
