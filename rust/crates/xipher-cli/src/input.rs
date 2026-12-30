use std::io::{self, Read, Write};

pub(crate) const PWD_SPECIAL_CHARS: &str = "!@#$%^&*()_+=";
pub(crate) const PWD_LENGTH: usize = 10;

pub(crate) fn pwd_check(password: &str) -> Result<(), String> {
    let mut upp = false;
    let mut low = false;
    let mut num = false;
    let mut sym = false;
    let mut tot = 0usize;
    for ch in password.chars() {
        if ch.is_uppercase() {
            upp = true;
            tot += 1;
        } else if ch.is_lowercase() {
            low = true;
            tot += 1;
        } else if ch.is_numeric() {
            num = true;
            tot += 1;
        } else if PWD_SPECIAL_CHARS.contains(ch) {
            sym = true;
            tot += 1;
        } else {
            return Err(err_invalid_password());
        }
    }
    if !(upp && low && num && sym && tot >= PWD_LENGTH) {
        return Err(err_invalid_password());
    }
    Ok(())
}

fn err_invalid_password() -> String {
    format!(
        "password must be at least {PWD_LENGTH} characters long and include an uppercase letter, a lowercase letter, a number, and one of: {PWD_SPECIAL_CHARS}"
    )
}

pub(crate) fn get_visible_input(prompt: &str) -> Result<String, String> {
    if !prompt.is_empty() {
        print!("{prompt}");
        let _ = io::stdout().flush();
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
    print!("{prompt} [y/N]: ");
    let _ = io::stdout().flush();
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
    print!("[Hidden] {prompt}");
    let _ = io::stdout().flush();
    let input = rpassword::read_password().map_err(|e| format!("{e}. {otherwise}"))?;
    println!();
    Ok(input.into_bytes())
}

pub(crate) fn get_password_or_secret_key_from_user(
    confirm: bool,
    ignore_policy_check: bool,
    otherwise: &str,
) -> Result<Vec<u8>, String> {
    let password_or_secret_key = get_hidden_input("Enter a password or secret key: ", otherwise)?;
    let as_str = String::from_utf8_lossy(&password_or_secret_key).to_string();
    if xipher::SecretKey::is_secret_key_str(&as_str) {
        return Ok(password_or_secret_key);
    }
    if !ignore_policy_check {
        pwd_check(&as_str)?;
    }
    if confirm {
        let confirm_password = get_hidden_input("Confirm password or secret key: ", otherwise)?;
        if password_or_secret_key != confirm_password {
            return Err("passwords do not match".into());
        }
    }
    Ok(password_or_secret_key)
}

pub(crate) fn read_stdin_to_end() -> Result<Vec<u8>, String> {
    let mut input = Vec::new();
    io::stdin()
        .read_to_end(&mut input)
        .map_err(|e| e.to_string())?;
    Ok(input)
}
