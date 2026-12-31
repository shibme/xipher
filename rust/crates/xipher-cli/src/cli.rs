use clap::{ArgAction, Parser, Subcommand};
use clap_complete::Shell;

const SECRET_OR_QUESTION: &str = "The password or secret key comes from the variable XIPHER_SECRET. If it isn't set, Xipher asks for it.";

#[derive(Parser, Debug)]
#[command(
    name = "xipher",
    about = "Xipher is a collection of cryptographic primitives for key/password-based asymmetric encryption, with post-quantum cryptography support.",
    disable_version_flag = true
)]
pub struct Cli {
    /// Output in JSON format
    #[arg(long, short = 'j', global = true, num_args = 0..=1, default_missing_value = "true", value_name = "true|false", hide_possible_values = true, hide_default_value = true, default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub json: bool,
    /// Show version info
    #[arg(long, short = 'v', num_args = 0..=1, default_missing_value = "true", value_name = "true|false", hide_possible_values = true, hide_default_value = true, default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub version: bool,
    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Show version information
    Version,
    /// Generate a key pair, or derive a public key from a password/secret key
    #[command(after_help = SECRET_OR_QUESTION)]
    Keygen(KeygenArgs),
    /// Encrypt data
    #[command(aliases = ["encr", "enc", "en", "e"])]
    Encrypt(EncryptArgs),
    /// Decrypt data
    #[command(aliases = ["decr", "dec", "de", "d"])]
    Decrypt(DecryptArgs),
    /// Run the Xipher Key Management Service (XKMS)
    #[command(hide = true)]
    Kms(KmsArgs),
    /// Generate the autocompletion script for the specified shell
    Completion(CompletionArgs),
}

#[derive(Parser, Debug)]
pub struct KeygenArgs {
    /// Skip the password policy check
    #[arg(long = "ignore-password-policy", num_args = 0..=1, default_missing_value = "true", value_name = "true|false", hide_possible_values = true, hide_default_value = true, default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub ignore_password_policy: bool,
    /// Path to write the public key file
    #[arg(long = "public-key-file", short = 'p')]
    pub public_key_file: Option<String>,
    /// Auto-generate a secret key
    #[arg(long, short = 'a', num_args = 0..=1, default_missing_value = "true", value_name = "true|false", hide_possible_values = true, hide_default_value = true, default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub auto: bool,
    /// Use quantum-safe hybrid cryptography (X25519 + ML-KEM-1024); on by default
    #[arg(long = "quantum-safe", short = 'q', num_args = 0..=1, default_value_t = true, default_missing_value = "true", value_name = "true|false", hide_possible_values = true, hide_default_value = true, require_equals = true, action = ArgAction::Set)]
    pub quantum_safe: bool,
    /// Use only X25519, for a short public key that is less safe
    #[arg(long, short = 'e', num_args = 0..=1, default_missing_value = "true", value_name = "true|false", hide_possible_values = true, hide_default_value = true, default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub ecc: bool,
}

#[derive(Parser, Debug)]
pub struct EncryptArgs {
    /// Public key, secret key, a file with a public key, or a URL/domain serving one (default: the variable XIPHER_SECRET)
    #[arg(long, short = 'k', global = true)]
    pub key: Option<String>,
    /// Fetch the public key from the URL or domain in --key; with --fetch=false, the value is a key or a password
    #[arg(long, global = true, num_args = 0..=1, default_missing_value = "true", value_name = "true|false", hide_possible_values = true, hide_default_value = true, require_equals = true, action = ArgAction::Set)]
    pub fetch: Option<bool>,
    /// Skip the password policy check
    #[arg(long = "ignore-password-policy", global = true, num_args = 0..=1, default_missing_value = "true", value_name = "true|false", hide_possible_values = true, hide_default_value = true, default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub ignore_password_policy: bool,
    #[command(subcommand)]
    pub cmd: Option<EncryptCmd>,
}

#[derive(Subcommand, Debug)]
pub enum EncryptCmd {
    /// Encrypt a text string
    #[command(
        aliases = ["txt", "t", "string", "str", "s"],
        after_help = "In a pipe or a file, the output is nothing but the ciphertext. Notes and questions go to stderr."
    )]
    Text(EncryptTextArgs),
    /// Encrypt a file
    #[command(alias = "f")]
    File(EncryptFileArgs),
    /// Encrypt data from stdin to stdout
    Stream(EncryptStreamArgs),
}

#[derive(Parser, Debug)]
pub struct EncryptTextArgs {
    /// Text to encrypt (use '-' to read from stdin)
    #[arg(long, short = 't')]
    pub text: Option<String>,
    /// Get your own key from the browser
    #[arg(long = "web-auth", short = 'w', num_args = 0..=1, default_missing_value = "true", value_name = "true|false", hide_possible_values = true, hide_default_value = true, default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub web_auth: bool,
    /// Base URL of the Xipher web app to use for --web-auth (default: https://xipher.org)
    #[arg(long = "xipher-url")]
    pub xipher_url: Option<String>,
}

#[derive(Parser, Debug)]
pub struct EncryptFileArgs {
    /// Overwrite the file if it exists
    #[arg(long, num_args = 0..=1, default_missing_value = "true", value_name = "true|false", hide_possible_values = true, hide_default_value = true, default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub overwrite: bool,
    /// Encode output as xipher text
    #[arg(long = "xiphertext", num_args = 0..=1, default_missing_value = "true", value_name = "true|false", hide_possible_values = true, hide_default_value = true, default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub xiphertext: bool,
    /// Path to the input file
    #[arg(long = "file", short = 'f')]
    pub file: String,
    /// Path to the output file
    #[arg(long = "out", short = 'o')]
    pub out: Option<String>,
    /// Compress data before encryption
    #[arg(long, num_args = 0..=1, default_missing_value = "true", value_name = "true|false", hide_possible_values = true, hide_default_value = true, default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub compress: bool,
    /// Get your own key from the browser
    #[arg(long = "web-auth", short = 'w', num_args = 0..=1, default_missing_value = "true", value_name = "true|false", hide_possible_values = true, hide_default_value = true, default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub web_auth: bool,
    /// Base URL of the Xipher web app to use for --web-auth (default: https://xipher.org)
    #[arg(long = "xipher-url")]
    pub xipher_url: Option<String>,
}

#[derive(Parser, Debug)]
pub struct EncryptStreamArgs {
    /// Compress data before encryption
    #[arg(long, num_args = 0..=1, default_missing_value = "true", value_name = "true|false", hide_possible_values = true, hide_default_value = true, default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub compress: bool,
    /// Encode output as xipher text
    #[arg(long = "xiphertext", num_args = 0..=1, default_missing_value = "true", value_name = "true|false", hide_possible_values = true, hide_default_value = true, default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub xiphertext: bool,
    /// Get your own key from the browser
    #[arg(long = "web-auth", short = 'w', num_args = 0..=1, default_missing_value = "true", value_name = "true|false", hide_possible_values = true, hide_default_value = true, default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub web_auth: bool,
    /// Base URL of the Xipher web app to use for --web-auth (default: https://xipher.org)
    #[arg(long = "xipher-url")]
    pub xipher_url: Option<String>,
}

#[derive(Parser, Debug)]
pub struct DecryptArgs {
    #[command(subcommand)]
    pub cmd: Option<DecryptCmd>,
}

#[derive(Subcommand, Debug)]
pub enum DecryptCmd {
    /// Decrypt an encrypted text string
    #[command(aliases = ["txt", "t", "string", "str", "s"], after_help = SECRET_OR_QUESTION)]
    Text(DecryptTextArgs),
    /// Decrypt an encrypted file
    #[command(alias = "f", after_help = SECRET_OR_QUESTION)]
    File(DecryptFileArgs),
    /// Decrypt data from stdin to stdout
    #[command(
        after_help = "The password or secret key has to be in the variable XIPHER_SECRET, unless you use --web-auth."
    )]
    Stream(DecryptStreamArgs),
}

#[derive(Parser, Debug)]
pub struct DecryptTextArgs {
    /// Ciphertext to decrypt, or a link that contains it (use '-' to read from stdin)
    #[arg(long = "ciphertext", short = 'c')]
    pub ciphertext: String,
    /// Get your own key from the browser
    #[arg(long = "web-auth", short = 'w', num_args = 0..=1, default_missing_value = "true", value_name = "true|false", hide_possible_values = true, hide_default_value = true, default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub web_auth: bool,
    /// Base URL of the Xipher web app to use for --web-auth (default: https://xipher.org)
    #[arg(long = "xipher-url")]
    pub xipher_url: Option<String>,
}

#[derive(Parser, Debug)]
pub struct DecryptFileArgs {
    /// Overwrite the file if it exists
    #[arg(long, num_args = 0..=1, default_missing_value = "true", value_name = "true|false", hide_possible_values = true, hide_default_value = true, default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub overwrite: bool,
    /// Path to the input file
    #[arg(long = "file", short = 'f')]
    pub file: String,
    /// Path to the output file
    #[arg(long = "out", short = 'o')]
    pub out: Option<String>,
    /// Get your own key from the browser
    #[arg(long = "web-auth", short = 'w', num_args = 0..=1, default_missing_value = "true", value_name = "true|false", hide_possible_values = true, hide_default_value = true, default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub web_auth: bool,
    /// Base URL of the Xipher web app to use for --web-auth (default: https://xipher.org)
    #[arg(long = "xipher-url")]
    pub xipher_url: Option<String>,
}

#[derive(Parser, Debug)]
pub struct DecryptStreamArgs {
    /// Get your own key from the browser
    #[arg(long = "web-auth", short = 'w', num_args = 0..=1, default_missing_value = "true", value_name = "true|false", hide_possible_values = true, hide_default_value = true, default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub web_auth: bool,
    /// Base URL of the Xipher web app to use for --web-auth (default: https://xipher.org)
    #[arg(long = "xipher-url")]
    pub xipher_url: Option<String>,
}

#[derive(Parser, Debug)]
pub struct KmsArgs {
    /// Path to the XKMS YAML configuration file
    #[arg(long, short = 'c')]
    pub config: Option<String>,
}

#[derive(Parser, Debug)]
pub struct CompletionArgs {
    /// The shell that you use
    #[arg(value_enum)]
    pub shell: Shell,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{Command, CommandFactory};

    #[test]
    fn every_option_says_what_it_does() {
        fn check(command: &Command) {
            for option in command.get_arguments() {
                let name = option.get_id();
                assert!(option.get_help().is_some(), "{command}: {name}");
            }
            command.get_subcommands().for_each(check);
        }
        check(&Cli::command());
    }
}
