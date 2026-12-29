use clap::{ArgAction, Parser, Subcommand};
use clap_complete::Shell;

#[derive(Parser, Debug)]
#[command(
    name = "xipher",
    about = "Xipher is a collection of cryptographic primitives for key/password-based asymmetric encryption, with post-quantum cryptography support.",
    disable_version_flag = true
)]
pub struct Cli {
    #[arg(long, short = 'j', global = true, num_args = 0..=1, default_missing_value = "true", default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub json: bool,
    #[arg(long, short = 'v', num_args = 0..=1, default_missing_value = "true", default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub version: bool,
    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Show version information
    Version,
    /// Generate a key pair, or derive a public key from a password/secret key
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
    #[arg(long = "ignore-password-policy", num_args = 0..=1, default_missing_value = "true", default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub ignore_password_policy: bool,
    #[arg(long = "public-key-file", short = 'p')]
    pub public_key_file: Option<String>,
    #[arg(long, short = 'a', num_args = 0..=1, default_missing_value = "true", default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub auto: bool,
    #[arg(long = "quantum-safe", short = 'q', num_args = 0..=1, default_value_t = true, default_missing_value = "true", require_equals = true, action = ArgAction::Set)]
    pub quantum_safe: bool,
    #[arg(long, short = 'e', num_args = 0..=1, default_missing_value = "true", default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub ecc: bool,
}

#[derive(Parser, Debug)]
pub struct EncryptArgs {
    #[arg(long, short = 'k', global = true)]
    pub key: Option<String>,
    /// Whether `--key` is an address. Without it, only somebody who can answer decides what a domain means.
    #[arg(long, global = true, num_args = 0..=1, default_missing_value = "true", require_equals = true, action = ArgAction::Set)]
    pub fetch: Option<bool>,
    #[arg(long = "ignore-password-policy", global = true, num_args = 0..=1, default_missing_value = "true", default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub ignore_password_policy: bool,
    #[command(subcommand)]
    pub cmd: Option<EncryptCmd>,
}

#[derive(Subcommand, Debug)]
pub enum EncryptCmd {
    /// Encrypt a text string
    #[command(aliases = ["txt", "t", "string", "str", "s"])]
    Text(EncryptTextArgs),
    /// Encrypt a file
    #[command(alias = "f")]
    File(EncryptFileArgs),
    /// Encrypt data from stdin to stdout
    Stream(EncryptStreamArgs),
}

#[derive(Parser, Debug)]
pub struct EncryptTextArgs {
    #[arg(long, short = 't')]
    pub text: Option<String>,
    #[arg(long = "web-auth", short = 'w', num_args = 0..=1, default_missing_value = "true", default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub web_auth: bool,
    #[arg(long = "xipher-url")]
    pub xipher_url: Option<String>,
}

#[derive(Parser, Debug)]
pub struct EncryptFileArgs {
    #[arg(long, num_args = 0..=1, default_missing_value = "true", default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub overwrite: bool,
    #[arg(long = "xiphertext", num_args = 0..=1, default_missing_value = "true", default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub xiphertext: bool,
    #[arg(long = "file", short = 'f')]
    pub file: String,
    #[arg(long = "out", short = 'o')]
    pub out: Option<String>,
    #[arg(long, num_args = 0..=1, default_missing_value = "true", default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub compress: bool,
    #[arg(long = "web-auth", short = 'w', num_args = 0..=1, default_missing_value = "true", default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub web_auth: bool,
    #[arg(long = "xipher-url")]
    pub xipher_url: Option<String>,
}

#[derive(Parser, Debug)]
pub struct EncryptStreamArgs {
    #[arg(long, num_args = 0..=1, default_missing_value = "true", default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub compress: bool,
    #[arg(long = "xiphertext", num_args = 0..=1, default_missing_value = "true", default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub xiphertext: bool,
    #[arg(long = "web-auth", short = 'w', num_args = 0..=1, default_missing_value = "true", default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub web_auth: bool,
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
    #[command(aliases = ["txt", "t", "string", "str", "s"])]
    Text(DecryptTextArgs),
    /// Decrypt an encrypted file
    #[command(alias = "f")]
    File(DecryptFileArgs),
    /// Decrypt data from stdin to stdout
    Stream(DecryptStreamArgs),
}

#[derive(Parser, Debug)]
pub struct DecryptTextArgs {
    #[arg(long = "ciphertext", short = 'c')]
    pub ciphertext: String,
    #[arg(long = "web-auth", short = 'w', num_args = 0..=1, default_missing_value = "true", default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub web_auth: bool,
    #[arg(long = "xipher-url")]
    pub xipher_url: Option<String>,
}

#[derive(Parser, Debug)]
pub struct DecryptFileArgs {
    #[arg(long, num_args = 0..=1, default_missing_value = "true", default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub overwrite: bool,
    #[arg(long = "file", short = 'f')]
    pub file: String,
    #[arg(long = "out", short = 'o')]
    pub out: Option<String>,
    #[arg(long = "web-auth", short = 'w', num_args = 0..=1, default_missing_value = "true", default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub web_auth: bool,
    #[arg(long = "xipher-url")]
    pub xipher_url: Option<String>,
}

#[derive(Parser, Debug)]
pub struct DecryptStreamArgs {
    #[arg(long = "web-auth", short = 'w', num_args = 0..=1, default_missing_value = "true", default_value_t = false, require_equals = true, action = ArgAction::Set)]
    pub web_auth: bool,
    #[arg(long = "xipher-url")]
    pub xipher_url: Option<String>,
}

#[derive(Parser, Debug)]
pub struct KmsArgs {
    #[arg(long, short = 'c')]
    pub config: Option<String>,
}

#[derive(Parser, Debug)]
pub struct CompletionArgs {
    #[arg(value_enum)]
    pub shell: Shell,
}
