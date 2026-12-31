mod cli;
mod commands;
mod fileio;
mod input;
mod key;
mod password;
mod util;
mod webauth;

use clap::Parser;

use crate::cli::{Cli, Commands};
use crate::commands::{decrypt, encrypt, keygen, kms};
use crate::util::{print_subcommand_help, show_version_info};

fn main() {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let code = match err.kind() {
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion => 0,
                _ => 1,
            };
            let _ = err.print();
            std::process::exit(code);
        }
    };
    let json_format = cli.json;
    if cli.version {
        show_version_info(json_format);
        return;
    }
    match cli.command {
        None => {
            let mut cmd = <Cli as clap::CommandFactory>::command();
            let _ = cmd.print_help();
            println!();
        }
        Some(Commands::Version) => show_version_info(json_format),
        Some(Commands::Keygen(args)) => keygen(args, json_format),
        Some(Commands::Encrypt(args)) => {
            if args.cmd.is_none() {
                print_subcommand_help("encrypt");
            } else {
                encrypt(args, json_format);
            }
        }
        Some(Commands::Decrypt(args)) => {
            if args.cmd.is_none() {
                print_subcommand_help("decrypt");
            } else {
                decrypt(args, json_format);
            }
        }
        Some(Commands::Kms(args)) => kms(args),
        Some(Commands::Completion(args)) => {
            let mut cmd = <Cli as clap::CommandFactory>::command();
            clap_complete::generate(args.shell, &mut cmd, "xipher", &mut std::io::stdout());
        }
    }
}
