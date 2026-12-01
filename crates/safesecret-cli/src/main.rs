#![forbid(unsafe_code)]

use std::io::{self, Write};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use safesecret_core::MasterKey;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "safesecret",
    version,
    about = "Cross-platform local secret vault"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a master key and display it exactly once.
    Init,
    /// Validate a master-key encoding without storing it.
    VerifyKey,
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Init => init(),
        Command::VerifyKey => verify_key(),
    }
}

fn init() -> Result<()> {
    eprintln!("SafeSecret cannot recover your master key.");
    eprintln!("Losing it permanently destroys access to encrypted secrets.\n");
    eprint!("Type exactly 'I UNDERSTAND' to continue: ");
    io::stderr().flush()?;

    let mut confirmation = String::new();
    io::stdin().read_line(&mut confirmation)?;
    if confirmation.trim() != "I UNDERSTAND" {
        bail!("initialization cancelled");
    }

    let key = MasterKey::generate().context("could not generate master key")?;
    let displayed = Zeroizing::new(key.expose_once()?);

    println!("\nMaster key (shown once; SafeSecret will not store it):");
    println!("{}", displayed.as_str());
    println!("\nRecord it securely, then clear terminal scrollback if needed.");
    Ok(())
}

fn verify_key() -> Result<()> {
    let encoded =
        Zeroizing::new(rpassword::prompt_password("Master key: ").context("could not read key")?);
    MasterKey::parse(encoded.as_str()).context("invalid SafeSecret key")?;
    println!("Key encoding and checksum are valid.");
    Ok(())
}
