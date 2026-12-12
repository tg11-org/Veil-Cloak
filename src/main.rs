//! `veil-cloak`: the Veil client and tunnel engine.
//!
//! This version validates configuration and checks the system. It cannot
//! create a tunnel yet, and it never changes network settings.

mod config;
mod host;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand};
use serde_json::{Value, json};

use crate::config::Config;

/// Version of the machine-readable output, defined in the Veil repository
/// (docs/protocols/component-contract.md).
const CONTRACT_VERSION: u32 = 1;
/// Exit status for features that do not exist yet (EX_UNAVAILABLE).
const EXIT_UNAVAILABLE: u8 = 69;

#[derive(Parser)]
#[command(
    name = "veil-cloak",
    version,
    about = "Cloak, the Veil client. This version cannot create a tunnel yet."
)]
struct Cli {
    /// Configuration file
    #[arg(
        long,
        short,
        global = true,
        env = "VEIL_CLOAK_CONFIG",
        default_value = "/etc/veil-cloak/cloak.toml"
    )]
    config: PathBuf,
    /// Print one JSON object instead of text
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Validate the configuration
    Check,
    /// Check what this system provides, without changing anything
    Doctor,
    /// [unavailable] Start the tunnel (Phase 2)
    Up,
    /// [unavailable] Stop the tunnel (Phase 2)
    Down,
    /// Show the tunnel state
    Status,
    /// Show version information
    Version,
}

struct Report {
    exit: u8,
    text: String,
    data: Value,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let report = execute(&cli).unwrap_or_else(|error| Report {
        exit: 1,
        text: String::new(),
        data: json!({ "error": format!("{error:#}") }),
    });
    if cli.json {
        let envelope = json!({
            "contract_version": CONTRACT_VERSION,
            "component": "cloak",
            "ok": report.exit == 0,
            "data": report.data,
        });
        println!("{envelope}");
    } else {
        if !report.text.is_empty() {
            println!("{}", report.text.trim_end());
        }
        if let Some(error) = report.data["error"].as_str() {
            eprintln!("veil-cloak: {error}");
        }
    }
    ExitCode::from(report.exit)
}

fn execute(cli: &Cli) -> Result<Report> {
    Ok(match cli.command {
        Command::Check => {
            let blocked = Config::load(&cli.config)?.families_to_block();
            let mut text = format!("{} is valid", cli.config.display());
            for family in &blocked {
                text.push_str(&format!(
                    "\nnote: {family} is not fully routed through the tunnel; with the kill switch it is blocked outside it"
                ));
            }
            Report {
                exit: 0,
                text,
                data: json!({ "valid": true, "not_fully_routed": blocked }),
            }
        }
        Command::Doctor => {
            let checks = host::checks();
            let text = checks
                .iter()
                .map(|check| {
                    let mark = if check.ok { "ok   " } else { "FAIL " };
                    format!("{mark} {}: {}\n", check.check, check.detail)
                })
                .collect();
            Report {
                exit: u8::from(checks.iter().any(|check| !check.ok)),
                text,
                data: json!({ "checks": checks }),
            }
        }
        Command::Up | Command::Down => Report {
            exit: EXIT_UNAVAILABLE,
            text: String::new(),
            data: json!({
                "error": "tunnels are not implemented yet; they are planned for phase 2",
                "unavailable": true,
            }),
        },
        Command::Status => Report {
            exit: 0,
            text: "no tunnel; this version cannot create one".into(),
            data: json!({
                "version": env!("CARGO_PKG_VERSION"),
                "state": "not-implemented",
            }),
        },
        Command::Version => Report {
            exit: 0,
            text: format!("veil-cloak {}", env!("CARGO_PKG_VERSION")),
            data: json!({
                "version": env!("CARGO_PKG_VERSION"),
                "config_schema_version": config::SCHEMA_VERSION,
            }),
        },
    })
}
