//! `veil-cloak`: the Veil client and tunnel engine.
//!
//! `up` blocks traffic outside the tunnel and then connects. `down` restores
//! the original network settings. See docs/design.md.

#[cfg(not(target_os = "linux"))]
compile_error!("veil-cloak currently supports Linux only");

mod config;
mod dns;
mod firewall;
mod host;
mod leaktest;
mod sys;
mod tunnel;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};

use crate::config::Config;

/// Version of the machine-readable output, defined in the Veil repository
/// (docs/protocols/component-contract.md).
const CONTRACT_VERSION: u32 = 1;
/// Exit status for features that do not exist yet (EX_UNAVAILABLE).
const EXIT_UNAVAILABLE: u8 = 69;
const GATEWAY_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Parser)]
#[command(
    name = "veil-cloak",
    version,
    about = "Cloak, the Veil VPN client with a kill switch"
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
    /// Block traffic outside the tunnel, then connect
    Up {
        /// Do not wait for the gateway to answer. WireGuard keeps trying
        #[arg(long)]
        no_wait: bool,
        /// Block all traffic if this fails for any reason, such as a mistake
        /// in the configuration. "veil-cloak down" ends that
        #[arg(long)]
        fail_closed: bool,
    },
    /// Apply a changed configuration, while traffic stays blocked
    Reconnect,
    /// Disconnect and restore the original network settings
    Down {
        /// Restore them even if the configuration says to stay blocked
        #[arg(long)]
        restore: bool,
    },
    /// Show the tunnel state
    Status,
    /// Capture packets to verify that nothing leaves outside the tunnel
    ///
    /// Sends a DNS query for example.com through the tunnel, and probes to
    /// documentation addresses that must not leave it.
    LeakTest,
    /// Create a private key file and print the public key for the gateway
    Genkey {
        /// File to create. Uses interface.private_key_file when unset
        file: Option<PathBuf>,
    },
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
            let config = Config::load(&cli.config)?;
            let blocked = config.families_to_block();
            let mut text = format!("{} is valid", cli.config.display());
            for family in &blocked {
                text.push_str(&format!(
                    "\nnote: {family} is not fully routed through the tunnel; with the kill switch it is blocked outside it"
                ));
            }
            Report {
                exit: 0,
                text,
                data: json!({
                    "valid": true,
                    "not_fully_routed": blocked,
                    "settings": settings(&config),
                }),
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
        Command::Up {
            no_wait,
            fail_closed: true,
        } => {
            let open = Cli {
                command: Command::Up {
                    no_wait,
                    fail_closed: false,
                },
                config: cli.config.clone(),
                json: cli.json,
            };
            let failed = match execute(&open) {
                Ok(report) if report.exit == 0 => return Ok(report),
                Ok(report) => report.data["error"].as_str().unwrap_or_default().to_owned(),
                Err(error) => format!("{error:#}"),
            };
            tunnel::block().with_context(|| format!("{failed}; traffic is NOT blocked"))?;
            anyhow::bail!("{failed}; all traffic stays blocked until \"veil-cloak down\"")
        }
        Command::Up {
            no_wait,
            fail_closed: false,
        } => {
            let config = Config::load(&cli.config)?;
            if config.families_to_block().len() == 2 {
                return Ok(Report {
                    exit: EXIT_UNAVAILABLE,
                    text: String::new(),
                    data: json!({
                        "error": "only full tunnels work in this version; \
                                  peer.allowed_ips needs 0.0.0.0/0 or ::/0",
                        "unavailable": true,
                    }),
                });
            }
            tunnel::up(&config)?;
            if no_wait {
                return Ok(Report {
                    exit: 0,
                    text: "the tunnel is set up; \"veil-cloak status\" shows whether the gateway answered".into(),
                    data: json!({ "state": "waiting" }),
                });
            }
            wait(&config)?
        }
        Command::Reconnect => {
            let config = Config::load(&cli.config)?;
            tunnel::reconnect(&config)?;
            wait(&config)?
        }
        Command::Down { restore } => {
            let notes = tunnel::down(restore)?;
            let mut text = "disconnected".to_owned();
            for note in &notes {
                text.push_str(&format!("\nnote: {note}"));
            }
            Report {
                exit: 0,
                text,
                data: json!({ "notes": notes }),
            }
        }
        Command::Status => status(cli)?,
        Command::LeakTest => {
            let config = Config::load(&cli.config)?;
            let state = tunnel::status()?.state;
            anyhow::ensure!(
                state == tunnel::Phase::Connected,
                "the leak test needs a connected tunnel; run \"veil-cloak status\""
            );
            let outcome = leaktest::run(&config)?;
            let passed = outcome.leaks.is_empty() && outcome.tunnel_packets > 0;
            let mut text = if outcome.tunnel_packets == 0 {
                "INCONCLUSIVE: no tunnel packets were captured".to_owned()
            } else if passed {
                format!(
                    "PASS: {} packets went to the gateway, and none left outside the tunnel",
                    outcome.tunnel_packets
                )
            } else {
                format!(
                    "FAIL: {} packets left outside the tunnel",
                    outcome.leaks.len()
                )
            };
            for leak in &outcome.leaks {
                text.push_str(&format!("\n  {leak}"));
            }
            Report {
                exit: u8::from(!passed),
                text,
                data: json!({ "passed": passed, "capture": outcome }),
            }
        }
        Command::Genkey { ref file } => {
            let file = match file {
                Some(file) => file.clone(),
                None => Config::load(&cli.config)?.interface.private_key_file,
            };
            let public = sys::generate_key(&file)?;
            Report {
                exit: 0,
                text: format!("created {}\npublic key: {public}", file.display()),
                data: json!({ "private_key_file": file, "public_key": public }),
            }
        }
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

/// Reports the result of `up` and `reconnect`.
fn wait(config: &Config) -> Result<Report> {
    if tunnel::wait_for_gateway(config, GATEWAY_TIMEOUT)? {
        return Ok(Report {
            exit: 0,
            text: "connected".into(),
            data: json!({ "state": "connected" }),
        });
    }
    let blocked = if config.protection.kill_switch {
        "traffic stays blocked until it does"
    } else {
        "traffic goes nowhere until it does"
    };
    anyhow::bail!(
        "the tunnel is set up, but the gateway {} did not answer; {blocked}, or until you run \
         \"veil-cloak down\"",
        config.peer.endpoint
    )
}

fn status(cli: &Cli) -> Result<Report> {
    let status = tunnel::status()?;
    let mut data = serde_json::to_value(&status)?;
    data["version"] = json!(env!("CARGO_PKG_VERSION"));
    // The settings of an unreadable file are unknown, but the state is not.
    if let Ok(config) = Config::load(&cli.config) {
        data["settings"] = settings(&config);
    }
    let mut text = format!("state: {}", data["state"].as_str().unwrap_or_default());
    for key in [
        "firewall_active",
        "interface",
        "endpoint",
        "seconds_since_handshake",
        "received_bytes",
        "sent_bytes",
    ] {
        if !data[key].is_null() {
            let value = data[key]
                .as_str()
                .map_or_else(|| data[key].to_string(), Into::into);
            text.push_str(&format!("\n{}: {value}", key.replace('_', " ")));
        }
    }
    Ok(Report {
        exit: u8::from(status.state == tunnel::Phase::Damaged),
        text,
        data,
    })
}

/// The configured protection, for `veilctl` to compare with a profile.
fn settings(config: &Config) -> Value {
    let blocked = config.families_to_block();
    json!({
        "endpoint": config.peer.endpoint,
        "kill_switch": config.protection.kill_switch,
        "ipv4": !blocked.contains(&"ipv4"),
        "ipv6": !blocked.contains(&"ipv6"),
        "restore_network_on_disconnect": config.protection.restore_network_on_disconnect,
        "intercept_standard_dns": config.dns.block_other_dns,
        "dns_servers": config.dns.servers,
    })
}
