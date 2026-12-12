//! Points the system's DNS at the tunnel, and restores it afterwards.

use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::sys;

const RESOLV_CONF: &str = "/etc/resolv.conf";
/// Read by systemd-resolved when it starts. /run is empty after a reboot, so
/// this never outlives the tunnel.
const RESOLVED_DIR: &str = "/run/systemd/resolved.conf.d";
const RESOLVED_FILE: &str = "/run/systemd/resolved.conf.d/90-veil-cloak.conf";
/// The first line of Cloak's file. `restore` recognizes the file by it.
const HEADER: &str = "# Written by veil-cloak. \"veil-cloak down\" restores the previous file.\n";

/// How the system's DNS was configured before Cloak changed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind")]
pub enum Backup {
    /// systemd-resolved keeps settings for each interface, and forgets them
    /// when the tunnel interface disappears. Nothing needs restoring.
    Resolved,
    File {
        content: String,
    },
    Symlink {
        target: PathBuf,
    },
    Missing,
}

fn uses_resolved() -> bool {
    // Both stub-resolv.conf and resolv.conf of systemd-resolved live there.
    // Only the link is checked, because the file is missing early at boot.
    fs::read_link(RESOLV_CONF).is_ok_and(|target| {
        target
            .parent()
            .is_some_and(|dir| dir.ends_with("run/systemd/resolve"))
    })
}

fn resolved_is_running() -> bool {
    sys::succeeds("resolvectl", &["status"])
}

pub fn backup() -> Result<Backup> {
    if uses_resolved() {
        return Ok(Backup::Resolved);
    }
    backup_file()
}

fn backup_file() -> Result<Backup> {
    let path = Path::new(RESOLV_CONF);
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_symlink() => Ok(Backup::Symlink {
            target: fs::read_link(path)?,
        }),
        Ok(_) => Ok(Backup::File {
            content: fs::read_to_string(path).context("cannot read /etc/resolv.conf")?,
        }),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Backup::Missing),
        Err(error) => Err(error).context("cannot read /etc/resolv.conf"),
    }
}

fn own_content(config: &Config) -> String {
    let mut text = HEADER.to_owned();
    for server in &config.dns.servers {
        text.push_str(&format!("nameserver {server}\n"));
    }
    text
}

/// Makes the configured DNS servers the only ones that the system uses.
pub fn apply(config: &Config, backup: &Backup) -> Result<()> {
    if *backup == Backup::Resolved {
        let interface = &config.interface.name;
        let servers: Vec<_> = config.dns.servers.iter().map(ToString::to_string).collect();
        if !resolved_is_running() {
            // At boot, Cloak starts first.
            let text = format!(
                "[Resolve]\nDNS={}\nFallbackDNS=\nDomains=~.\n",
                servers.join(" ")
            );
            return fs::create_dir_all(RESOLVED_DIR)
                .and_then(|()| fs::set_permissions(RESOLVED_DIR, Permissions::from_mode(0o755)))
                .and_then(|()| fs::write(RESOLVED_FILE, text))
                // systemd-resolved runs as a user of its own.
                .and_then(|()| fs::set_permissions(RESOLVED_FILE, Permissions::from_mode(0o644)))
                .with_context(|| format!("cannot write {RESOLVED_FILE}"));
        }
        let mut args = vec!["dns", interface];
        args.extend(servers.iter().map(String::as_str));
        sys::run("resolvectl", &args)?;
        // "~." makes this interface responsible for every name.
        sys::run("resolvectl", &["domain", interface, "~."])?;
        sys::run("resolvectl", &["default-route", interface, "yes"])?;
        sys::run("resolvectl", &["flush-caches"])?;
        return Ok(());
    }
    if is_symlink() {
        fs::remove_file(RESOLV_CONF).context("cannot replace /etc/resolv.conf")?;
    }
    // Written in place, because the file can be a mount point in containers.
    fs::write(RESOLV_CONF, own_content(config)).context("cannot write /etc/resolv.conf")
}

fn is_symlink() -> bool {
    fs::symlink_metadata(RESOLV_CONF).is_ok_and(|metadata| metadata.is_symlink())
}

/// Restores the previous settings. Returns a note when another program has
/// replaced Cloak's file in the meantime, because that change is kept.
pub fn restore(backup: &Backup) -> Result<Option<String>> {
    if Path::new(RESOLVED_FILE).exists() {
        fs::remove_file(RESOLVED_FILE).with_context(|| format!("cannot remove {RESOLVED_FILE}"))?;
        // Must not wait: Cloak's own service is ordered before this one, so
        // systemd starts it only after this command has ended.
        sys::run(
            "systemctl",
            &[
                "--no-block",
                "try-reload-or-restart",
                "systemd-resolved.service",
            ],
        )?;
    }
    let path = Path::new(RESOLV_CONF);
    let current = backup_file()?;
    if *backup == Backup::Resolved || *backup == current {
        return Ok(None);
    }
    if !is_own(&current, backup) {
        return Ok(Some(
            "another program changed /etc/resolv.conf, so it was left as it is".into(),
        ));
    }
    let remove = || match current {
        Backup::Missing => Ok(()),
        _ => fs::remove_file(path),
    };
    match backup {
        Backup::Resolved => Ok(()),
        Backup::File { content } => fs::write(path, content),
        Backup::Symlink { target } => {
            remove().and_then(|()| std::os::unix::fs::symlink(target, path))
        }
        Backup::Missing => remove(),
    }
    .context("cannot restore /etc/resolv.conf")?;
    Ok(None)
}

/// Whether Cloak left the file in this state. That includes a write that was
/// cut short, either of Cloak's own text or of the original.
fn is_own(current: &Backup, original: &Backup) -> bool {
    match current {
        Backup::Missing => true,
        Backup::File { content } => {
            content.starts_with(HEADER)
                || HEADER.starts_with(content.as_str())
                || matches!(original, Backup::File { content: o } if o.starts_with(content.as_str()))
        }
        Backup::Symlink { .. } | Backup::Resolved => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_its_own_file() {
        let file = |content: &str| Backup::File {
            content: content.into(),
        };
        let original = file("nameserver 192.0.2.1\n");
        let own = format!("{HEADER}nameserver 10.77.0.1\n");
        for text in [own.as_str(), "", &HEADER[..9], "nameserver 1"] {
            assert!(is_own(&file(text), &original), "{text:?}");
        }
        assert!(is_own(&Backup::Missing, &original));
        assert!(!is_own(&file("nameserver 192.0.2.2\n"), &original));
        let link = Backup::Symlink {
            target: "/run/other".into(),
        };
        assert!(!is_own(&link, &original));
    }
}
