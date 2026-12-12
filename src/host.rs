//! Read-only checks for what the operating system provides.

use std::path::Path;

use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct Check {
    pub check: &'static str,
    pub ok: bool,
    pub detail: String,
}

impl Check {
    fn new(check: &'static str, found: bool, yes: &str, no: &str) -> Self {
        Self {
            check,
            ok: found,
            detail: if found { yes } else { no }.to_owned(),
        }
    }
}

pub fn checks() -> Vec<Check> {
    if !cfg!(target_os = "linux") {
        return vec![Check {
            check: "operating system",
            ok: false,
            detail: "only Linux is planned for the first release".into(),
        }];
    }
    vec![
        Check::new(
            "WireGuard",
            wireguard_available(),
            "supported by this kernel",
            "no kernel support found; it needs Linux 5.6 or the wireguard module",
        ),
        Check::new(
            "nftables",
            in_path("nft"),
            "nft is installed",
            "nft was not found; install nftables",
        ),
        Check::new(
            "iproute2",
            in_path("ip"),
            "ip is installed",
            "ip was not found; install iproute2",
        ),
    ]
}

/// Looks for the module as loaded, built in, or available to load.
fn wireguard_available() -> bool {
    if Path::new("/sys/module/wireguard").exists() {
        return true;
    }
    let Ok(release) = std::fs::read_to_string("/proc/sys/kernel/osrelease") else {
        return false;
    };
    let modules = Path::new("/lib/modules").join(release.trim());
    ["modules.builtin", "modules.dep"].iter().any(|file| {
        std::fs::read_to_string(modules.join(file)).is_ok_and(|text| text.contains("/wireguard.ko"))
    })
}

pub fn in_path(program: &str) -> bool {
    // Administrative tools are often missing from an ordinary user's PATH.
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain(["/usr/sbin".into(), "/sbin".into()])
        .any(|dir| dir.join(program).is_file())
}
