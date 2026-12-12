//! The versioned `cloak.toml` configuration and its validation.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(title = "Cloak configuration (cloak.toml), schema version 1")]
pub struct Config {
    /// Must be 1.
    pub schema_version: u32,
    pub interface: Interface,
    pub peer: Peer,
    #[serde(default)]
    pub protection: Protection,
    pub dns: Dns,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Interface {
    /// Name of the tunnel interface, at most 15 characters.
    #[serde(default = "default_interface")]
    pub name: String,
    /// This device's addresses inside the tunnel.
    #[schemars(with = "Vec<String>")]
    pub addresses: Vec<IpNet>,
    /// File that holds the WireGuard private key. Keys never go in this file.
    pub private_key_file: PathBuf,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
}

fn default_interface() -> String {
    "veil0".into()
}

/// WireGuard over IPv6 adds 80 bytes to each packet: 1500 - 80.
fn default_mtu() -> u16 {
    1420
}

/// The Relay gateway.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    /// WireGuard public key, in base64.
    pub public_key: String,
    /// Gateway address. An IP address, because resolving a name would need
    /// DNS before the tunnel exists.
    pub endpoint: SocketAddr,
    /// Networks to route through the tunnel. Full tunnel uses 0.0.0.0/0 and ::/0.
    #[schemars(with = "Vec<String>")]
    pub allowed_ips: Vec<IpNet>,
    /// Seconds between keepalive packets. 0 turns them off.
    #[serde(default)]
    pub persistent_keepalive: u16,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct Protection {
    /// Block traffic outside the tunnel whenever the tunnel is not up.
    pub kill_switch: bool,
    /// Keep the local network reachable while the kill switch is active.
    pub allow_lan: bool,
    /// Restore the previous network settings after an intentional disconnect.
    pub restore_network_on_disconnect: bool,
}

impl Default for Protection {
    fn default() -> Self {
        Self {
            kill_switch: true,
            allow_lan: false,
            restore_network_on_disconnect: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Dns {
    /// DNS servers, normally Umbra. Each must be loopback or inside the tunnel.
    pub servers: Vec<IpAddr>,
    /// Block conventional DNS (port 53) to any other server.
    #[serde(default = "default_true")]
    pub block_other_dns: bool,
    /// User that runs a resolver on this device, such as "veil-umbra". Needed
    /// when a loopback server is listed, so that the resolver itself may send
    /// DNS queries. They still have to use the tunnel.
    #[serde(default)]
    pub local_resolver_user: Option<String>,
}

fn default_true() -> bool {
    true
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("invalid configuration {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        #[derive(Deserialize)]
        struct Version {
            schema_version: Option<u32>,
        }
        let version: Version = toml::from_str(text)?;
        match version.schema_version {
            Some(SCHEMA_VERSION) => {}
            Some(other) => bail!(
                "schema_version {other} is not supported; this build supports {SCHEMA_VERSION}"
            ),
            None => bail!("schema_version is missing; set it to {SCHEMA_VERSION}"),
        }
        let config: Self = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<()> {
        let interface = &self.interface;
        check_interface_name(&interface.name)?;
        ensure!(
            !interface.addresses.is_empty(),
            "interface.addresses is empty"
        );
        ensure!(
            interface.private_key_file.is_absolute(),
            "interface.private_key_file must be an absolute path"
        );
        // 1280 is the smallest MTU that IPv6 permits.
        ensure!(
            (1280..=9000).contains(&interface.mtu),
            "interface.mtu must be between 1280 and 9000"
        );
        check_key(&self.peer.public_key).context("peer.public_key")?;
        ensure!(self.peer.endpoint.port() != 0, "peer.endpoint needs a port");
        ensure!(
            !self.peer.allowed_ips.is_empty(),
            "peer.allowed_ips is empty, so nothing would use the tunnel"
        );
        ensure!(!self.dns.servers.is_empty(), "dns.servers is empty");
        for server in &self.dns.servers {
            ensure!(
                server.is_loopback() || self.peer.allowed_ips.iter().any(|n| n.contains(server)),
                "DNS server {server} is outside the tunnel, so queries to it would leak"
            );
        }
        if let Some(user) = &self.dns.local_resolver_user {
            check_user_name(user).context("dns.local_resolver_user")?;
        }
        ensure!(
            !self.dns.block_other_dns
                || self.dns.local_resolver_user.is_some()
                || !self.dns.servers.iter().any(|server| server.is_loopback()),
            "dns.servers contains a loopback address; set dns.local_resolver_user to the user \
             that runs this resolver, or its own queries would be blocked"
        );
        Ok(())
    }

    /// Address families that have no route into the tunnel. Cloak must block
    /// these instead of letting them use the ordinary network.
    pub fn families_to_block(&self) -> Vec<&'static str> {
        let covers = |v4: bool| {
            self.peer
                .allowed_ips
                .iter()
                .any(|net| net.addr().is_ipv4() == v4 && net.prefix_len() == 0)
        };
        [("ipv4", true), ("ipv6", false)]
            .into_iter()
            .filter(|(_, v4)| !covers(*v4))
            .map(|(name, _)| name)
            .collect()
    }
}

/// Linux limits interface names to 15 bytes.
fn check_interface_name(name: &str) -> Result<()> {
    ensure!(
        (1..=15).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "interface name {name:?} must be 1 to 15 letters, digits, '-' or '_'"
    );
    Ok(())
}

fn check_user_name(name: &str) -> Result<()> {
    ensure!(
        (1..=32).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "{name:?} is not a valid user name"
    );
    Ok(())
}

/// Checks that the text is the canonical base64 form of 32 bytes.
pub fn check_key(key: &str) -> Result<()> {
    let body = key.strip_suffix('=').unwrap_or_default();
    ensure!(
        body.len() == 43
            && body
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
            // The last character carries only 4 bits, so its low 2 bits are 0.
            && body.ends_with(|c| "AEIMQUYcgkosw048".contains(c)),
        "not a WireGuard key (expected 44 base64 characters)"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../config/cloak.toml");

    fn error_after(from: &str, to: &str) -> String {
        assert!(EXAMPLE.contains(from), "{from}");
        format!(
            "{:#}",
            Config::parse(&EXAMPLE.replace(from, to)).unwrap_err()
        )
    }

    #[test]
    fn example_is_a_protected_full_tunnel() {
        let config = Config::parse(EXAMPLE).unwrap();
        assert!(config.protection.kill_switch);
        assert!(config.families_to_block().is_empty());
    }

    #[test]
    fn missing_address_family_must_be_blocked() {
        let text = EXAMPLE
            .replace(", \"::/0\"]", "]")
            .replace(", \"fd77::1\"]", "]");
        let config = Config::parse(&text).unwrap();
        assert_eq!(config.families_to_block(), ["ipv6"]);
    }

    #[test]
    fn rejects_dns_outside_the_tunnel() {
        let error = error_after(
            "allowed_ips = [\"0.0.0.0/0\", \"::/0\"]",
            "allowed_ips = [\"192.168.50.0/24\"]",
        );
        assert!(error.contains("would leak"));
    }

    #[test]
    fn rejects_bad_values() {
        assert!(error_after("schema_version = 1", "schema_version = 2").contains("not supported"));
        assert!(error_after("kill_switch", "kil_switch").contains("kil_switch"));
        assert!(error_after("\"veil0\"", "\"a name; reboot\"").contains("interface name"));
        assert!(error_after("mtu = 1420", "mtu = 500").contains("mtu"));
        // A host name would need DNS before the tunnel is up.
        assert!(
            error_after("203.0.113.10:51820", "relay.example:51820").contains("socket address")
        );
    }

    #[test]
    fn local_resolver_needs_its_user() {
        let servers = "servers = [\"10.77.0.1\", \"fd77::1\"]";
        assert!(error_after(servers, "servers = [\"127.0.0.1\"]").contains("local_resolver_user"));
        let user = "servers = [\"127.0.0.1\"]\nlocal_resolver_user = \"veil-umbra\"";
        Config::parse(&EXAMPLE.replace(servers, user)).unwrap();
        assert!(
            error_after(servers, &user.replace("veil-umbra", "x\\\" accept")).contains("user name")
        );
    }

    #[test]
    fn checks_public_keys() {
        let good = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";
        check_key(good).unwrap();
        for bad in ["", "abc=", &good[1..], &good.replace("8Dg=", "8Dh=")] {
            assert!(check_key(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn published_schema_is_current() {
        let generated = serde_json::to_string_pretty(&schemars::schema_for!(Config)).unwrap();
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/config/cloak.v1.schema.json");
        if std::env::var_os("UPDATE_SCHEMA").is_some() {
            std::fs::write(path, generated + "\n").unwrap();
            return;
        }
        let published = std::fs::read_to_string(path).unwrap().replace('\r', "");
        assert!(
            published.trim_end() == generated,
            "the published schema is stale; run: UPDATE_SCHEMA=1 cargo test"
        );
    }
}
