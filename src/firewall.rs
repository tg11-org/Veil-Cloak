//! The nftables rules: kill switch, DNS leak prevention and anti-spoofing.
//!
//! All rules live in one table that only Cloak uses. Other tables are never
//! read or changed. A packet must be accepted by every table, so other
//! firewalls can block more, but cannot undo what Cloak blocks.

use std::fmt::Write as _;

use anyhow::{Context, Result};

use crate::config::Config;
use crate::sys;

pub const TABLE: &str = "veil_cloak";
/// Marks WireGuard's own encrypted packets, and names the routing table.
pub const MARK: u32 = 0x7665;

const LAN_V4: &str =
    "{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 }";
const LAN_V6: &str = "{ fe80::/10, fc00::/7, ff00::/8 }";

/// DHCP and neighbor discovery. Without them, the device loses its address on
/// the local network. They do not leave the local link.
const LINK_LOCAL: &str = "    udp sport 68 udp dport 67 accept
    ip6 daddr ff02::1:2 udp sport 546 udp dport 547 accept
    icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept
";

/// The keyword and text form of an address, for nftables.
fn family(v4: bool) -> &'static str {
    if v4 { "ip" } else { "ip6" }
}

fn address_set<'a>(addresses: impl Iterator<Item = &'a std::net::IpAddr>) -> String {
    let list: Vec<_> = addresses.map(ToString::to_string).collect();
    format!("{{ {} }}", list.join(", "))
}

/// Every value written here is a parsed address, a number or a validated
/// name, so configuration text cannot add rules.
pub fn render(config: &Config) -> Result<String> {
    let tunnel = &config.interface.name;
    let endpoint = config.peer.endpoint;
    let mut out = String::new();

    // Declaring, deleting and defining the table in one transaction replaces
    // it without a moment in which no rules are active.
    writeln!(out, "table inet {TABLE}")?;
    writeln!(out, "delete table inet {TABLE}")?;
    writeln!(out, "table inet {TABLE} {{")?;

    writeln!(out, "  chain prerouting {{")?;
    writeln!(
        out,
        "    type filter hook prerouting priority raw; policy accept;"
    )?;
    // Others on the local network must not be able to reach, or probe for,
    // the address that this device has inside the tunnel.
    for address in &config.interface.addresses {
        writeln!(
            out,
            "    iifname != {{ \"lo\", \"{tunnel}\" }} {} daddr {} drop",
            family(address.addr().is_ipv4()),
            address.addr()
        )?;
    }
    writeln!(out, "  }}")?;

    writeln!(out, "  chain output {{")?;
    writeln!(
        out,
        "    type filter hook output priority filter; policy accept;"
    )?;
    writeln!(out, "    oifname \"lo\" accept")?;
    writeln!(
        out,
        "    meta mark {MARK:#x} {} daddr {} udp dport {} accept",
        family(endpoint.is_ipv4()),
        endpoint.ip(),
        endpoint.port()
    )?;
    if config.dns.block_other_dns {
        if let Some(user) = &config.dns.local_resolver_user {
            writeln!(
                out,
                "    oifname \"{tunnel}\" meta skuid \"{user}\" meta l4proto {{ tcp, udp }} th dport 53 accept"
            )?;
        }
        for v4 in [true, false] {
            let mut servers = config
                .dns
                .servers
                .iter()
                .filter(|s| s.is_ipv4() == v4)
                .peekable();
            if servers.peek().is_some() {
                writeln!(
                    out,
                    "    oifname \"{tunnel}\" {} daddr {} meta l4proto {{ tcp, udp }} th dport 53 accept",
                    family(v4),
                    address_set(servers)
                )?;
            }
        }
        writeln!(
            out,
            "    meta l4proto {{ tcp, udp }} th dport 53 counter reject"
        )?;
    }
    writeln!(out, "    oifname \"{tunnel}\" accept")?;
    if config.protection.kill_switch {
        out.push_str(LINK_LOCAL);
        if config.protection.allow_lan {
            writeln!(out, "    ip daddr {LAN_V4} accept")?;
            writeln!(out, "    ip6 daddr {LAN_V6} accept")?;
        }
        writeln!(out, "    counter reject with icmpx admin-prohibited")?;
    } else {
        for family in config.families_to_block() {
            writeln!(out, "    meta nfproto {family} counter reject")?;
        }
    }
    writeln!(out, "  }}")?;

    // Containers and virtual machines: their packets are forwarded, and never
    // pass the output chain.
    writeln!(out, "  chain forward {{")?;
    writeln!(
        out,
        "    type filter hook forward priority filter; policy accept;"
    )?;
    if config.dns.block_other_dns {
        for v4 in [true, false] {
            let mut servers = config
                .dns
                .servers
                .iter()
                .filter(|s| s.is_ipv4() == v4 && !s.is_loopback())
                .peekable();
            if servers.peek().is_some() {
                writeln!(
                    out,
                    "    oifname \"{tunnel}\" {} daddr {} meta l4proto {{ tcp, udp }} th dport 53 accept",
                    family(v4),
                    address_set(servers)
                )?;
            }
        }
        writeln!(
            out,
            "    meta l4proto {{ tcp, udp }} th dport 53 counter drop"
        )?;
    }
    if config.protection.kill_switch {
        writeln!(out, "    oifname \"{tunnel}\" accept")?;
        writeln!(
            out,
            "    iifname \"{tunnel}\" ct state established,related accept"
        )?;
        writeln!(out, "    counter drop")?;
    } else {
        for family in config.families_to_block() {
            writeln!(out, "    meta nfproto {family} counter drop")?;
        }
    }
    writeln!(out, "  }}")?;

    // The gateway accepts only this device's tunnel addresses, so forwarded
    // traffic has to use them.
    writeln!(out, "  chain postrouting {{")?;
    writeln!(
        out,
        "    type nat hook postrouting priority srcnat; policy accept;"
    )?;
    for address in &config.interface.addresses {
        writeln!(
            out,
            "    oifname \"{tunnel}\" {} saddr != {} masquerade",
            family(address.addr().is_ipv4()),
            address.addr()
        )?;
    }
    writeln!(out, "  }}")?;
    writeln!(out, "}}")?;
    Ok(out)
}

pub fn apply(config: &Config) -> Result<()> {
    sys::run_with_input("nft", &["-f", "-"], &render(config)?)
        .map(drop)
        .context("cannot load the firewall rules")
}

/// Blocks everything except loopback and what keeps the local link working.
/// For when the configuration cannot be used, so nothing here depends on it.
pub fn block_all() -> Result<()> {
    let rules = format!(
        "table inet {TABLE} {{
  chain output {{
    type filter hook output priority filter; policy accept;
    oifname \"lo\" accept
{LINK_LOCAL}    counter reject with icmpx admin-prohibited
  }}
  chain forward {{
    type filter hook forward priority filter; policy accept;
    counter drop
  }}
}}
"
    );
    sys::run_with_input("nft", &["-f", "-"], &rules)
        .map(drop)
        .context("cannot load the firewall rules")
}

/// Has the kernel check the rules without loading them.
pub fn check(config: &Config) -> Result<()> {
    sys::run_with_input("nft", &["-c", "-f", "-"], &render(config)?)
        .map(drop)
        .context("the kernel does not accept the firewall rules")
}

pub fn is_active() -> bool {
    sys::succeeds("nft", &["list", "table", "inet", TABLE])
}

pub fn remove() -> Result<()> {
    let script = format!("table inet {TABLE}\ndelete table inet {TABLE}\n");
    sys::run_with_input("nft", &["-f", "-"], &script)
        .map(drop)
        .context("cannot remove the firewall rules")
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../config/cloak.toml");

    fn rendered(changes: &[(&str, &str)]) -> String {
        let mut text = EXAMPLE.to_owned();
        for (from, to) in changes {
            assert!(text.contains(from), "{from}");
            text = text.replace(from, to);
        }
        render(&Config::parse(&text).unwrap()).unwrap()
    }

    fn chain<'a>(rules: &'a str, name: &str) -> Vec<&'a str> {
        let start = rules.find(&format!("chain {name} {{")).unwrap();
        let body = &rules[start..];
        body[..body.find("\n  }").unwrap()]
            .lines()
            .skip(2)
            .map(str::trim)
            .collect()
    }

    #[test]
    fn kill_switch_ends_with_a_reject() {
        let rules = rendered(&[]);
        assert_eq!(
            *chain(&rules, "output").last().unwrap(),
            "counter reject with icmpx admin-prohibited"
        );
        assert_eq!(*chain(&rules, "forward").last().unwrap(), "counter drop");
        assert!(!rules.contains("192.168.0.0/16"));
    }

    #[test]
    fn dns_is_rejected_before_the_tunnel_is_accepted() {
        let rules = rendered(&[]);
        let output = chain(&rules, "output");
        let position = |text: &str| output.iter().position(|line| line.contains(text)).unwrap();
        assert!(position("th dport 53 counter reject") < position("oifname \"veil0\" accept"));
        assert!(position("10.77.0.1") < position("th dport 53 counter reject"));
    }

    #[test]
    fn lan_access_does_not_include_dns() {
        let rules = rendered(&[("allow_lan = false", "allow_lan = true")]);
        let output = chain(&rules, "output");
        let position = |text: &str| output.iter().position(|line| line.contains(text)).unwrap();
        assert!(position("th dport 53 counter reject") < position("192.168.0.0/16"));
    }

    #[test]
    fn uncovered_family_is_blocked_without_the_kill_switch() {
        let rules = rendered(&[
            ("kill_switch = true", "kill_switch = false"),
            (", \"::/0\"]", "]"),
            (", \"fd77::1\"]", "]"),
        ]);
        assert!(chain(&rules, "output").contains(&"meta nfproto ipv6 counter reject"));
        assert!(chain(&rules, "forward").contains(&"meta nfproto ipv6 counter drop"));
    }
}
