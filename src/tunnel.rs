//! Connects, disconnects and reports the tunnel.
//!
//! The kernel does all the work after `up`: WireGuard encrypts and reconnects,
//! policy routing selects the tunnel, and nftables blocks everything else. No
//! Cloak process has to keep running, so none can crash and cause a leak.
//!
//! Order matters. The firewall is loaded first and removed last. If any step
//! in between fails, the firewall stays, and traffic stays blocked until the
//! user disconnects.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::dns;
use crate::firewall::{self, MARK};
use crate::sys;

const STATE_DIR: &str = "/var/lib/veil-cloak";
/// Local routes, without any default route, are tried before the tunnel.
const RULE_LOCAL: &str = "20000";
const RULE_TUNNEL: &str = "20001";
const SRC_VALID_MARK: &str = "net/ipv4/conf/all/src_valid_mark";
/// WireGuard renews a session in use every 2 minutes and drops it after 3.
const SESSION_LIFETIME: Duration = Duration::from_secs(180);

/// What `down` needs to restore. Kept on disk, because `/etc/resolv.conf`
/// survives a reboot and the other settings do not.
#[derive(Debug, Serialize, Deserialize)]
struct State {
    boot_id: String,
    interface: String,
    dns: dns::Backup,
    src_valid_mark: String,
    restore_on_disconnect: bool,
}

fn state_path() -> PathBuf {
    Path::new(STATE_DIR).join("state.json")
}

fn boot_id() -> Result<String> {
    sys::read_sysctl("kernel/random/boot_id")
}

impl State {
    fn load() -> Result<Option<Self>> {
        let path = state_path();
        match fs::read_to_string(&path) {
            Ok(text) => Ok(Some(serde_json::from_str(&text).with_context(|| {
                format!(
                    "{} is damaged; it holds the original settings",
                    path.display()
                )
            })?)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).with_context(|| format!("cannot read {}", path.display())),
        }
    }

    /// Replaces the file atomically, and forces it to disk before any setting
    /// that it describes is changed.
    fn save(&self) -> Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        let save = || -> io::Result<()> {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(STATE_DIR)?;
            let staged = state_path().with_extension("new");
            let mut file = fs::File::create(&staged)?;
            io::Write::write_all(&mut file, serde_json::to_string(self)?.as_bytes())?;
            file.sync_all()?;
            fs::rename(&staged, state_path())?;
            fs::File::open(STATE_DIR)?.sync_all()
        };
        save().with_context(|| format!("cannot save the current settings in {STATE_DIR}"))
    }
}

fn require_root() -> Result<()> {
    ensure!(sys::is_root(), "this command needs root; run it with sudo");
    Ok(())
}

/// Checks everything that can be checked before traffic is blocked.
fn preflight(config: &Config) -> Result<String> {
    require_root()?;
    for (program, package) in [
        ("wg", "wireguard-tools"),
        ("nft", "nftables"),
        ("ip", "iproute2"),
    ] {
        ensure!(
            crate::host::in_path(program),
            "{program} was not found; install {package}"
        );
    }
    let key = sys::read_private_key(&config.interface.private_key_file)?;
    if config
        .interface
        .addresses
        .iter()
        .any(|a| a.addr().is_ipv6())
    {
        ensure!(
            sys::read_sysctl("net/ipv6/conf/all/disable_ipv6").is_ok_and(|v| v == "0"),
            "IPv6 is disabled on this system; remove the IPv6 address from \
             interface.addresses and \"::/0\" from peer.allowed_ips"
        );
    }
    firewall::check(config)?;
    Ok(key)
}

/// Blocks traffic outside the tunnel, then builds the tunnel.
pub fn up(config: &Config) -> Result<()> {
    let key = preflight(config)?;
    let previous = State::load()?;
    let boot = boot_id()?;
    if let Some(state) = &previous
        && state.boot_id == boot
    {
        // A container that restarts loses its network settings, but the
        // kernel keeps running and its boot ID stays the same.
        ensure!(
            !firewall::is_active() && !sys::interface_exists(&state.interface),
            "already set up; run \"veil-cloak reconnect\" or \"veil-cloak down\""
        );
        remove_tunnel(&state.interface)?;
    }
    ensure!(
        !sys::interface_exists(&config.interface.name),
        "a network interface named {} already exists",
        config.interface.name
    );
    // After a reboot without `down`, /etc/resolv.conf is still Cloak's own.
    // The saved copy is the original, so it must be kept.
    let dns = match previous {
        Some(state) => state.dns,
        None => dns::backup()?,
    };
    let state = State {
        boot_id: boot,
        interface: config.interface.name.clone(),
        dns,
        src_valid_mark: sys::read_sysctl(SRC_VALID_MARK)?,
        restore_on_disconnect: config.protection.restore_network_on_disconnect,
    };
    state.save()?;
    firewall::apply(config)?;
    connect(config, &key, &state).context(
        "the tunnel could not be set up; traffic stays blocked until you run \"veil-cloak down\"",
    )
}

/// Blocks all traffic, unless Cloak's rules are active already.
pub fn block() -> Result<()> {
    if firewall::is_active() {
        return Ok(());
    }
    firewall::block_all()
}

/// Applies the current configuration. The firewall stays active throughout.
pub fn reconnect(config: &Config) -> Result<()> {
    let key = preflight(config)?;
    let mut state = State::load()?.context("not connected; run \"veil-cloak up\"")?;
    ensure!(
        state.boot_id == boot_id()?,
        "not connected since the last restart; run \"veil-cloak up\""
    );
    firewall::apply(config)?;
    remove_tunnel(&state.interface)?;
    ensure!(
        !sys::interface_exists(&config.interface.name),
        "a network interface named {} already exists",
        config.interface.name
    );
    state.interface.clone_from(&config.interface.name);
    state.restore_on_disconnect = config.protection.restore_network_on_disconnect;
    state.save()?;
    connect(config, &key, &state).context(
        "the tunnel could not be set up; traffic stays blocked until you run \"veil-cloak down\"",
    )
}

fn connect(config: &Config, key: &str, state: &State) -> Result<()> {
    let interface = &config.interface;
    let name = interface.name.as_str();
    // Lets the kernel's reverse path filter take the packet mark into account.
    sys::write_sysctl(SRC_VALID_MARK, "1")?;

    sys::run("ip", &["link", "add", name, "type", "wireguard"])?;
    sys::run_with_input(
        "wg",
        &["setconf", name, "/dev/stdin"],
        &wireguard(config, key),
    )?;
    for address in &interface.addresses {
        let address = address.to_string();
        sys::run("ip", &["address", "add", &address, "dev", name])?;
    }
    let mtu = interface.mtu.to_string();
    sys::run("ip", &["link", "set", name, "mtu", &mtu, "up"])?;

    let mark = MARK.to_string();
    for net in &config.peer.allowed_ips {
        let (family, net) = (family(net.addr().is_ipv4()), net.to_string());
        sys::run(
            "ip",
            &[family, "route", "add", &net, "dev", name, "table", &mark],
        )?;
    }
    for family in families(config) {
        sys::run(
            "ip",
            &[
                family,
                "rule",
                "add",
                "priority",
                RULE_LOCAL,
                "table",
                "main",
                "suppress_prefixlength",
                "0",
            ],
        )?;
        sys::run(
            "ip",
            &[
                family,
                "rule",
                "add",
                "priority",
                RULE_TUNNEL,
                "not",
                "fwmark",
                &mark,
                "table",
                &mark,
            ],
        )?;
    }

    dns::apply(config, &state.dns)
}

fn family(v4: bool) -> &'static str {
    if v4 { "-4" } else { "-6" }
}

/// The address families that use the tunnel.
fn families(config: &Config) -> Vec<&'static str> {
    [true, false]
        .into_iter()
        .filter(|v4| {
            config
                .peer
                .allowed_ips
                .iter()
                .any(|net| net.addr().is_ipv4() == *v4)
        })
        .map(family)
        .collect()
}

fn wireguard(config: &Config, key: &str) -> String {
    let peer = &config.peer;
    let allowed: Vec<_> = peer.allowed_ips.iter().map(ToString::to_string).collect();
    format!(
        "[Interface]\nPrivateKey = {key}\nFwMark = {MARK}\n\n[Peer]\nPublicKey = {}\nEndpoint = {}\nAllowedIPs = {}\nPersistentKeepalive = {}\n",
        peer.public_key,
        peer.endpoint,
        allowed.join(", "),
        peer.persistent_keepalive
    )
}

/// Removes routes and the interface. Parts that are missing are skipped, so
/// that this also cleans up after an incomplete `up`.
fn remove_tunnel(interface: &str) -> Result<()> {
    for family in ["-4", "-6"] {
        for priority in [RULE_LOCAL, RULE_TUNNEL] {
            // Bounded, in case another program keeps adding rules.
            for _ in 0..8 {
                if !sys::succeeds("ip", &[family, "rule", "del", "priority", priority]) {
                    break;
                }
            }
        }
    }
    if sys::interface_exists(interface) {
        sys::run("ip", &["link", "delete", interface])?;
    }
    Ok(())
}

/// Disconnects. Returns notes for the user.
pub fn down(restore: bool) -> Result<Vec<String>> {
    require_root()?;
    let Some(state) = State::load()? else {
        ensure!(firewall::is_active(), "not connected");
        // Left by `block`, which changes nothing else.
        firewall::remove()?;
        return Ok(Vec::new());
    };
    let same_boot = state.boot_id == boot_id()?;
    if same_boot {
        remove_tunnel(&state.interface)?;
    }
    if !restore && !state.restore_on_disconnect {
        return Ok(vec![
            "protection.restore_network_on_disconnect is false, so traffic stays blocked; \
             run \"veil-cloak down --restore\" to unblock it"
                .into(),
        ]);
    }
    let mut notes = Vec::new();
    notes.extend(dns::restore(&state.dns)?);
    if same_boot {
        sys::write_sysctl(SRC_VALID_MARK, &state.src_valid_mark)?;
    }
    firewall::remove()?;
    fs::remove_file(state_path())?;
    Ok(notes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Phase {
    /// Cloak is not in use. Traffic uses the ordinary network.
    Disconnected,
    /// Set up, but the gateway has not answered recently.
    Waiting,
    Connected,
    /// The firewall blocks traffic, and there is no tunnel.
    Blocked,
    /// The tunnel or its firewall is missing or incomplete.
    Damaged,
}

#[derive(Debug, Serialize)]
pub struct Status {
    pub state: Phase,
    pub firewall_active: bool,
    pub interface: Option<String>,
    pub endpoint: Option<String>,
    pub seconds_since_handshake: Option<u64>,
    pub received_bytes: Option<u64>,
    pub sent_bytes: Option<u64>,
}

pub fn status() -> Result<Status> {
    require_root()?;
    let firewall_active = firewall::is_active();
    let state = State::load()?.filter(|state| boot_id().is_ok_and(|id| id == state.boot_id));
    let mut status = Status {
        state: Phase::Disconnected,
        firewall_active,
        interface: None,
        endpoint: None,
        seconds_since_handshake: None,
        received_bytes: None,
        sent_bytes: None,
    };
    let Some(state) = state else {
        if firewall_active {
            status.state = Phase::Blocked;
        }
        return Ok(status);
    };
    if !firewall_active {
        status.state = Phase::Damaged;
        return Ok(status);
    }
    if !sys::interface_exists(&state.interface) {
        status.state = Phase::Blocked;
        return Ok(status);
    }
    let dump = sys::run("wg", &["show", &state.interface, "dump"])?;
    // Line 1 describes the interface and includes the private key. Line 2 is
    // the peer: key, preshared key, endpoint, allowed IPs, handshake, rx, tx.
    let peer: Vec<&str> = dump
        .lines()
        .nth(1)
        .unwrap_or_default()
        .split('\t')
        .collect();
    let number = |index: usize| peer.get(index).and_then(|text| text.parse::<u64>().ok());
    let age = number(4).filter(|time| *time != 0).map(|time| {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH + Duration::from_secs(time))
            .unwrap_or_default()
    });
    let fresh = age.is_some_and(|age| age < SESSION_LIFETIME);
    status.state = if fresh {
        Phase::Connected
    } else {
        Phase::Waiting
    };
    status.endpoint = peer.get(2).map(|text| (*text).to_owned());
    status.seconds_since_handshake = age.map(|age| age.as_secs());
    status.received_bytes = number(5);
    status.sent_bytes = number(6);
    status.interface = Some(state.interface);
    Ok(status)
}

/// Waits for the gateway's first answer. WireGuard starts a handshake only
/// when there is something to send, so this sends one packet into the tunnel.
pub fn wait_for_gateway(config: &Config, timeout: Duration) -> Result<bool> {
    let v4 = config.peer.allowed_ips.iter().any(|n| n.addr().is_ipv4());
    let (local, target) = if v4 {
        ("0.0.0.0:0", "192.0.2.1:9")
    } else {
        ("[::]:0", "[2001:db8::1]:9")
    };
    // Documentation addresses: the gateway drops the packet.
    let socket = std::net::UdpSocket::bind(local)?;
    let _ = socket.send_to(&[0], target);
    let started = Instant::now();
    loop {
        if status()?.state == Phase::Connected {
            return Ok(true);
        }
        if started.elapsed() >= timeout {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}
