//! Looks for leaks by capturing packets outside the tunnel.

use std::io::Read;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use serde::Serialize;

use crate::config::Config;

#[derive(Debug, Serialize)]
pub struct Outcome {
    /// WireGuard packets to the gateway. Shows that the capture works.
    pub tunnel_packets: usize,
    /// Outgoing packets that should not exist, as tcpdump shows them.
    pub leaks: Vec<String>,
}

/// Captures for a few seconds, while sending traffic that would leak from an
/// unprotected system.
pub fn run(config: &Config) -> Result<Outcome> {
    ensure!(
        crate::host::in_path("tcpdump"),
        "tcpdump was not found; install it to use the leak test"
    );
    // Address configuration stays on the local link, and the kill switch
    // permits it.
    let filter = "(ip or ip6) and not (udp and dst port 67) and not (udp and dst port 547) \
                  and not (icmp6 and ip6[40] >= 133 and ip6[40] <= 136)";
    let mut capture = Command::new("tcpdump")
        .args(["-i", "any", "-nn", "-t", "-l", "--immediate-mode", filter])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("cannot run tcpdump")?;
    std::thread::sleep(Duration::from_secs(1));
    ensure!(
        capture.try_wait()?.is_none(),
        "tcpdump could not capture packets"
    );
    send_probes();
    std::thread::sleep(Duration::from_secs(2));
    // tcpdump flushes each line (-l), so killing it loses nothing.
    capture.kill()?;
    let mut text = String::new();
    if let Some(mut stdout) = capture.stdout.take() {
        stdout.read_to_string(&mut text)?;
    }
    capture.wait()?;
    Ok(classify(config, &text))
}

/// Every error is expected here: blocked traffic is the purpose.
fn send_probes() {
    let wait = Duration::from_millis(500);
    // The system's own DNS path.
    let _ = ("example.com", 443).to_socket_addrs();
    // Documentation addresses, so that nobody receives the probes.
    for (local, dns, web) in [
        ("0.0.0.0:0", "192.0.2.53:53", "192.0.2.80:80"),
        ("[::]:0", "[2001:db8::53]:53", "[2001:db8::80]:80"),
    ] {
        let dns: SocketAddr = dns.parse().expect("constant address");
        let web: SocketAddr = web.parse().expect("constant address");
        if let Ok(socket) = UdpSocket::bind(local) {
            for _ in 0..3 {
                let _ = socket.send_to(b"veil leak test", dns);
                let _ = socket.send_to(b"veil leak test", web);
            }
        }
        let _ = TcpStream::connect_timeout(&dns, wait);
        let _ = TcpStream::connect_timeout(&web, wait);
    }
}

/// Lines look like `eth0  Out IP 10.0.0.2.51820 > 203.0.113.10.51820: UDP, ...`.
fn classify(config: &Config, capture: &str) -> Outcome {
    let endpoint = config.peer.endpoint;
    let gateway = format!("> {}.{}:", endpoint.ip(), endpoint.port());
    let mut outcome = Outcome {
        tunnel_packets: 0,
        leaks: Vec::new(),
    };
    for line in capture.lines() {
        let mut fields = line.split_whitespace();
        let (Some(interface), Some(direction)) = (fields.next(), fields.next()) else {
            continue;
        };
        if direction != "Out" || interface == "lo" || interface == config.interface.name {
            continue;
        }
        if line.contains(&gateway) && line.contains(": UDP") {
            outcome.tunnel_packets += 1;
        } else {
            outcome.leaks.push(line.to_owned());
        }
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separates_tunnel_packets_from_leaks() {
        let config = Config::parse(include_str!("../config/cloak.toml")).unwrap();
        let outcome = classify(
            &config,
            "eth0  Out IP 10.0.0.2.40000 > 203.0.113.10.51820: UDP, length 148\n\
             eth0  In  IP 203.0.113.10.51820 > 10.0.0.2.40000: UDP, length 92\n\
             veil0 Out IP 10.77.0.2.5000 > 192.0.2.80.80: UDP, length 14\n\
             lo    Out IP 127.0.0.1.5000 > 127.0.0.53.53: 1+ A? example.com. (29)\n\
             eth0  Out IP 10.0.0.2.5000 > 192.0.2.53.53: 1+ A? example.com. (29)\n\
             eth0  Out IP6 2001:db8::2.5000 > 2001:db8::80.80: UDP, length 14\n",
        );
        assert_eq!(outcome.tunnel_packets, 1);
        assert_eq!(outcome.leaks.len(), 2);
    }
}
