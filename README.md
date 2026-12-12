# Cloak

Cloak is the client of [Veil](https://github.com/tg11-org/Veil). It routes all traffic through a WireGuard tunnel, and blocks traffic whenever the tunnel is down.

> **Status: 0.2.0, early development.** Full tunnels work on Linux. Automated tests check for leaks with packet capture, but nobody has reviewed the code independently yet. Split tunnels and other systems do not work.

| Command | What it does |
| --- | --- |
| `veil-cloak check` | Validates the configuration, and rejects DNS servers outside the tunnel |
| `veil-cloak doctor` | Checks for WireGuard, nftables and iproute2, without changing anything |
| `veil-cloak genkey` | Creates the private key, and prints the public key for the gateway |
| `veil-cloak up` | Blocks traffic outside the tunnel, then connects |
| `veil-cloak down` | Disconnects and restores the original network settings |
| `veil-cloak reconnect` | Applies a changed configuration, while traffic stays blocked |
| `veil-cloak status` | Shows the tunnel state |
| `veil-cloak leak-test` | Captures packets, to verify that nothing leaves outside the tunnel |

Add `--json` for machine-readable output. All commands except `check`, `doctor` and `genkey` need root.

`leak-test` needs `tcpdump`. It sends a DNS query for `example.com` through the tunnel, and probes to addresses that are reserved for documentation.

## Install

On Debian 12, Ubuntu 22.04 or later:

```
sudo apt install wireguard-tools nftables iproute2 tcpdump
cargo build --release --locked
sudo install -m 0755 target/release/veil-cloak /usr/bin/
sudo install -d -m 0700 /etc/veil-cloak
sudo veil-cloak genkey /etc/veil-cloak/private.key
```

Give the public key to the operator of a [Relay](https://github.com/tg11-org/Veil-Relay). `veilrelay peer add` prints the matching `cloak.toml`. Save it as `/etc/veil-cloak/cloak.toml`, then connect:

```
sudo veil-cloak up
sudo veil-cloak leak-test
```

> On a machine that you reach over the network, `up` ends your connection to it, because the kill switch blocks everything outside the tunnel. Try it on a machine that you sit in front of.

To connect at every start, before any network is configured:

```
sudo install -m 0644 packaging/systemd/veil-cloak.service /etc/systemd/system/
sudo systemctl enable --now veil-cloak
```

With the service, a mistake in the configuration blocks all traffic. `sudo veil-cloak down` ends that.

## Documentation

- [Example configuration](config/cloak.toml) and its [schema](config/cloak.v1.schema.json)
- [Design, tests and known limits](docs/design.md)
- [What a tunnel does and does not protect](https://github.com/tg11-org/Veil/blob/main/docs/security/threat-model.md)

## License

[Mozilla Public License 2.0](LICENSE)
