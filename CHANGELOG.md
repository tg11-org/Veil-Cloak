# Changelog

This project follows [Semantic Versioning](https://semver.org).

## 0.2.0 (unreleased)

### Added

- `up`, `down` and `reconnect`: full tunnels through WireGuard, with a kill switch for IPv4, IPv6, DNS and forwarded traffic.
- Restoration of the original network settings, also after a crash or a reboot.
- `leak-test`, which verifies the tunnel with packet capture, and `genkey`.
- systemd unit that blocks traffic before any network is configured.
- Leak tests in network namespaces.

### Changed

- A DNS server on this device needs the new setting `dns.local_resolver_user` when `block_other_dns` is on.

## 0.1.0 (unreleased)

### Added

- Configuration schema, version 1, and its validation.
- `veil-cloak check`, `doctor`, `status` and `version`. `up` and `down` report that they are unavailable.
- Design for the Phase 2 tunnel and kill switch.
