# Cloak

Cloak is the client of [Veil](https://github.com/tg11-org/Veil). It will route all traffic through a WireGuard tunnel, and block traffic whenever the tunnel is down.

> **Status: 0.1.0. There is no tunnel and no kill switch yet.** This version validates configuration and checks the system. It changes no network settings and protects nothing.

| Command | State |
| --- | --- |
| `veil-cloak check` | Validates the configuration, and rejects DNS servers outside the tunnel |
| `veil-cloak doctor` | Checks for WireGuard, nftables and iproute2, without changing anything |
| `veil-cloak status`, `version` | Works |
| `veil-cloak up`, `down` | Phase 2. They fail with exit status 69 |

Add `--json` for machine-readable output.

```
cargo run -- --config config/cloak.toml check
```

## Documentation

- [Example configuration](config/cloak.toml) and its [schema](config/cloak.v1.schema.json)
- [Design for the tunnel and kill switch](docs/design.md)
- [Veil roadmap](https://github.com/tg11-org/Veil/blob/main/docs/roadmap.md)

## License

[Mozilla Public License 2.0](LICENSE)
