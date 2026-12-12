# Contributing

1. Open an issue before a large change, so that the approach can be agreed first.
2. Work on a branch, and open a pull request against `main`.
3. Make sure that these pass:

```
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

Changes to network settings also need a test in `tests/integration/run.py`. Run the suite with `scripts/integration-test.sh`, which needs Docker and a kernel with WireGuard.

The [development guide](https://github.com/tg11-org/Veil/blob/main/docs/development/README.md) has the conventions for all Veil repositories.

Never commit private keys, credentials, query logs or packet captures from real networks.

Contributions are accepted under the [Mozilla Public License 2.0](LICENSE).
