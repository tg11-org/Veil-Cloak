# Security

## Report a vulnerability

Please do not open a public issue. Use **Report a vulnerability** on the [Security tab](https://github.com/tg11-org/Veil-Cloak/security) of this repository.

Include the version, the configuration without secrets, and the steps to reproduce the problem. Leave out real query logs and packet captures.

These count as vulnerabilities: traffic or DNS queries that leave a protected path, a fallback to plaintext, skipped certificate or DNSSEC validation, sensitive data in logs, and access without authorization.

## Supported versions

Veil is in early development. Only the latest version on `main` gets fixes.

## Limits

The [threat model](https://github.com/tg11-org/Veil/blob/main/docs/security/threat-model.md) describes what Veil protects and what it does not.
