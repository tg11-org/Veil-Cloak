# Design for Phase 2

This describes planned behavior. Version 0.1.0 only validates configuration and checks the system.

## Approach

Cloak configures facilities that Linux already has: the WireGuard kernel module, policy routing and nftables. It does not process packets itself, and it contains no cryptography.

## States

| State | Traffic outside the tunnel |
| --- | --- |
| Disconnected | Allowed. The system has its original settings |
| Connecting | Blocked |
| Connected | Blocked |
| Interrupted, or Cloak crashed | Blocked |
| Disconnecting | Blocked until the original settings are restored |

Only an intentional disconnect leads back to the disconnected state.

## Kill switch

The order of steps is what prevents leaks:

1. Save the original network settings to disk.
2. Load the nftables rules in one transaction. They drop everything except loopback, the tunnel interface and WireGuard packets to the gateway's address.
3. Create the WireGuard interface and the routes.
4. Set the system's DNS servers.

Disconnecting reverses the steps, and the rules go last. The rules live in the kernel, so they remain when Cloak is killed. The next start finds the saved settings and either reconnects or restores them.

DHCP and IPv6 neighbor discovery on the local link must keep working, or the device loses its network. These packets do not leave the link.

The rules cover IPv4 and IPv6. An address family without a route into the tunnel is blocked. `veil-cloak check` already reports such families.

## DNS

The system uses Umbra through the tunnel. With `block_other_dns`, Cloak drops port 53 traffic to any other server. A configuration with a DNS server outside the tunnel is invalid today.

Applications with their own encrypted DNS cannot always be detected. Their traffic uses the tunnel like everything else.

## Open questions

- Use netlink directly, or the `ip` and `nft` programs? Netlink avoids depending on program output, and needs more code.
- How to cooperate with NetworkManager and systemd-resolved, and how to restore their settings exactly.
- Captive portals need a temporary, explicit exception.

## Required tests

All run in network namespaces with packet capture on the external interface: connecting, interruption, gateway failure, `kill -9`, reconnection, interface changes, disconnection, and exact restoration of the original settings.
