# Design

Cloak configures facilities that Linux already has: the WireGuard kernel module, policy routing and nftables. It does not process packets itself, and it contains no cryptography. It runs the `wg`, `ip`, `nft` and `resolvectl` programs, and gives them secrets only on standard input.

After `up`, no Cloak process is left. The kernel encrypts, reconnects and blocks, so there is nothing that can crash and cause a leak.

## States

| State | Traffic outside the tunnel |
| --- | --- |
| `disconnected` | Allowed. The system has its original settings |
| `connected` | Blocked |
| `waiting`: the gateway has not answered recently | Blocked |
| `blocked`: there is no tunnel, but the rules are active | Blocked |
| `damaged`: something removed Cloak's firewall rules | **Not blocked.** `status` fails, and `reconnect` repairs it |

This assumes `kill_switch = true`. Only `down` leads back to `disconnected`.

## Order of steps

`up` checks the configuration, key and kernel support first, and changes nothing if a check fails. Then it:

1. Saves the original settings to `/var/lib/veil-cloak/state.json`.
2. Loads the nftables rules in one transaction.
3. Creates the WireGuard interface and the routes.
4. Sets the DNS servers.

`down` reverses the steps, and the rules go last. If `up` fails or is killed after step 2, traffic stays blocked until `down`.

With `--fail-closed`, which the systemd unit uses, a failed check blocks all traffic too. The unit starts before the network, so programs that start during boot are covered. It does not stop during shutdown, so the rules stay active until the system is off.

## Firewall

All rules are in the nftables table `inet veil_cloak`. Cloak never reads or changes other tables.

- WireGuard packets to the gateway are allowed by a packet mark, which needs privileges to set.
- DNS is allowed only to the configured servers inside the tunnel. With `block_other_dns`, all other traffic to port 53 is rejected, even inside the tunnel.
- DHCP and IPv6 neighbor discovery are allowed, because the device loses its network without them. They stay on the local link.
- `allow_lan` allows private, link-local and multicast addresses, but never DNS.
- Traffic from containers and virtual machines uses the tunnel, or is dropped.
- Packets to the tunnel address are dropped unless they come from the tunnel. Otherwise, others on the local network could find out which address it is.

An address family without a route into the tunnel is blocked, also without the kill switch.

## Routing

A rule with priority 20001 sends everything without WireGuard's mark to routing table 30309, which leads into the tunnel. Local networks come first, through a rule that ignores default routes. A route that a DHCP server adds can therefore pull packets out of the tunnel, but the firewall drops them.

## DNS

With systemd-resolved, Cloak sets the DNS servers for the tunnel interface. During boot, before systemd-resolved runs, it writes a configuration file in `/run` instead. Without systemd-resolved, it replaces `/etc/resolv.conf` and restores it afterwards. If another program changes the file in the meantime, Cloak leaves it alone and says so.

Applications with their own encrypted DNS cannot always be detected. Their traffic uses the tunnel like everything else.

## Known limits

- A program with root rights can remove the rules. Restarting `nftables.service` does that on many systems, because it clears every table. `status` then reports `damaged`.
- Captive portals do not work while the kill switch is active. Use `down`, log in, and use `up` again.
- The gateway needs an IP address in the configuration. Looking up a name would need DNS outside the tunnel.
- NetworkManager was not tested. It can overwrite `/etc/resolv.conf` on systems without systemd-resolved. DNS then fails, because the rules still block it.
- The local network and the ISP can see that a tunnel exists, and when and how much it is used.

## Tests

`scripts/integration-test.sh` runs the real program in a container without any network. It builds a client, an ISP, a gateway and a web server from network namespaces, and captures what the client sends to the ISP. Meanwhile, a program on the client keeps sending UDP, TCP and DNS packets over IPv4 and IPv6. A control test first shows that the capture would find each kind of leak. The tests cover:

- connecting, reconnecting, disconnecting, and the exact restoration of routes, rules, DNS, firewall and kernel settings
- a gateway that is down at first, fails, or comes back
- the tunnel interface being deleted, and the device moving to another network
- `up` and `down` being killed at 40 random moments each
- recovery after a reboot and after a container restart
- routes that a hostile local network adds, and forwarded traffic

The Veil repository has another test, with systemd, reboots, Relay and Umbra: `integration-tests/full-tunnel.sh`.
