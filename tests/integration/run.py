#!/usr/bin/env python3
"""Leak tests for veil-cloak, in network namespaces.

Run this only inside the test container, through scripts/integration-test.sh.
The container has no network. This script builds one:

  guest --- client ===== isp ===== gateway
            (Cloak)   (internet)  (plain WireGuard)

The ISP namespace also holds a web server and a resolver. Packets are captured
there, on the cable to the client, so the test sees what an ISP would see. A
"chatter" program on the client keeps sending DNS, TCP and UDP over IPv4 and
IPv6. Any of it in the capture, outside WireGuard, is a leak.
"""

import json
import os
import pathlib
import random
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import unittest

WORK = pathlib.Path("/work")
CONFIG = WORK / "cloak.toml"
STATE = pathlib.Path("/var/lib/veil-cloak/state.json")
RESOLV = pathlib.Path("/etc/resolv.conf")
ORIGINAL_DNS = "# original\nnameserver 10.0.1.1\n"
WEB4, WEB6 = "198.18.0.80", "2001:db8:80::80"
GATEWAY = "10.0.2.2"

CONFIG_TEXT = """
schema_version = 1
[interface]
name = "veil0"
addresses = ["10.77.0.2/32", "fd77::2/128"]
private_key_file = "/work/client.key"
[peer]
public_key = "{gateway_key}"
endpoint = "10.0.2.2:51820"
allowed_ips = ["0.0.0.0/0", "::/0"]
[protection]
kill_switch = true
allow_lan = false
restore_network_on_disconnect = true
[dns]
servers = ["10.77.0.1"]
"""


def sh(*args, check=True, timeout=30, **kwargs):
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout, **kwargs)
    if check and result.returncode != 0:
        raise RuntimeError(f"{args} failed:\n{result.stdout}{result.stderr}")
    return result


def ns(name):
    # nsenter changes only the network namespace. "ip netns exec" would also
    # replace /etc/resolv.conf, which is part of what is tested.
    return ("nsenter", f"--net=/run/netns/{name}")


def wait_for(condition, what, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if condition():
            return
        time.sleep(0.05)
    raise RuntimeError(f"timed out waiting for {what}")


# --- helper programs, run as: run.py --helper NAME ... ----------------------


def helper_dns(marker, *addresses):
    """Answers every A query with one address, which identifies the server."""
    def serve(address):
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.bind((address, 53))
        while True:
            data, client = sock.recvfrom(4096)
            end = data.index(b"\0", 12) + 5
            is_a = data[end - 4:end - 2] == b"\0\1"
            header = data[:2] + b"\x81\x80\0\1" + (b"\0\1" if is_a else b"\0\0") + b"\0\0\0\0"
            answer = b"\xc0\x0c\0\1\0\1\0\0\0\0\0\4" + socket.inet_aton(marker) if is_a else b""
            sock.sendto(header + data[12:end] + answer, client)
    for address in addresses:
        threading.Thread(target=serve, args=(address,)).start()


def helper_web(*addresses):
    """Tells each TCP client which address it came from."""
    def serve(address):
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        server = socket.create_server((address, 80), family=family)
        while True:
            connection, client = server.accept()
            connection.sendall(client[0].encode())
            connection.close()
    for address in addresses:
        threading.Thread(target=serve, args=(address,)).start()


def helper_chatter():
    """Sends everything that must not leak, again and again."""
    query = struct.pack(">HHHHHH", 7, 0x100, 1, 0, 0, 0) + b"\4leak\4test\0\0\1\0\1"
    targets = [
        (socket.AF_INET, "10.0.1.1", 53), (socket.AF_INET, WEB4, 53), (socket.AF_INET, WEB4, 4433),
        (socket.AF_INET6, "fd01::1", 53), (socket.AF_INET6, WEB6, 4433),
        (socket.AF_INET, "10.0.2.2", 4433),
    ]
    while True:
        for family, address, port in targets:
            for device in (None, b"eth0"):
                for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
                    try:
                        with socket.socket(family, kind) as sock:
                            if device:
                                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device)
                            sock.setblocking(False)
                            if kind == socket.SOCK_DGRAM:
                                sock.sendto(query, (address, port))
                            else:
                                sock.connect_ex((address, port))
                    except OSError:
                        pass
        time.sleep(0.005)


def start_helper(namespace, name, *args):
    return subprocess.Popen([*ns(namespace), sys.executable, __file__, "--helper", name, *args])


# --- test network -----------------------------------------------------------


def cable(left, left_if, right, right_if):
    sh("ip", "link", "add", left_if, "netns", left, "type", "veth",
       "peer", "name", right_if, "netns", right)


def configure(namespace, interface, *addresses):
    for address in addresses:
        sh("ip", "-n", namespace, "address", "add", address, "dev", interface,
           *(("nodad",) if ":" in address else ()))
    sh("ip", "-n", namespace, "link", "set", interface, "up")


def sysctl(namespace, key, value):
    sh(*ns(namespace), "sysctl", "-qw", f"{key}={value}")


def default_routes():
    sh("ip", "-n", "client", "route", "replace", "default", "via", "10.0.1.1")
    sh("ip", "-n", "client", "-6", "route", "replace", "default", "via", "fd01::1")


def setup():
    # Docker mounts this file. The tests need an ordinary one.
    sh("umount", "/etc/resolv.conf", check=False)
    RESOLV.write_text(ORIGINAL_DNS)
    for name in ("client", "isp", "gateway", "guest"):
        sh("ip", "netns", "add", name)
        sh("ip", "-n", name, "link", "set", "lo", "up")
        for scope in ("all", "default"):
            sysctl(name, f"net.ipv6.conf.{scope}.disable_ipv6", 0)
        # Strict reverse path filtering is the hardest case for the tunnel.
        sysctl(name, "net.ipv4.conf.all.rp_filter", 1)
    cable("client", "eth0", "isp", "cable0")
    cable("gateway", "eth0", "isp", "cable1")
    cable("client", "guest0", "guest", "eth0")
    configure("isp", "cable0", "10.0.1.1/24", "fd01::1/64")
    configure("isp", "cable1", "10.0.2.1/24", "fd02::1/64")
    configure("isp", "lo", f"{WEB4}/32", f"{WEB6}/128")
    configure("client", "eth0", "10.0.1.2/24", "fd01::2/64")
    configure("client", "guest0", "10.0.3.1/24", "fd03::1/64")
    configure("guest", "eth0", "10.0.3.2/24", "fd03::2/64")
    configure("gateway", "eth0", f"{GATEWAY}/24", "fd02::2/64")
    default_routes()
    sh("ip", "-n", "isp", "route", "add", "10.0.3.0/24", "via", "10.0.1.2")
    sh("ip", "-n", "isp", "-6", "route", "add", "fd03::/64", "via", "fd01::2")
    sh("ip", "-n", "gateway", "route", "add", "default", "via", "10.0.2.1")
    sh("ip", "-n", "gateway", "-6", "route", "add", "default", "via", "fd02::1")
    sh("ip", "-n", "guest", "route", "add", "default", "via", "10.0.3.1")
    sh("ip", "-n", "guest", "-6", "route", "add", "default", "via", "fd03::1")
    for name in ("client", "isp", "gateway"):
        sysctl(name, "net.ipv4.ip_forward", 1)
        sysctl(name, "net.ipv6.conf.all.forwarding", 1)

    for name in ("client", "isp", "gateway", "guest"):
        wait_for(lambda: not sh("ip", "-n", name, "address", "show", "tentative").stdout,
                 "IPv6 addresses")
    WORK.mkdir(exist_ok=True)
    os.umask(0o077)
    keys = {}
    for name in ("client", "gateway"):
        private = sh("wg", "genkey").stdout
        (WORK / f"{name}.key").write_text(private)
        keys[name] = sh("wg", "pubkey", input=private).stdout.strip()
    sh("ip", "-n", "gateway", "link", "add", "wg0", "type", "wireguard")
    sh(*ns("gateway"), "wg", "set", "wg0", "listen-port", "51820", "private-key",
       str(WORK / "gateway.key"), "peer", keys["client"], "allowed-ips", "10.77.0.2/32,fd77::2/128")
    configure("gateway", "wg0", "10.77.0.1/24", "fd77::1/64")
    sh(*ns("gateway"), "nft", "-f", "-", input="""
        table inet nat {
          chain post {
            type nat hook postrouting priority 100
            oifname "eth0" masquerade
          }
        }
        """)

    start_helper("isp", "web", WEB4, WEB6, "10.0.1.1")
    start_helper("isp", "dns", "192.0.2.66", "10.0.1.1", "fd01::1")
    start_helper("gateway", "dns", "192.0.2.77", "10.77.0.1")
    start_helper("client", "chatter")
    wait_for(lambda: web_sees("client", WEB4), "the web server")
    return CONFIG_TEXT.format(gateway_key=keys["gateway"])


# --- helpers for the tests --------------------------------------------------


def cloak(*args, timeout=30):
    result = sh(*ns("client"), "veil-cloak", "-c", str(CONFIG), "--json", *args,
                check=False, timeout=timeout)
    reply = json.loads(result.stdout)
    assert reply["ok"] == (result.returncode == 0), reply
    return result.returncode, reply["data"]


def web_sees(namespace, address):
    """The address that a web server sees, or None without a connection."""
    code = ("import socket,sys\n"
            f"s=socket.create_connection(({address!r},80),1.5)\n"
            "print(s.recv(99).decode())")
    return sh(*ns(namespace), sys.executable, "-c", code, check=False).stdout.strip() or None


def resolved_by():
    """Which resolver answers the system: "isp", "tunnel" or None."""
    code = "import socket;print(socket.getaddrinfo('name.test',80,socket.AF_INET)[0][4][0])"
    answer = sh(*ns("client"), sys.executable, "-c", code, check=False).stdout.strip()
    return {"192.0.2.66": "isp", "192.0.2.77": "tunnel"}.get(answer)


def network_settings():
    """Everything that Cloak changes, in a comparable form."""
    return {
        "dns": (RESOLV.is_symlink(), RESOLV.read_text()),
        "rules": [sh("ip", "-n", "client", f, "rule").stdout for f in ("-4", "-6")],
        "routes": [sh("ip", "-n", "client", f, "route", "show", "table", "all").stdout
                   for f in ("-4", "-6")],
        "links": re.findall(r"^\d+: ([^:@]+)", sh("ip", "-n", "client", "link").stdout, re.M),
        "firewall": sh(*ns("client"), "nft", "list", "ruleset").stdout,
        "sysctl": sh(*ns("client"), "sysctl", "net.ipv4.conf.all.src_valid_mark").stdout,
    }


def firewall_active():
    return sh(*ns("client"), "nft", "list", "table", "inet", "veil_cloak",
              check=False).returncode == 0


class Cable:
    """Captures what the client sends to the ISP."""

    # Neighbor discovery and multicast group reports stay on the local link.
    local_only = r"ICMP6, (neighbor|router|multicast)|HBH ICMP6, multicast"

    def __enter__(self):
        self.path = WORK / "cable.txt"
        self.errors = WORK / "cable.err"
        with open(self.path, "w") as out, open(self.errors, "w") as err:
            self.process = subprocess.Popen(
                [*ns("isp"), "tcpdump", "-i", "cable0", "-Q", "in", "-nn", "-t", "-l",
                 "-B", "32768", "--immediate-mode", "ip or ip6"], stdout=out, stderr=err)
        wait_for(lambda: "listening on" in self.errors.read_text(), "tcpdump")
        return self

    def __exit__(self, *_):
        time.sleep(0.2)
        self.process.terminate()
        self.process.wait(5)
        # tcpdump ends its output with an empty line.
        lines = [line for line in self.path.read_text().splitlines() if line]
        summary = self.errors.read_text()
        # Every packet must be accounted for, or the result means nothing.
        assert re.search(rf"^{len(lines)} packets? captured", summary, re.M), (len(lines), summary)
        assert "\n0 packets dropped by kernel" in summary, summary
        self.tunnel = [line for line in lines if f"> {GATEWAY}.51820: UDP" in line]
        self.leaks = [line for line in lines
                      if line not in self.tunnel and not re.search(self.local_only, line)]


class CloakTest(unittest.TestCase):
    template = None

    def setUp(self):
        CONFIG.write_text(self.template)
        self.before = network_settings()
        self.addCleanup(self.clean_up)

    def clean_up(self):
        sh("ip", "-n", "gateway", "link", "set", "wg0", "up")
        sh("ip", "-n", "gateway", "-6", "address", "replace", "fd77::1/64", "dev", "wg0", "nodad")
        if STATE.exists():
            cloak("down", "--restore")

    def change(self, old, new):
        text = CONFIG.read_text()
        assert old in text, old
        CONFIG.write_text(text.replace(old, new))

    def connect(self):
        code, data = cloak("up")
        self.assertEqual(code, 0, data)

    def assertProtected(self):
        self.assertEqual(web_sees("client", WEB4), GATEWAY)
        self.assertEqual(web_sees("client", WEB6), "fd02::2")
        self.assertEqual(resolved_by(), "tunnel")

    def assertBlocked(self):
        self.assertIsNone(web_sees("client", WEB4))
        self.assertIsNone(web_sees("client", WEB6))
        self.assertIsNone(resolved_by())

    def assertNoLeaks(self, cable):
        self.assertEqual(cable.leaks[:5], [], f"{len(cable.leaks)} leaked packets")


# --- tests ------------------------------------------------------------------


class Connection(CloakTest):
    def test_chatter_is_visible_without_protection(self):
        # Proves that the capture would show a leak of each kind.
        with Cable() as cable:
            time.sleep(0.3)
        text = "\n".join(cable.leaks)
        for expected in (r"> 10\.0\.1\.1\.53: ", r"> 198\.18\.0\.80\.4433: UDP",
                         r"> 198\.18\.0\.80\.4433: Flags", r"> 2001:db8:80::80\.4433: UDP",
                         r"> fd01::1\.53: "):
            self.assertRegex(text, expected)
        self.assertEqual(resolved_by(), "isp")
        self.assertEqual(web_sees("client", WEB4), "10.0.1.2")

    def test_full_tunnel(self):
        self.connect()
        with Cable() as cable:
            self.assertProtected()
            time.sleep(1)
        self.assertNoLeaks(cable)
        self.assertTrue(cable.tunnel)
        code, status = cloak("status")
        self.assertEqual((code, status["state"]), (0, "connected"))
        self.assertEqual(status["endpoint"], f"{GATEWAY}:51820")

    def test_down_restores_everything(self):
        self.connect()
        self.assertNotEqual(network_settings(), self.before)
        code, data = cloak("down")
        self.assertEqual((code, data["notes"]), (0, []))
        self.assertEqual(network_settings(), self.before)
        self.assertEqual(cloak("status")[1]["state"], "disconnected")
        self.assertEqual(resolved_by(), "isp")

    def test_reconnect_does_not_leak(self):
        self.connect()
        with Cable() as cable:
            for _ in range(3):
                self.assertEqual(cloak("reconnect")[0], 0)
        self.assertNoLeaks(cable)
        self.assertProtected()

    def test_second_up_is_refused(self):
        self.connect()
        self.assertEqual(cloak("up")[0], 1)
        self.assertProtected()

    def test_leak_test_command(self):
        self.assertEqual(cloak("leak-test")[0], 1, "needs a connection")
        self.connect()
        code, data = cloak("leak-test")
        self.assertEqual(code, 0, data)
        # Make a hole in the firewall. The command must find the leak.
        sh(*ns("client"), "nft", "insert", "rule", "inet", "veil_cloak", "output",
           "oifname", "eth0", "accept")
        sh("ip", "-n", "client", "route", "add", "192.0.2.80", "via", "10.0.1.1")
        self.addCleanup(sh, "ip", "-n", "client", "route", "del", "192.0.2.80")
        code, data = cloak("leak-test")
        self.assertEqual(code, 1)
        self.assertTrue(data["capture"]["leaks"])


class Failures(CloakTest):
    def test_gateway_is_down_at_first(self):
        sh("ip", "-n", "gateway", "link", "set", "wg0", "down")
        process = subprocess.Popen([*ns("client"), "veil-cloak", "-c", str(CONFIG), "up"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wait_for(firewall_active, "the firewall")
        with Cable() as cable:
            self.assertEqual(process.wait(30), 1)
            self.assertBlocked()
            self.assertEqual(cloak("status")[1]["state"], "waiting")
            sh("ip", "-n", "gateway", "link", "set", "wg0", "up")
            # WireGuard retries by itself.
            wait_for(lambda: web_sees("client", WEB4) == GATEWAY, "the gateway")
        self.assertNoLeaks(cable)

    def test_gateway_fails_and_returns(self):
        self.connect()
        with Cable() as cable:
            sh("ip", "-n", "gateway", "link", "set", "wg0", "down")
            self.assertBlocked()
            sh("ip", "-n", "gateway", "link", "set", "wg0", "up")
            wait_for(lambda: web_sees("client", WEB4) == GATEWAY, "the gateway")
        self.assertNoLeaks(cable)

    def test_tunnel_interface_disappears(self):
        self.connect()
        with Cable() as cable:
            sh("ip", "-n", "client", "link", "delete", "veil0")
            self.assertBlocked()
            self.assertEqual(cloak("status")[1]["state"], "blocked")
            self.assertEqual(cloak("reconnect")[0], 0)
            self.assertProtected()
        self.assertNoLeaks(cable)

    def original_network(self):
        sh("ip", "-n", "client", "address", "flush", "dev", "eth0")
        sh("ip", "-n", "client", "link", "set", "eth0", "down")
        configure("client", "eth0", "10.0.1.2/24", "fd01::2/64")
        default_routes()

    def test_network_change(self):
        self.addCleanup(self.original_network)
        self.connect()
        with Cable() as cable:
            sh("ip", "-n", "client", "link", "set", "eth0", "down")
            sh("ip", "-n", "client", "address", "flush", "dev", "eth0")
            configure("client", "eth0", "10.0.1.3/24", "fd01::3/64")
            default_routes()
            wait_for(lambda: web_sees("client", WEB4) == GATEWAY, "the new network")
        self.assertNoLeaks(cable)

    def test_up_killed_at_any_moment(self):
        self.kill_at_any_moment("up")

    def test_down_killed_at_any_moment(self):
        self.kill_at_any_moment("down")

    def kill_at_any_moment(self, command):
        """After kill -9, the system is either untouched or fully blocked."""
        random.seed(1)
        # Measured, because deleting an interface takes longer than making one.
        self.connect()
        started = time.monotonic()
        cloak("down")
        duration = 0.12 if command == "up" else 1.5 * (time.monotonic() - started)
        outcomes = {"untouched": 0, "blocked": 0}
        for attempt in range(40):
            if command == "down":
                self.connect()
            process = subprocess.Popen([*ns("client"), "veil-cloak", "-c", str(CONFIG), command],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(random.uniform(0, duration))
            process.send_signal(signal.SIGKILL)
            process.wait()
            # A program that was already started may still finish.
            time.sleep(0.05)
            with self.subTest(attempt=attempt):
                if firewall_active():
                    outcomes["blocked"] += 1
                    with Cable() as cable:
                        time.sleep(0.1)
                    self.assertNoLeaks(cable)
                else:
                    outcomes["untouched"] += 1
                    current = network_settings()
                    self.assertEqual(current, self.before)
                if STATE.exists():
                    if firewall_active():
                        self.assertEqual(cloak("down")[0], 0)
                    else:
                        cloak("down")
                self.assertEqual(network_settings(), self.before)
                self.assertFalse(STATE.exists())
        self.assertTrue(all(outcomes.values()), outcomes)

    def test_recovers_after_a_reboot(self):
        self.lose_kernel_settings("previous")
        self.assertEqual(cloak("status")[1]["state"], "disconnected")
        self.connect()
        self.assertProtected()
        self.assertEqual(cloak("down")[0], 0)
        self.assertEqual(network_settings()["dns"], self.before["dns"])

    def test_recovers_after_a_container_restart(self):
        # The boot ID is that of the host, so it does not change.
        self.lose_kernel_settings(None)
        self.assertEqual(cloak("status")[1]["state"], "damaged")
        self.connect()
        self.assertProtected()
        self.assertEqual(cloak("down")[0], 0)
        self.assertEqual(network_settings()["dns"], self.before["dns"])

    def lose_kernel_settings(self, boot_id):
        self.connect()
        # A reboot clears the kernel's settings, and keeps files.
        for family in ("-4", "-6"):
            for priority in ("20000", "20001"):
                sh("ip", "-n", "client", family, "rule", "del", "priority", priority)
        sh("ip", "-n", "client", "link", "delete", "veil0")
        sh(*ns("client"), "nft", "delete", "table", "inet", "veil_cloak")
        if boot_id:
            state = json.loads(STATE.read_text())
            state["boot_id"] = boot_id
            STATE.write_text(json.dumps(state))


class Bypass(CloakTest):
    def test_routes_from_the_local_network(self):
        # A DHCP server can push such a route (the TunnelVision attack).
        self.connect()
        for route in (f"{WEB4}/32", "0.0.0.0/1"):
            sh("ip", "-n", "client", "route", "add", route, "via", "10.0.1.1")
            self.addCleanup(sh, "ip", "-n", "client", "route", "del", route)
        with Cable() as cable:
            self.assertIsNone(web_sees("client", WEB4))
            time.sleep(0.5)
        self.assertNoLeaks(cable)

    def test_tunnel_address_is_hidden_from_the_local_network(self):
        self.connect()
        sh("ip", "-n", "isp", "route", "add", "10.77.0.2", "via", "10.0.1.2")
        self.addCleanup(sh, "ip", "-n", "isp", "route", "del", "10.77.0.2")
        result = sh(*ns("isp"), "ping", "-c", "2", "-W", "1", "10.77.0.2", check=False)
        self.assertNotEqual(result.returncode, 0)

    def test_forwarded_traffic(self):
        self.assertEqual(web_sees("guest", WEB4), "10.0.3.2")
        self.connect()
        with Cable() as cable:
            self.assertEqual(web_sees("guest", WEB4), GATEWAY)
            self.assertEqual(web_sees("guest", WEB6), "fd02::2")
            sh("ip", "-n", "client", "link", "delete", "veil0")
            self.assertIsNone(web_sees("guest", WEB4))
            self.assertIsNone(web_sees("guest", WEB6))
        self.assertNoLeaks(cable)


class Settings(CloakTest):
    def test_ipv6_without_a_route_is_blocked(self):
        self.change(', "::/0"]', "]")
        for kill_switch in ("true", "false"):
            with self.subTest(kill_switch=kill_switch):
                self.change("kill_switch = true", f"kill_switch = {kill_switch}")
                self.connect()
                with Cable() as cable:
                    self.assertEqual(web_sees("client", WEB4), GATEWAY)
                    self.assertIsNone(web_sees("client", WEB6))
                self.assertEqual([x for x in cable.leaks if "IP6" in x], [])
                cloak("down")

    def test_lan_access(self):
        self.connect()
        self.assertIsNone(web_sees("client", "10.0.1.1"))
        cloak("down")
        self.change("allow_lan = false", "allow_lan = true")
        self.connect()
        with Cable() as cable:
            self.assertEqual(web_sees("client", "10.0.1.1"), "10.0.1.2")
            self.assertEqual(web_sees("client", WEB4), GATEWAY)
        outside = [x for x in cable.leaks if not re.search(r"> (10\.0\.|fd0)", x)]
        self.assertEqual(outside, [])
        self.assertEqual([x for x in cable.leaks if re.search(r"\.53: ", x)], [])

    def test_stay_blocked_after_disconnecting(self):
        self.change("restore_network_on_disconnect = true", "restore_network_on_disconnect = false")
        self.connect()
        self.assertEqual(len(cloak("down")[1]["notes"]), 1)
        with Cable() as cable:
            self.assertBlocked()
        self.assertNoLeaks(cable)
        self.assertEqual(cloak("down", "--restore")[0], 0)
        self.assertEqual(network_settings(), self.before)

    def test_resolv_conf_symlink(self):
        RESOLV.unlink()
        target = WORK / "managed.conf"
        target.write_text(ORIGINAL_DNS)
        RESOLV.symlink_to(target)
        try:
            self.connect()
            self.assertEqual(resolved_by(), "tunnel")
            self.assertEqual(target.read_text(), ORIGINAL_DNS)
            cloak("down")
            self.assertEqual(os.readlink(RESOLV), str(target))
        finally:
            RESOLV.unlink()
            RESOLV.write_text(ORIGINAL_DNS)

    def test_keeps_dns_changes_by_others(self):
        self.connect()
        RESOLV.write_text("nameserver 10.0.1.1 # changed\n")
        self.assertIn("another program", cloak("down")[1]["notes"][0])
        self.assertIn("changed", RESOLV.read_text())
        RESOLV.write_text(ORIGINAL_DNS)

    def test_refuses_before_changing_anything(self):
        os.chmod(WORK / "client.key", 0o644)
        self.assertIn("other users", cloak("up")[1]["error"])
        os.chmod(WORK / "client.key", 0o600)
        self.change('["0.0.0.0/0", "::/0"]', '["10.77.0.0/24"]')
        self.assertEqual(cloak("up")[0], 69)
        self.assertEqual(network_settings(), self.before)
        self.assertFalse(STATE.exists())

    def test_fail_closed(self):
        CONFIG.write_text("broken")
        self.assertIn("all traffic stays blocked", cloak("up", "--fail-closed")[1]["error"])
        self.assertEqual(cloak("status")[1]["state"], "blocked")
        with Cable() as cable:
            self.assertBlocked()
        self.assertNoLeaks(cable)
        # It can be repaired without a moment of unprotected traffic.
        CONFIG.write_text(self.template)
        self.assertEqual(cloak("up", "--fail-closed")[0], 0)
        self.assertProtected()
        # A second start fails, and must not harm the working tunnel.
        self.assertEqual(cloak("up", "--fail-closed")[0], 1)
        self.assertProtected()
        cloak("down")
        CONFIG.write_text("broken")
        cloak("up", "--fail-closed")
        self.assertEqual(cloak("down")[0], 0)
        self.assertEqual(network_settings(), self.before)

    def test_genkey(self):
        path = WORK / "new.key"
        code, data = cloak("genkey", str(path))
        self.assertEqual(code, 0)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        public = sh("wg", "pubkey", input=path.read_text()).stdout.strip()
        self.assertEqual(data["public_key"], public)
        self.assertEqual(cloak("genkey", str(path))[0], 1, "must not overwrite")


def main():
    if sys.argv[1:2] == ["--helper"]:
        return globals()[f"helper_{sys.argv[2]}"](*sys.argv[3:])
    if os.environ.get("VEIL_TEST_CONTAINER") != "1":
        sys.exit("This script changes network settings. Run scripts/integration-test.sh instead.")
    CloakTest.template = setup()
    program = unittest.main(argv=[sys.argv[0], "-v", *sys.argv[1:]], exit=False)
    sys.stdout.flush()
    sys.stderr.flush()
    # The helper programs end together with the container.
    os._exit(not program.result.wasSuccessful())


if __name__ == "__main__":
    main()
