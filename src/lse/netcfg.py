"""Address plan, input checks and the desired-state files for the hub and Salt.

Nothing in here touches the network. The portal calls :func:`hub_state` and
:func:`pillar` and writes the results to the shared data volume; the hub
container (``lse.hubd``) and the Salt master container (``salt/saltloop.py``)
pick them up and apply them. Keeping this pure makes it easy to test, and keeps
the web app unprivileged.

Address plan (``LSE_TUNNEL_NET``, default 10.250.0.0/16):

* the hub is the first address, 10.250.0.1;
* client with network index N gets 10.250.N.0/24, N = 1..254;
* each server gets one /32 from its client's /24.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import json
import os
import re
from typing import Iterable

DEFAULT_ROUTES = {"local": "Local gateway (tunnel for management only)",
                  "master": "Through the master (hub NATs it out)",
                  "pfsense": "Through a pfSense in the homelab (hub forwards it there)",
                  "pfsense_direct": "Through a pfSense at the site (its own WireGuard tunnel)"}
EGRESS_MODES = {"open": "Open (no limit)", "allowlist": "Only the destinations listed"}
PROTOS = ("any", "tcp", "udp", "icmp")
MAX_LINES = 200
PORTS_RE = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")


class Invalid(ValueError):
    """A setting a person typed that can't be used; the message is shown to them."""


# ------------------------------------------------------------ address plan
def tunnel_net() -> ipaddress.IPv4Network:
    net = ipaddress.ip_network(os.environ.get("LSE_TUNNEL_NET", "10.250.0.0/16"), strict=True)
    if net.version != 4 or net.prefixlen > 16:
        raise RuntimeError("LSE_TUNNEL_NET must be an IPv4 /16 or bigger")
    return net


def hub_ip() -> ipaddress.IPv4Address:
    return tunnel_net().network_address + 1


def client_subnet(index: int) -> ipaddress.IPv4Network:
    if not 1 <= index <= 254:
        raise ValueError("client network index must be 1..254")
    base = int(tunnel_net().network_address) + index * 256
    return ipaddress.ip_network(f"{ipaddress.ip_address(base)}/24")


def next_free_index(used: Iterable[int]) -> int | None:
    taken = set(used)
    return next((i for i in range(1, 255) if i not in taken), None)


def next_tunnel_ip(index: int, used: Iterable[str]) -> str | None:
    """The first free address in a client's /24, or None when it is full."""
    taken = {str(u) for u in used}
    for host in client_subnet(index).hosts():
        if str(host) not in taken:
            return str(host)
    return None


# ------------------------------------------------------------- input checks
def wg_key(text: str) -> str:
    """A WireGuard public key: base64 of 32 bytes."""
    text = (text or "").strip()
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raw = b""
    if len(text) != 44 or len(raw) != 32:
        raise Invalid("That is not a WireGuard public key.")
    return text


def salt_key(text: str) -> str:
    text = (text or "").strip()
    if not (text.startswith("-----BEGIN PUBLIC KEY-----") or text.startswith("-----BEGIN RSA PUBLIC KEY-----")) \
            or not text.rstrip().endswith("-----") or len(text) > 4096:
        raise Invalid("That is not a Salt minion public key.")
    return text + "\n" if not text.endswith("\n") else text


def _net(text: str, what: str) -> ipaddress.IPv4Network:
    try:
        net = ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        raise Invalid(f"{what}: '{text.strip()}' is not an IPv4 address or network.") from None
    if net.version != 4:
        raise Invalid(f"{what}: only IPv4 for now ('{text.strip()}').")
    return net


def _lines(text: str) -> list[str]:
    out = []
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            out.append(line)
    if len(out) > MAX_LINES:
        raise Invalid(f"At most {MAX_LINES} lines, please.")
    return out


def networks(text: str, what: str, public_only: bool = False) -> list[str]:
    """One network per line (``#`` starts a comment). Never inside the tunnel network."""
    out: list[str] = []
    for line in _lines(text):
        net = _net(line, what)
        if net.prefixlen == 0:
            raise Invalid(f"{what}: 0.0.0.0/0 is the default route; pick it with the Default route setting.")
        if net.overlaps(tunnel_net()):
            raise Invalid(f"{what}: {net} overlaps the tunnel network {tunnel_net()}.")
        if public_only and not net.is_global:
            raise Invalid(f"{what}: {net} is not a public address. These routes are for public IPs.")
        if str(net) not in out:
            out.append(str(net))
    return out


def ports(text: str) -> str:
    text = text.replace(" ", "")
    if not PORTS_RE.match(text):
        raise Invalid(f"Ports '{text}' should look like 22 or 80,443 or 8000-8100.")
    for part in text.split(","):
        lo, _, hi = part.partition("-")
        if not 1 <= int(lo) <= 65535 or (hi and not int(lo) <= int(hi) <= 65535):
            raise Invalid(f"Ports '{text}' are out of range (1 to 65535).")
    return text


def rules(text: str) -> list[dict]:
    """Firewall allow rules, one per line: ``<network> [any|tcp|udp|icmp] [ports]``.

    Examples: ``10.20.0.0/16``, ``8.8.8.8 udp 53``, ``203.0.113.10 tcp 22,443``.
    """
    out = []
    for line in _lines(text):
        parts = line.split()
        if len(parts) > 3:
            raise Invalid(f"Rule '{line}': use <network> [proto] [ports].")
        net = _net(parts[0], "Firewall rule")
        proto = parts[1].lower() if len(parts) > 1 else "any"
        if proto not in PROTOS:
            raise Invalid(f"Rule '{line}': protocol must be one of {', '.join(PROTOS)}.")
        port = ports(parts[2]) if len(parts) > 2 else ""
        if port and proto not in ("tcp", "udp"):
            raise Invalid(f"Rule '{line}': ports only go with tcp or udp.")
        out.append({"cidr": str(net), "proto": proto, "ports": port})
    return out


def rules_text(items: list[dict]) -> str:
    return "\n".join(" ".join(x for x in (r["cidr"], r["proto"] if r["proto"] != "any" or r["ports"] else "", r["ports"]) if x)
                     for r in items)


def next_hop(text: str) -> str:
    text = (text or "").strip()
    if not text:
        return ""
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        raise Invalid(f"'{text}' is not an IPv4 address.") from None
    if ip.version != 4 or ip in tunnel_net():
        raise Invalid(f"The pfSense address {ip} must be an IPv4 address outside the tunnel network.")
    return str(ip)


HOSTPORT_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}:\d{1,5}$")


def endpoint(text: str) -> str:
    """host:port of a WireGuard peer, such as pfsense.example.com:51820."""
    text = (text or "").strip()
    if not HOSTPORT_RE.match(text) or not 1 <= int(text.rsplit(":", 1)[1]) <= 65535:
        raise Invalid(f"'{text}' should look like pfsense.example.com:51820 or 203.0.113.5:51820.")
    return text


def interface_address(text: str) -> str:
    """The box's address inside the pfSense tunnel, with prefix, such as 10.99.0.2/24."""
    text = (text or "").strip()
    try:
        iface = ipaddress.ip_interface(text)
    except ValueError:
        raise Invalid(f"'{text}' should look like 10.99.0.2/24.") from None
    if iface.version != 4 or "/" not in text or iface.network.overlaps(tunnel_net()):
        raise Invalid(f"The pfSense tunnel address {text} must be IPv4 with a prefix, outside {tunnel_net()}.")
    return str(iface)


def overlapping_sites(mine: list[str], others: dict[str, list[str]]) -> str | None:
    """Two servers can't both claim the same site network (WireGuard would move it to the last one)."""
    for name, nets in others.items():
        for a in mine:
            for b in nets:
                if ipaddress.ip_network(a).overlaps(ipaddress.ip_network(b)):
                    return f"Site network {a} overlaps {b} on {name}. Overlapping sites need NAT, which comes later."
    return None


# --------------------------------------------------------- desired state
def _config(server: dict) -> dict:
    return {
        "default_route": server["default_route"] if server["default_route"] in DEFAULT_ROUTES else "local",
        "pfsense_ip": server.get("pfsense_ip") or "",
        "pfsense_direct": {"endpoint": server.get("pf_endpoint") or "", "pubkey": server.get("pf_pubkey") or "",
                           "address": server.get("pf_address") or ""},
        "egress": {"mode": server["egress_mode"] if server["egress_mode"] in EGRESS_MODES else "open",
                   "rules": json.loads(server.get("egress_rules") or "[]")},
        "site_networks": json.loads(server.get("site_networks") or "[]"),
        "public_routes": json.loads(server.get("public_routes") or "[]"),
    }


def hub_state(servers: list[dict], listen_port: int, admin_nets: list[str]) -> dict:
    """What the hub applies: its address, every peer and the forwarding rules for each."""
    peers = []
    for s in servers:
        if s["status"] != "enrolled" or not s.get("wg_pubkey"):
            continue
        cfg = _config(s)
        if cfg["default_route"] == "pfsense" and not cfg["pfsense_ip"]:
            cfg["default_route"] = "local"  # nowhere to send it: keep the box on its own gateway
        if cfg["default_route"] == "pfsense_direct" and not all(cfg["pfsense_direct"].values()):
            cfg["default_route"] = "local"
        peers.append({"id": s["id"], "name": s["name"], "client_id": s["client_id"], "pubkey": s["wg_pubkey"],
                      "tunnel_ip": s["tunnel_ip"],
                      "allowed_ips": [f"{s['tunnel_ip']}/32", *cfg["site_networks"]], **cfg})
    state = {"address": f"{hub_ip()}/{tunnel_net().prefixlen}", "tunnel_net": str(tunnel_net()),
             "listen_port": listen_port, "admin_nets": admin_nets, "peers": peers}
    state["version"] = hashlib.sha256(json.dumps(state, sort_keys=True).encode()).hexdigest()[:16]
    return state


def pillar(server: dict, endpoint: str, portal_key: str = "") -> dict:
    """The Salt pillar for one box (written as JSON, which is valid YAML)."""
    cfg = _config(server)
    if cfg["default_route"] == "pfsense_direct" and not all(cfg["pfsense_direct"].values()):
        cfg["default_route"] = "local"
    host, _, port = endpoint.rpartition(":")
    return {"lse": {"server_id": server["id"], "tunnel": {
        "iface": "lse0", "address": server["tunnel_ip"], "hub_ip": str(hub_ip()), "tunnel_net": str(tunnel_net()),
        "endpoint_host": host or endpoint, "endpoint_port": int(port or 51820)},
        "ssh": {"user": "lse", "portal_key": portal_key, "from": str(hub_ip())}, **cfg}}


def config_hash(data: dict) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()[:16]
