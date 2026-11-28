"""The WireGuard hub: applies the portal's desired state to the host's network.

Runs in its own container with host networking and NET_ADMIN (see
deploy/usm-stack.yml), never in the web app. Every few seconds it:

1. reads ``<data>/hub/state.json`` (written by the portal, read-only here);
2. makes sure ``wg0`` exists with the hub key and address, and syncs the peers
   with ``wg syncconf`` (no tunnel drops for peers that didn't change);
3. routes each box's site networks into wg0, and sends "default route via
   pfSense" boxes to their pfSense with a policy-routing rule;
4. replaces its nftables tables in one go (``inet usm_hub``: what boxes may
   reach, who may reach boxes, Salt ports only from the tunnel; ``ip
   usm_hub_nat``: NAT for "default route via master" and for admins);
5. lets wg0 traffic past Docker's FORWARD drop policy (DOCKER-USER);
6. writes ``<hub>/status.json`` with every peer's last handshake.

The hub's private key is made here, in ``<hub>/private_key``, and never leaves
this container's volume. The portal only reads ``<hub>/public_key``.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import time
from pathlib import Path

log = logging.getLogger("usm.hubd")
IFACE = os.environ.get("USM_WG_IFACE", "wg0")
RULE_PRIORITY = 1000  # our "from <box> lookup <pfSense table>" rules all use this priority
TABLE_BASE = 1000
SALT_PORTS = "4505, 4506"


def run(*cmd: str, check: bool = True, data: str | None = None) -> str:
    out = subprocess.run(cmd, input=data, capture_output=True, text=True)
    if check and out.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {out.stderr.strip()}")
    return out.stdout


# ------------------------------------------------------------- rendering
def _set(items) -> str:
    return "{ " + ", ".join(items) + " }"


def _rule(r: dict) -> str:
    dst = f"ip daddr {r['cidr']}"
    if r["proto"] in ("tcp", "udp") and r.get("ports"):
        return f"{dst} {r['proto']} dport {_set(r['ports'].split(','))} accept"
    if r["proto"] in ("tcp", "udp", "icmp"):
        return f"{dst} meta l4proto {r['proto']} accept"
    return f"{dst} accept"


def render_nft(state: dict, iface: str = IFACE) -> str:
    peers = state["peers"]
    net = state["tunnel_net"]
    out = ["table inet usm_hub {}", "delete table inet usm_hub", "table ip usm_hub_nat {}", "delete table ip usm_hub_nat",
           "table inet usm_hub {",
           "  chain input {", "    type filter hook input priority -10; policy accept;",
           f'    tcp dport {_set(SALT_PORTS.split(", "))} iifname != {{ "{iface}", "lo" }} drop',
           f'    iifname "{iface}" ct state established,related accept',
           f'    iifname "{iface}" tcp dport {_set(SALT_PORTS.split(", "))} accept',
           f'    iifname "{iface}" icmp type echo-request accept',
           f'    iifname "{iface}" drop', "  }",
           "  chain forward {", "    type filter hook forward priority -10; policy accept;",
           f'    iifname "{iface}" ct state established,related accept',
           f'    oifname "{iface}" ct state established,related accept']
    for p in peers:
        out.append(f'    iifname "{iface}" ip saddr {p["tunnel_ip"]} jump peer_{p["id"]}')
    out.append(f'    iifname "{iface}" drop')
    targets = [f"{p['tunnel_ip']}/32" for p in peers] + [n for p in peers for n in p["site_networks"]]
    if targets and state.get("admin_nets"):
        out.append(f'    oifname "{iface}" ip saddr {_set(state["admin_nets"])} ip daddr {_set(targets)} accept')
    out += [f'    oifname "{iface}" drop', "  }"]
    for p in peers:
        out += [f"  chain peer_{p['id']} {{", f"    # {p['name']} (client {p['client_id']})",
                f"    ip daddr {net} drop"]
        egress = p.get("egress") or {}
        if egress.get("mode") == "allowlist":
            out += [f"    {_rule(r)}" for r in egress.get("rules") or []]
            out.append("    drop")
        else:
            out.append("    accept")
        out.append("  }")
    out.append("}")
    masq = [p["tunnel_ip"] for p in peers if p["default_route"] == "master"]
    out += ["table ip usm_hub_nat {", "  chain postrouting {", "    type nat hook postrouting priority 100;"]
    if masq:
        out.append(f'    ip saddr {_set(masq)} ip daddr != {net} oifname != "{iface}" masquerade')
    if state.get("admin_nets"):
        out.append(f'    oifname "{iface}" ip saddr {_set(state["admin_nets"])} masquerade')
    out += ["  }", "}"]
    return "\n".join(out) + "\n"


def render_wg(state: dict, private_key: str) -> str:
    out = ["[Interface]", f"PrivateKey = {private_key}", f"ListenPort = {state['listen_port']}", ""]
    for p in state["peers"]:
        out += [f"# {p['name']}", "[Peer]", f"PublicKey = {p['pubkey']}", f"AllowedIPs = {', '.join(p['allowed_ips'])}", ""]
    return "\n".join(out)


def pfsense_tables(state: dict) -> dict[str, int]:
    """One routing table per pfSense address: {address: table id}."""
    hops = sorted({p["pfsense_ip"] for p in state["peers"] if p["default_route"] == "pfsense" and p["pfsense_ip"]})
    return {ip: TABLE_BASE + i for i, ip in enumerate(hops)}


def parse_dump(text: str) -> dict:
    """``wg show <if> dump`` to {public_key, listen_port, peers: {pubkey: {...}}}."""
    lines = [line.split("\t") for line in text.strip().splitlines() if line.strip()]
    if not lines:
        return {"peers": {}}
    head = lines[0]
    peers = {}
    for f in lines[1:]:
        if len(f) < 8:
            continue
        peers[f[0]] = {"endpoint": "" if f[2] == "(none)" else f[2], "allowed_ips": f[3],
                       "handshake": int(f[4] or 0), "rx": int(f[5] or 0), "tx": int(f[6] or 0)}
    return {"public_key": head[1] if len(head) > 1 else "", "listen_port": int(head[2]) if len(head) > 2 else 0,
            "peers": peers}


# -------------------------------------------------------------- applying
class Hub:
    def __init__(self, data_dir: Path, hub_dir: Path):
        self.state_file = data_dir / "hub" / "state.json"
        self.hub_dir = hub_dir
        self.applied = None
        self.site_routes: set[str] = set()
        self.error = ""

    def key(self) -> str:
        self.hub_dir.mkdir(parents=True, exist_ok=True)
        priv = self.hub_dir / "private_key"
        if not priv.exists():
            old = os.umask(0o077)
            try:
                priv.write_text(run("wg", "genkey").strip() + "\n")
            finally:
                os.umask(old)
            log.warning("made a new hub key pair")
        key = priv.read_text().strip()
        pub = run("wg", "pubkey", data=key).strip()
        if not (self.hub_dir / "public_key").exists() or (self.hub_dir / "public_key").read_text().strip() != pub:
            (self.hub_dir / "public_key").write_text(pub + "\n")
        return key

    def load(self) -> dict | None:
        try:
            return json.loads(self.state_file.read_text())
        except (OSError, ValueError):
            return None

    def apply(self, state: dict) -> None:
        key = self.key()
        if run("ip", "link", "show", IFACE, check=False) == "":
            run("ip", "link", "add", IFACE, "type", "wireguard")
        run("ip", "address", "replace", state["address"], "dev", IFACE)
        conf = Path("/run/usm") / f"{IFACE}.conf"
        conf.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(conf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(render_wg(state, key))
        run("wg", "syncconf", IFACE, str(conf))
        run("ip", "link", "set", IFACE, "mtu", "1420", "up")
        # Site networks behind boxes.
        wanted = {n for p in state["peers"] for n in p["site_networks"]}
        for net in wanted:
            run("ip", "route", "replace", net, "dev", IFACE)
        for net in self.site_routes - wanted:
            run("ip", "route", "del", net, "dev", IFACE, check=False)
        self.site_routes = wanted
        self._pfsense(state)
        run("nft", "-f", "-", data=render_nft(state))
        self._docker_user()
        if Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() != "1":
            log.error("net.ipv4.ip_forward is 0 on this host: boxes can't reach anything past the hub")
        self.applied = state["version"]
        log.warning("applied state %s: %d peer(s)", state["version"], len(state["peers"]))

    def _pfsense(self, state: dict) -> None:
        for _ in range(4096):  # drop all of our old rules
            if subprocess.run(["ip", "rule", "del", "priority", str(RULE_PRIORITY)], capture_output=True).returncode:
                break
        tables = pfsense_tables(state)
        for hop, table in tables.items():
            run("ip", "route", "replace", state["tunnel_net"], "dev", IFACE, "table", str(table))
            run("ip", "route", "replace", "default", "via", hop, "table", str(table))
        for p in state["peers"]:
            if p["default_route"] == "pfsense" and p["pfsense_ip"] in tables:
                run("ip", "rule", "add", "from", p["tunnel_ip"], "lookup", str(tables[p["pfsense_ip"]]),
                    "priority", str(RULE_PRIORITY))

    def _docker_user(self) -> None:
        """Docker sets FORWARD to drop; let wg0 through (our nftables table does the real filtering)."""
        if subprocess.run(["iptables", "-nL", "DOCKER-USER"], capture_output=True).returncode != 0:
            return
        for direction in ("-i", "-o"):
            rule = ["DOCKER-USER", direction, IFACE, "-j", "ACCEPT"]
            if subprocess.run(["iptables", "-C", *rule], capture_output=True).returncode != 0:
                run("iptables", "-I", *rule)

    def status(self) -> None:
        dump = parse_dump(run("wg", "show", IFACE, "dump", check=False))
        dump.update(updated=time.time(), applied_version=self.applied, error=self.error)
        tmp = self.hub_dir / "status.json.tmp"
        tmp.write_text(json.dumps(dump, indent=1))
        os.replace(tmp, self.hub_dir / "status.json")

    def loop(self, interval: float = 3.0) -> None:
        self.key()
        last_status = 0.0
        while True:
            state = self.load()
            exists = run("ip", "link", "show", IFACE, check=False) != ""
            if state and (state.get("version") != self.applied or not exists):
                try:
                    self.apply(state)
                    self.error = ""
                except (RuntimeError, OSError) as exc:
                    self.error = str(exc)[:500]
                    log.error("apply failed: %s", exc)
            if time.time() - last_status > 10:
                try:
                    self.status()
                except OSError as exc:
                    log.error("status failed: %s", exc)
                last_status = time.time()
            time.sleep(interval)


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", stream=sys.stdout)
    hub = Hub(Path(os.environ.get("USM_DATA_DIR", "/usm")), Path(os.environ.get("USM_HUB_DIR", "/hub")))
    hub.loop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
