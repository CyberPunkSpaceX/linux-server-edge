import importlib.machinery
import importlib.util
import tarfile
from pathlib import Path

from lse import hubd, netcfg

from conftest import wg_pub

ROOT = Path(__file__).resolve().parents[1]


def _load_lse_net():
    path = ROOT / "salt" / "states" / "lse" / "files" / "lse-net"
    loader = importlib.machinery.SourceFileLoader("lse_net", str(path))
    spec = importlib.util.spec_from_loader("lse_net", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _servers():
    return [
        {"id": 1, "client_id": 1, "name": "a", "status": "enrolled", "wg_pubkey": wg_pub(1), "tunnel_ip": "10.250.1.1",
         "default_route": "master", "pfsense_ip": "", "egress_mode": "allowlist",
         "egress_rules": '[{"cidr": "8.8.8.8/32", "proto": "udp", "ports": "53"}]',
         "site_networks": '["192.168.10.0/24"]', "public_routes": "[]"},
        {"id": 2, "client_id": 2, "name": "b", "status": "enrolled", "wg_pubkey": wg_pub(2), "tunnel_ip": "10.250.2.1",
         "default_route": "pfsense", "pfsense_ip": "10.40.45.254", "egress_mode": "open", "egress_rules": "[]",
         "site_networks": "[]", "public_routes": "[]"},
    ]


def test_hub_nft():
    state = netcfg.hub_state(_servers(), 51820, ["10.40.45.0/24"])
    nft = hubd.render_nft(state)
    assert 'iifname "wg0" ip saddr 10.250.1.1 jump peer_1' in nft
    assert "ip daddr 8.8.8.8/32 udp dport { 53 } accept" in nft
    assert "ip daddr 10.250.0.0/16 drop" in nft  # no box-to-box
    assert 'ip saddr { 10.250.1.1 } ip daddr != 10.250.0.0/16 oifname != "wg0" masquerade' in nft
    assert 'tcp dport { 4505, 4506 } iifname != { "wg0", "lo" } drop' in nft
    assert "10.250.2.1" not in nft.split("lse_hub_nat {\n", 2)[-1].split("oifname \"wg0\" ip saddr")[0]
    assert nft.count("{") == nft.count("}")


def test_hub_wg_and_pfsense():
    state = netcfg.hub_state(_servers(), 51820, [])
    conf = hubd.render_wg(state, "PRIVATE")
    assert "ListenPort = 51820" in conf and "AllowedIPs = 10.250.1.1/32, 192.168.10.0/24" in conf
    assert hubd.pfsense_tables(state) == {"10.40.45.254": 1000}


def test_parse_dump():
    text = ("PRIV\tPUB\t51820\toff\n"
            f"{wg_pub(1)}\t(none)\t198.51.100.1:40000\t10.250.1.1/32\t1700000000\t100\t200\t25\n")
    d = hubd.parse_dump(text)
    assert d["public_key"] == "PUB" and d["peers"][wg_pub(1)]["handshake"] == 1700000000


def test_box_firewall_and_routes():
    net = _load_lse_net()
    cfg = netcfg.pillar(_servers()[0], "wg.example.com:51820")["lse"]
    cfg["public_routes"] = ["203.0.113.10/32"]
    nft = net.render_nft(cfg, "198.51.100.9")
    assert "policy drop" in nft and "ip daddr 198.51.100.9 udp dport 51820 accept" in nft
    assert "ip daddr 8.8.8.8/32 udp dport { 53 } accept" in nft
    assert 'iifname "lse0" ip daddr { 192.168.10.0/24 } accept' in nft and "masquerade" in nft
    assert nft.count("{") == nft.count("}")
    gw = {"gateway": "192.168.1.1", "dev": "eth0"}
    routes = net.wanted_routes(cfg, gw, "198.51.100.9")
    assert ["203.0.113.10/32", "via", "192.168.1.1", "dev", "eth0"] in routes
    assert ["198.51.100.9/32", "via", "192.168.1.1", "dev", "eth0"] in routes
    assert ["0.0.0.0/1", "dev", "lse0"] in routes and ["128.0.0.0/1", "dev", "lse0"] in routes


def test_box_open_mode_has_no_output_chain_and_safe_drops_default():
    net = _load_lse_net()
    cfg = netcfg.pillar({**_servers()[1], "default_route": "local", "site_networks": "[]"}, "wg.example.com:51820")["lse"]
    nft = net.render_nft(cfg, None)
    assert "chain output" not in nft and "chain forward" not in nft
    s = net.safe(netcfg.pillar(_servers()[0], "wg.example.com:51820")["lse"])
    routes = net.wanted_routes(s, {"gateway": "192.168.1.1", "dev": "eth0"}, "198.51.100.9")
    assert ["0.0.0.0/1", "dev", "lse0"] not in routes


def test_backup(tmp_path):
    import sqlite3
    from lse import backup
    data, hub, out = tmp_path / "d", tmp_path / "h", tmp_path / "o"
    data.mkdir(); hub.mkdir()
    sqlite3.connect(data / "lse.db").execute("CREATE TABLE t (x)").connection.commit()
    (hub / "private_key").write_text("k")
    for day in ("2026-01-01", "2026-01-02", "2026-01-03"):
        backup.backup_once(data, hub, out, keep=2, stamp=day)
    assert sorted(p.name for p in out.iterdir()) == ["hub-2026-01-02.tar", "hub-2026-01-03.tar",
                                                       "lse-2026-01-02.db", "lse-2026-01-03.db"]
    assert tarfile.open(out / "hub-2026-01-03.tar").getnames() == ["private_key"]


def test_box_site_pfsense_direct():
    net = _load_lse_net()
    srv = {**_servers()[1], "default_route": "pfsense_direct", "pf_endpoint": "fw.site.example:51821",
           "pf_pubkey": wg_pub(7), "pf_address": "10.99.0.2/24", "egress_mode": "allowlist"}
    cfg = netcfg.pillar(srv, "wg.example.com:51820")["lse"]
    assert cfg["default_route"] == "pfsense_direct" and net.pf_endpoint(cfg) == ("fw.site.example", 51821)
    gw = {"gateway": "192.168.1.1", "dev": "eth0"}
    routes = net.wanted_routes(cfg, gw, "198.51.100.9", "198.51.100.20")
    assert ["0.0.0.0/1", "dev", "lse1"] in routes and ["0.0.0.0/1", "dev", "lse0"] not in routes
    assert ["198.51.100.20/32", "via", "192.168.1.1", "dev", "eth0"] in routes
    assert "ip daddr 198.51.100.20 udp dport 51821 accept" in net.render_nft(cfg, "198.51.100.9", "198.51.100.20")
    # the hub neither NATs nor policy-routes it
    state = netcfg.hub_state([srv], 51820, [])
    assert "masquerade" not in hubd.render_nft(state).split("lse_hub_nat {\n", 2)[-1]
    assert hubd.pfsense_tables(state) == {}
    # incomplete settings fall back to the local gateway
    half = netcfg.pillar({**srv, "pf_pubkey": ""}, "wg.example.com:51820")["lse"]
    assert half["default_route"] == "local"


def test_salt_state_renders():
    import jinja2
    import yaml
    text = (ROOT / "salt" / "states" / "lse" / "init.sls").read_text()
    pil = netcfg.pillar(_servers()[0], "wg.example.com:51820", "ssh-ed25519 AAAAkey lse-portal")
    data = yaml.safe_load(jinja2.Template(text).render(pillar=pil))
    assert data["/home/lse/.ssh/authorized_keys"]["file.managed"][0]["contents"].startswith('from="10.250.0.1",')
    assert "lse-net-apply" in data and "lse-user" in data
    assert yaml.safe_load(jinja2.Template(text).render(pillar={})) is None


def test_salt_desktop_state_renders():
    import jinja2
    import yaml
    from lse.web import desktop
    text = (ROOT / "salt" / "states" / "lse" / "init.sls").read_text()
    s = dict(_servers()[0], desktop=1, desktop_password="Pw-abc_123")
    pil = netcfg.pillar(s, "wg.example.com:51820", "ssh-ed25519 AAAAkey lse-portal")
    pil.update(desktop.pillar(s))
    assert "lse_desktop" not in pil["lse"]  # never lands in /etc/lse/net.json
    data = yaml.safe_load(jinja2.Template(text).render(pillar=pil))
    user = {k: v for d in data["lse-desktop-user"]["user.present"] for k, v in d.items()}
    assert user["password"] == "Pw-abc_123" and user["hash_password"] is True
    port = {k: v for d in data["lse-xrdp-port"]["file.replace"] for k, v in d.items()}
    assert port["repl"] == f"port=tcp://{s['tunnel_ip']}:3389"
    assert "lse-firefox" in data and "lse-xrdp-off" not in data
    off = dict(s, desktop=0)
    pil = netcfg.pillar(off, "wg.example.com:51820", "ssh-ed25519 AAAAkey lse-portal")
    pil.update(desktop.pillar(off))
    data = yaml.safe_load(jinja2.Template(text).render(pillar=pil))
    assert "lse-xrdp-off" in data and "lse-desktop-user" not in data
