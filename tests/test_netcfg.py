import pytest

from lse import netcfg

from conftest import wg_pub


def test_address_plan():
    assert str(netcfg.hub_ip()) == "10.250.0.1"
    assert str(netcfg.client_subnet(3)) == "10.250.3.0/24"
    assert netcfg.next_free_index([1, 2, 4]) == 3
    assert netcfg.next_tunnel_ip(3, ["10.250.3.1"]) == "10.250.3.2"
    with pytest.raises(ValueError):
        netcfg.client_subnet(255)


def test_wg_key():
    assert netcfg.wg_key(wg_pub()) == wg_pub()
    for bad in ("", "abc", "x" * 44, wg_pub()[:-2] + "=="[:0]):
        with pytest.raises(netcfg.Invalid):
            netcfg.wg_key(bad)


def test_rules_parse_and_text():
    rules = netcfg.rules("10.20.0.0/16\n198.51.100.7 tcp 22,443  # jump host\n8.8.8.8 udp 53\n1.1.1.1 icmp")
    assert rules == [
        {"cidr": "10.20.0.0/16", "proto": "any", "ports": ""},
        {"cidr": "198.51.100.7/32", "proto": "tcp", "ports": "22,443"},
        {"cidr": "8.8.8.8/32", "proto": "udp", "ports": "53"},
        {"cidr": "1.1.1.1/32", "proto": "icmp", "ports": ""},
    ]
    assert netcfg.rules(netcfg.rules_text(rules)) == rules


@pytest.mark.parametrize("bad", ["nope", "10.0.0.0/8 gre", "10.0.0.0/8 icmp 22", "10.0.0.0/8 tcp 0", "10.0.0.0/8 tcp 99999",
                                 "10.0.0.0/8 tcp 22 extra", "2001:db8::/32"])
def test_rules_refuse(bad):
    with pytest.raises(netcfg.Invalid):
        netcfg.rules(bad)


def test_networks():
    assert netcfg.networks("192.168.1.5/24\n192.168.1.0/24", "Site") == ["192.168.1.0/24"]
    with pytest.raises(netcfg.Invalid, match="tunnel"):
        netcfg.networks("10.250.4.0/24", "Site")
    with pytest.raises(netcfg.Invalid, match="public"):
        netcfg.networks("192.168.1.1", "Static route", public_only=True)
    assert netcfg.networks("203.0.113.0/24", "Static route", public_only=False) == ["203.0.113.0/24"]
    with pytest.raises(netcfg.Invalid, match="default route"):
        netcfg.networks("0.0.0.0/0", "Site")


def test_overlapping_sites():
    assert netcfg.overlapping_sites(["192.168.1.0/24"], {"b": ["192.168.2.0/24"]}) is None
    assert "overlaps" in netcfg.overlapping_sites(["192.168.0.0/16"], {"b": ["192.168.2.0/24"]})


def _server(**kw):
    base = {"id": 5, "client_id": 1, "name": "oob1", "status": "enrolled", "wg_pubkey": wg_pub(), "tunnel_ip": "10.250.1.1",
            "default_route": "local", "pfsense_ip": "", "egress_mode": "open", "egress_rules": "[]",
            "site_networks": '["192.168.10.0/24"]', "public_routes": "[]"}
    base.update(kw)
    return base


def test_hub_state_and_pillar():
    state = netcfg.hub_state([_server(), _server(id=6, status="pending", wg_pubkey=None)], 51820, ["10.40.45.0/24"])
    assert len(state["peers"]) == 1
    assert state["peers"][0]["allowed_ips"] == ["10.250.1.1/32", "192.168.10.0/24"]
    assert state["address"] == "10.250.0.1/16" and state["version"]
    # pfSense without an address falls back to the local gateway
    assert netcfg.hub_state([_server(default_route="pfsense")], 51820, [])["peers"][0]["default_route"] == "local"
    p = netcfg.pillar(_server(), "wg.example.com:51820")["lse"]
    assert p["tunnel"]["endpoint_host"] == "wg.example.com" and p["tunnel"]["endpoint_port"] == 51820
    assert p["site_networks"] == ["192.168.10.0/24"]
