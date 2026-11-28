import json

from conftest import SALT_PUB, data_json, login, wg_pub


def test_first_login_must_change_password(app):
    c = app.test_client()
    login(c)
    r = c.get("/servers")
    assert r.status_code == 302 and "/account" in r.location


def test_login_wrong_password(app):
    r = app.test_client().post("/login", data={"username": "admin", "password": "nope"})
    assert b"Wrong username or password" in r.data


def test_pick_client_after_login_with_two_clients(admin):
    admin.post("/clients", data={"name": "Acme", "csrf_token": admin.csrf})
    with admin.session_transaction() as s:
        s.pop("client_chosen", None)
    r = admin.get("/")
    assert r.status_code == 302 and "/clients/pick" in r.location
    page = admin.get("/clients/pick").data
    assert b"Which client?" in page and b"Acme" in page and b"Default" in page


def test_new_client_gets_next_subnet(admin):
    admin.post("/clients", data={"name": "Acme", "csrf_token": admin.csrf})
    page = admin.get("/clients").data
    assert b"10.250.1.0/24" in page and b"10.250.2.0/24" in page


def test_csrf_required(admin):
    r = admin.post("/servers", data={"name": "x"})
    assert r.status_code == 400


def _add_server(admin, name="oob-1"):
    r = admin.post("/servers", data={"name": name, "csrf_token": admin.csrf})
    assert r.status_code == 302
    page = admin.get(r.location).data.decode()
    token = page.split("/agent/install/")[1].split(" ")[0]
    return int(r.location.rsplit("/", 1)[1]), token, page


def test_enroll_flow(admin, app, hub_ready, tmp_path):
    sid, token, page = _add_server(admin)
    assert "curl -fsSL https://servers.example.com/agent/install/" in page
    # the command is shown once
    assert "/agent/install/" not in admin.get(f"/servers/{sid}").data.decode()

    anon = app.test_client()
    script = anon.get(f"/agent/install/{token}")
    assert script.status_code == 200 and script.mimetype == "text/x-shellscript"
    text = script.data.decode()
    assert "MINION_ID=usm-1" in text and "HUB_IP=10.250.0.1" in text and f"TOKEN={token}" in text
    assert "__" not in text.split("set -euo pipefail", 1)[1].split("say()", 1)[0]

    r = anon.post("/agent/register", json={"token": token, "hostname": "box1", "os_release": "Ubuntu 24.04",
                                           "wg_pubkey": wg_pub(1), "salt_pubkey": SALT_PUB})
    assert r.status_code == 200, r.data
    cfg = r.get_json()
    assert cfg["tunnel_ip"] == "10.250.1.1" and cfg["hub_pubkey"] == wg_pub(99)
    assert cfg["endpoint"] == "wg.example.com:51820" and cfg["minion_id"] == "usm-1"

    # token works once
    again = anon.post("/agent/register", json={"token": token, "wg_pubkey": wg_pub(2), "salt_pubkey": SALT_PUB})
    assert again.status_code == 403
    assert anon.get(f"/agent/install/{token}").status_code == 404

    state = data_json(tmp_path, "hub", "state.json")
    assert [p["tunnel_ip"] for p in state["peers"]] == ["10.250.1.1"]
    minions = data_json(tmp_path, "salt", "minions.json")["minions"]
    assert minions["usm-1"]["pub"] == SALT_PUB
    assert data_json(tmp_path, "salt", "pillar", "top.sls") == {"base": {"usm-1": ["usm-1"]}}

    # check-in with the box's own secret
    ok = anon.post("/agent/checkin", json={}, headers={"X-USM-Server": str(sid), "X-USM-Secret": cfg["agent_secret"]})
    assert ok.status_code == 200
    bad = anon.post("/agent/checkin", json={}, headers={"X-USM-Server": str(sid), "X-USM-Secret": "guess"})
    assert bad.status_code == 403


def test_install_refused_when_hub_not_ready(admin, app):
    _, token, _ = _add_server(admin)
    r = app.test_client().get(f"/agent/install/{token}")
    assert r.status_code == 503 and b"exit 1" in r.data


def _enroll(admin, app, name="oob-1", seed=1):
    sid, token, _ = _add_server(admin, name)
    r = app.test_client().post("/agent/register", json={"token": token, "wg_pubkey": wg_pub(seed), "salt_pubkey": SALT_PUB})
    assert r.status_code == 200, r.data
    return sid


def test_settings_publish(admin, app, hub_ready, tmp_path):
    sid = _enroll(admin, app)
    r = admin.post(f"/servers/{sid}/settings", data={
        "csrf_token": admin.csrf, "default_route": "master", "egress_mode": "allowlist",
        "egress_rules": "10.20.0.0/16\n198.51.100.7 tcp 22,443", "site_networks": "192.168.10.0/24",
        "public_routes": "8.8.4.4/32 # office", "pfsense_ip": ""})
    assert r.status_code == 302
    pillar = data_json(tmp_path, "salt", "pillar", f"usm-{sid}.sls")["usm"]
    assert pillar["default_route"] == "master" and pillar["public_routes"] == ["8.8.4.4/32"]
    assert pillar["egress"]["rules"][1] == {"cidr": "198.51.100.7/32", "proto": "tcp", "ports": "22,443"}
    peer = data_json(tmp_path, "hub", "state.json")["peers"][0]
    assert peer["allowed_ips"] == ["10.250.1.1/32", "192.168.10.0/24"]


def test_settings_refuse_bad_input(admin, app, hub_ready, tmp_path):
    sid = _enroll(admin, app)
    r = admin.post(f"/servers/{sid}/settings", data={"csrf_token": admin.csrf, "default_route": "pfsense", "pfsense_ip": "",
                                                    "egress_mode": "open"}, follow_redirects=True)
    assert b"pfSense address" in r.data
    r = admin.post(f"/servers/{sid}/settings", data={"csrf_token": admin.csrf, "default_route": "local",
                                                    "egress_mode": "open", "public_routes": "192.168.1.1"},
                   follow_redirects=True)
    assert b"not a public address" in r.data


def test_site_networks_cannot_overlap(admin, app, hub_ready):
    a = _enroll(admin, app, "a", 1)
    b = _enroll(admin, app, "b", 2)
    admin.post(f"/servers/{a}/settings", data={"csrf_token": admin.csrf, "default_route": "local", "egress_mode": "open",
                                               "site_networks": "192.168.1.0/24"})
    r = admin.post(f"/servers/{b}/settings", data={"csrf_token": admin.csrf, "default_route": "local",
                                                   "egress_mode": "open", "site_networks": "192.168.1.0/25"},
                   follow_redirects=True)
    assert b"overlaps" in r.data


def test_remove_server_revokes(admin, app, hub_ready, tmp_path):
    sid = _enroll(admin, app)
    admin.post(f"/servers/{sid}/delete", data={"csrf_token": admin.csrf})
    assert data_json(tmp_path, "hub", "state.json")["peers"] == []
    assert data_json(tmp_path, "salt", "minions.json")["minions"] == {}
    assert not (tmp_path / "data" / "salt" / "pillar" / f"usm-{sid}.sls").exists()


def test_viewer_cannot_add_or_see_other_clients(admin, app, hub_ready):
    from usm.web import auth
    admin.post("/clients", data={"name": "Acme", "csrf_token": admin.csrf})
    admin.post("/users", data={"csrf_token": admin.csrf, "username": "viewer1", "password": "long-enough-pw",
                               "level": "viewer", "scope": "some", "clients": "2"})
    admin.post("/clients/select", data={"client_id": "1", "csrf_token": admin.csrf})
    sid = _enroll(admin, app)  # in Default (client 1)
    v = app.test_client()
    v.csrf = login(v, "viewer1", "long-enough-pw")
    assert v.post("/servers", data={"name": "x", "csrf_token": v.csrf}).status_code == 403
    assert v.get(f"/servers/{sid}").status_code == 404
    assert b"Default" not in v.get("/servers").data


def test_hub_page_admin_only(admin, app, hub_ready):
    assert admin.get("/hub").status_code == 200
    admin.post("/users", data={"csrf_token": admin.csrf, "username": "ed", "password": "long-enough-pw",
                               "level": "editor", "scope": "all"})
    e = app.test_client()
    login(e, "ed", "long-enough-pw")
    assert e.get("/hub").status_code == 403


def test_healthz(app):
    assert app.test_client().get("/healthz").get_json()["ok"] is True


def test_token_expiry_and_cancel(admin, app, hub_ready):
    import time as _time
    from unittest import mock
    r = admin.post("/servers", data={"name": "short", "minutes": "15", "csrf_token": admin.csrf})
    sid = int(r.location.rsplit("/", 1)[1])
    page = admin.get(r.location).data.decode()
    assert "15 minutes" in page
    token = page.split("/agent/install/")[1].split(" ")[0]
    anon = app.test_client()
    assert anon.get(f"/agent/install/{token}").status_code == 200
    later = _time.time() + 16 * 60
    with mock.patch("usm.web.agent.time.time", return_value=later):
        assert anon.get(f"/agent/install/{token}").status_code == 404
    # a fresh one, then cancel it
    admin.post(f"/servers/{sid}/token", data={"minutes": "60", "csrf_token": admin.csrf})
    page = admin.get(f"/servers/{sid}").data.decode()
    token2 = page.split("/agent/install/")[1].split(" ")[0]
    assert token2 != token
    admin.post(f"/servers/{sid}/token/cancel", data={"csrf_token": admin.csrf})
    assert anon.get(f"/agent/install/{token2}").status_code == 404
    assert anon.post("/agent/register", json={"token": token2}).status_code == 403


def test_settings_pfsense_direct(admin, app, hub_ready, tmp_path):
    sid = _enroll(admin, app)
    base = {"csrf_token": admin.csrf, "default_route": "pfsense_direct", "egress_mode": "open"}
    r = admin.post(f"/servers/{sid}/settings", data={**base, "pf_endpoint": "nope", "pf_pubkey": wg_pub(7),
                                                    "pf_address": "10.99.0.2/24"}, follow_redirects=True)
    assert b"should look like" in r.data
    admin.post(f"/servers/{sid}/settings", data={**base, "pf_endpoint": "fw.site.example:51821", "pf_pubkey": wg_pub(7),
                                                "pf_address": "10.99.0.2/24"})
    pillar = data_json(tmp_path, "salt", "pillar", f"usm-{sid}.sls")["usm"]
    assert pillar["default_route"] == "pfsense_direct"
    assert pillar["pfsense_direct"] == {"endpoint": "fw.site.example:51821", "pubkey": wg_pub(7), "address": "10.99.0.2/24"}
