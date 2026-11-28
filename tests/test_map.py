import json

from conftest import login


def _client_id(app, name):
    from lse.web import auth
    with app.app_context():
        return auth.db().execute("SELECT id FROM clients WHERE name = ?", (name,)).fetchone()[0]


def test_login_lands_on_clients_page(admin):
    r = admin.get("/")
    assert r.status_code == 302 and "/clients/pick" in r.location
    page = admin.get("/clients/pick").data.decode()
    assert "Which client?" in page and "Default" in page and "Sample Co (sample data)" in page
    assert "Sample data" in page and "Create client" in page


def test_pick_opens_map_and_index_follows(admin):
    r = admin.post("/clients/select", data={"client_id": "1", "csrf_token": admin.csrf})
    assert r.status_code == 302 and r.location.endswith("/map")
    assert admin.get("/").location.endswith("/map")
    page = admin.get("/map").data.decode()
    assert "Default" in page and "LSE hub" in page


def test_create_client_from_pick_opens_its_map(admin):
    r = admin.post("/clients", data={"name": "Acme", "from": "pick", "csrf_token": admin.csrf})
    assert r.location.endswith("/map")
    assert "Acme" in admin.get("/map").data.decode()


def test_sample_client_has_devices_and_cables(admin, app):
    sid = _client_id(app, "Sample Co (sample data)")
    admin.post("/clients/select", data={"client_id": str(sid), "csrf_token": admin.csrf})
    page = admin.get("/map").data.decode()
    assert "Sample data." in page and "edge-fw01" in page and "core-sw01" in page
    data = admin.get("/map/data").get_json()
    names = {n["name"] for n in data["nodes"]}
    assert {"LSE hub", "edge-fw01", "core-sw01", "oob-box01", "ap-lobby", "isp-modem"} <= names
    assert all(n["sample"] for n in data["nodes"] if n["key"].startswith("d:"))
    assert len(data["links"]) == 5


def test_deleted_sample_stays_deleted(admin, app):
    sid = _client_id(app, "Sample Co (sample data)")
    admin.post(f"/clients/{sid}", data={"action": "delete", "csrf_token": admin.csrf})
    from lse.web import auth
    with app.app_context():
        auth._init_db(auth.data_dir())  # what a restart does
        db = auth.db()
        assert db.execute("SELECT COUNT(*) FROM clients WHERE sample = 1").fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM devices WHERE client_id = ?", (sid,)).fetchone()[0] == 0


def test_servers_show_on_map_with_tunnel(admin):
    admin.post("/clients/select", data={"client_id": "1", "csrf_token": admin.csrf})
    admin.post("/servers", data={"name": "oob-1", "csrf_token": admin.csrf})
    data = admin.get("/map/data").get_json()
    srv = [n for n in data["nodes"] if n["kind"] == "lse"]
    assert srv and srv[0]["name"] == "oob-1" and srv[0]["state"] == "waiting for install"
    assert any(l["tunnel"] and l["b"] == srv[0]["key"] for l in data["links"])


def test_add_device_cable_layout_and_delete(admin):
    admin.post("/clients/select", data={"client_id": "1", "csrf_token": admin.csrf})
    r = admin.post("/devices", data={"name": "fw1", "kind": "firewall", "address": "10.0.0.1",
                                     "link_to": "hub", "label": "WAN", "csrf_token": admin.csrf})
    assert r.status_code == 302
    data = admin.get("/map/data").get_json()
    dev = next(n for n in data["nodes"] if n["name"] == "fw1")
    assert any(l["a"] == "hub" and l["b"] == dev["key"] and l["label"] == "WAN" for l in data["links"])
    r = admin.post("/map/layout", json={"pos": {dev["key"]: {"x": 300, "y": 200}, "evil<script>": {"x": 1, "y": 1}}},
                   headers={"X-CSRF-Token": admin.csrf})
    assert r.status_code == 200
    assert admin.get("/map/data").get_json()["layout"] == {dev["key"]: {"x": 300, "y": 200}}
    did = int(dev["key"][2:])
    assert b"fw1" in admin.get(f"/devices/{did}").data
    admin.post(f"/devices/{did}", data={"name": "fw-renamed", "kind": "router", "address": "", "csrf_token": admin.csrf})
    assert b"fw-renamed" in admin.get(f"/devices/{did}").data
    admin.post(f"/devices/{did}/delete", data={"csrf_token": admin.csrf})
    data = admin.get("/map/data").get_json()
    assert not any(n["name"] == "fw-renamed" for n in data["nodes"]) and not any(l["id"] for l in data["links"])


def test_bad_device_and_cable_input(admin):
    admin.post("/clients/select", data={"client_id": "1", "csrf_token": admin.csrf})
    r = admin.post("/devices", data={"name": "<b>", "kind": "switch", "csrf_token": admin.csrf}, follow_redirects=True)
    assert b"Device names are" in r.data
    r = admin.post("/devices", data={"name": "x", "kind": "toaster", "csrf_token": admin.csrf}, follow_redirects=True)
    assert b"Pick what kind" in r.data
    r = admin.post("/map/links", data={"a": "hub", "b": "hub", "csrf_token": admin.csrf}, follow_redirects=True)
    assert b"Pick two different boxes" in r.data


def test_devices_are_kept_per_client(admin, app):
    sample = _client_id(app, "Sample Co (sample data)")
    from lse.web import auth
    with app.app_context():
        did = auth.db().execute("SELECT id FROM devices WHERE client_id = ?", (sample,)).fetchone()[0]
    admin.post("/clients/select", data={"client_id": "1", "csrf_token": admin.csrf})
    assert admin.get(f"/devices/{did}").status_code == 404
    r = admin.post("/map/links", data={"a": "hub", "b": f"d:{did}", "csrf_token": admin.csrf}, follow_redirects=True)
    assert b"Pick two different boxes" in r.data


def test_viewer_cannot_edit_map(app, admin):
    from lse.web import auth
    with app.app_context():
        auth.create_user("viewer1", "correct-horse-battery-2", "user")
        uid = auth.db().execute("SELECT id FROM users WHERE username = 'viewer1'").fetchone()[0]
        auth.db().execute("INSERT INTO client_members (client_id, user_id, role) VALUES (1, ?, 'viewer')", (uid,))
        auth.db().commit()
    c = app.test_client()
    csrf = login(c, "viewer1", "correct-horse-battery-2")
    assert "/clients/pick" in c.get("/").location
    page = c.get("/clients/pick").data.decode()
    assert "Default" in page and "Sample Co" not in page and "Create client" not in page
    assert c.get("/map").status_code == 200
    assert c.post("/devices", data={"name": "x", "kind": "switch", "csrf_token": csrf}).status_code == 403
    assert c.post("/map/layout", json={"pos": {}}, headers={"X-CSRF-Token": csrf}).status_code == 403
