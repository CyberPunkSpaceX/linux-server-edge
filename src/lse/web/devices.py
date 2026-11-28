"""The client map: every device of a client on one drawing, like Switch Config Builder's Global map.

The map shows three kinds of boxes:

* the LSE hub (always there, at the top),
* the client's enrolled servers, each tied to the hub by its WireGuard tunnel
  (green while the tunnel is up),
* other devices added by hand (firewalls, switches, access points, ...), with
  cables drawn between any two boxes.

Drag a box to move it; the layout is saved per client for everyone. Devices
added here are notes on a drawing: the portal never connects to them.

On the first start with this feature a sample client is created with a few
sample devices, so the map has something to show. It is marked as sample data
everywhere and can be deleted like any other client; it does not come back.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
from datetime import datetime, timezone

from flask import Blueprint, abort, flash, jsonify, redirect, render_template, request, url_for

from .. import netcfg
from . import auth, clients

bp = Blueprint("devices", __name__, template_folder="templates")
log = logging.getLogger("lse.devices")

KINDS = {"firewall": "Firewall", "router": "Router", "switch": "Switch", "server": "Server",
         "ap": "Access point", "modem": "Modem / ISP", "pc": "PC / laptop", "other": "Other"}
ADDRESS_RE = re.compile(r"^[A-Za-z0-9.:/_\-\[\] ]{0,80}$")
KEY_RE = re.compile(r"^(hub|s:\d+|d:\d+)$")
SAMPLE_NAME = "Sample Co (sample data)"

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'other',
    address TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    sample INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    UNIQUE (client_id, name)
);
CREATE TABLE IF NOT EXISTS device_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id INTEGER NOT NULL,
    a TEXT NOT NULL,          -- 'hub', 's:<server id>' or 'd:<device id>'
    b TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS map_layouts (
    client_id INTEGER PRIMARY KEY,
    data TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS app_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

# The sample client: an OOB box at a small office, behind its firewall.
SAMPLE_DEVICES = [
    ("edge-fw01", "firewall", "192.0.2.1", "Sample data. The office firewall; WAN is the ISP modem."),
    ("isp-modem", "modem", "203.0.113.1", "Sample data. The ISP's box. Nobody knows the admin password, as tradition demands."),
    ("core-sw01", "switch", "192.0.2.2", "Sample data. 24-port core switch."),
    ("oob-box01", "server", "192.0.2.10", "Sample data. Where an LSE box would sit: on the LAN, with its own tunnel out."),
    ("ap-lobby", "ap", "192.0.2.20", "Sample data. Ceiling access point. Blinks ominously."),
]
SAMPLE_LINKS = [("isp-modem", "edge-fw01", "WAN"), ("edge-fw01", "core-sw01", "port 1"),
                ("core-sw01", "oob-box01", "ge-0/0/10"), ("core-sw01", "ap-lobby", "ge-0/0/20"),
                ("hub", "oob-box01", "tunnel (sample)")]


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def migrate(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    cols = {r[1] for r in conn.execute("PRAGMA table_info(clients)")}
    if "sample" not in cols:
        conn.execute("ALTER TABLE clients ADD COLUMN sample INTEGER NOT NULL DEFAULT 0")
    if conn.execute("SELECT 1 FROM app_meta WHERE key = 'sample_seeded'").fetchone() is None:
        seed_sample(conn)
        conn.execute("INSERT INTO app_meta (key, value) VALUES ('sample_seeded', ?)", (_now(),))


def seed_sample(conn: sqlite3.Connection) -> int | None:
    """Create the sample client and its devices (once; a deleted sample stays deleted)."""
    if conn.execute("SELECT 1 FROM clients WHERE name = ?", (SAMPLE_NAME,)).fetchone():
        return None
    index = netcfg.next_free_index(r[0] for r in conn.execute("SELECT net_index FROM clients"))
    if index is None:
        return None
    cid = conn.execute("INSERT INTO clients (name, net_index, created_at, sample) VALUES (?, ?, ?, 1)",
                       (SAMPLE_NAME, index, _now())).lastrowid
    ids = {}
    for name, kind, address, notes in SAMPLE_DEVICES:
        ids[name] = conn.execute(
            "INSERT INTO devices (client_id, name, kind, address, notes, sample, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)",
            (cid, name, kind, address, notes, _now())).lastrowid
    key = lambda n: "hub" if n == "hub" else f"d:{ids[n]}"  # noqa: E731
    for a, b, label in SAMPLE_LINKS:
        conn.execute("INSERT INTO device_links (client_id, a, b, label) VALUES (?, ?, ?, ?)", (cid, key(a), key(b), label))
    return cid


def forget_client(conn: sqlite3.Connection, cid: int) -> None:
    """Called when a client is deleted."""
    for table in ("devices", "device_links", "map_layouts"):
        conn.execute(f"DELETE FROM {table} WHERE client_id = ?", (cid,))


# ------------------------------------------------------------- the data
def _servers(cid: int) -> list[dict]:
    return [dict(r) for r in auth.db().execute(
        "SELECT * FROM servers WHERE client_id = ? AND status != 'revoked' ORDER BY name COLLATE NOCASE", (cid,))]


def _devices(cid: int) -> list[dict]:
    return [dict(r) for r in auth.db().execute(
        "SELECT * FROM devices WHERE client_id = ? ORDER BY name COLLATE NOCASE", (cid,))]


def map_data(c: dict) -> dict:
    from . import servers as srv
    status = srv.hub_status()
    nodes = [{"key": "hub", "kind": "hub", "name": "LSE hub", "sub": str(netcfg.hub_ip()), "url": None, "online": True}]
    links = []
    for s in _servers(c["id"]):
        up = srv.online(s, status)
        state = "waiting for install" if s["status"] == "pending" else ("online" if up else "offline")
        nodes.append({"key": f"s:{s['id']}", "kind": "lse", "name": s["name"], "sub": s["tunnel_ip"] or state,
                      "state": state, "online": up, "url": url_for("servers.detail", sid=s["id"])})
        links.append({"id": None, "a": "hub", "b": f"s:{s['id']}", "label": "WireGuard", "tunnel": True, "online": up})
    for d in _devices(c["id"]):
        nodes.append({"key": f"d:{d['id']}", "kind": d["kind"], "kind_label": KINDS.get(d["kind"], "Other"),
                      "name": d["name"], "sub": d["address"], "sample": bool(d["sample"]),
                      "url": url_for("devices.detail", did=d["id"])})
    keys = {n["key"] for n in nodes}
    for r in auth.db().execute("SELECT * FROM device_links WHERE client_id = ? ORDER BY id", (c["id"],)):
        if r["a"] in keys and r["b"] in keys:
            links.append({"id": r["id"], "a": r["a"], "b": r["b"], "label": r["label"], "tunnel": False})
    row = auth.db().execute("SELECT data FROM map_layouts WHERE client_id = ?", (c["id"],)).fetchone()
    layout = {k: v for k, v in json.loads(row["data"] if row else "{}").items() if k in keys}
    return {"nodes": nodes, "links": links, "layout": layout}


def _key_ok(cid: int, key: str) -> bool:
    if not KEY_RE.match(key or ""):
        return False
    if key == "hub":
        return True
    kind, _, num = key.partition(":")
    table = "servers" if kind == "s" else "devices"
    extra = " AND status != 'revoked'" if kind == "s" else ""
    return auth.db().execute(f"SELECT 1 FROM {table} WHERE id = ? AND client_id = ?{extra}",
                             (int(num), cid)).fetchone() is not None


def _check_device(f, cid: int, did: int | None = None) -> dict:
    name = f.get("name", "").strip()
    if not clients.NAME_RE.match(name):
        raise ValueError("Device names are 1 to 80 characters, without quotes or angle brackets.")
    if auth.db().execute("SELECT 1 FROM devices WHERE client_id = ? AND name = ? AND id != ?",
                         (cid, name, did or 0)).fetchone():
        raise ValueError(f"There is already a device called {name} here.")
    kind = f.get("kind", "other")
    if kind not in KINDS:
        raise ValueError("Pick what kind of device it is.")
    address = f.get("address", "").strip()
    if not ADDRESS_RE.match(address):
        raise ValueError("Addresses are up to 80 characters: an IP, a subnet or a host name.")
    return {"name": name, "kind": kind, "address": address, "notes": f.get("notes", "")[:2000]}


# ------------------------------------------------------------ the pages
@bp.get("/map")
def map_page():
    c = clients.need("viewer")
    data = map_data(c)
    return render_template("devices/map.html", client=c, kinds=KINDS, can_edit=clients.has("editor"),
                           devices=_devices(c["id"]), data=data, nodes=data["nodes"], sample=bool(clients.is_sample(c["id"])),
                           subnet=netcfg.client_subnet(c["net_index"]))


@bp.get("/map/data")
def map_json():
    return jsonify(map_data(clients.need("viewer")))


@bp.post("/map/layout")
def map_layout():
    c = clients.need("editor")
    pos = (request.get_json(silent=True) or {}).get("pos")
    if not isinstance(pos, dict) or len(pos) > 2000:
        return jsonify(error="Send the positions as {key: {x, y}}."), 400
    clean = {}
    for k, p in pos.items():
        if KEY_RE.match(str(k)) and isinstance(p, dict) and all(isinstance(p.get(a), (int, float)) for a in "xy"):
            clean[k] = {"x": max(0, min(20000, round(p["x"]))), "y": max(0, min(20000, round(p["y"])))}
    auth.db().execute("INSERT INTO map_layouts (client_id, data) VALUES (?, ?) "
                      "ON CONFLICT (client_id) DO UPDATE SET data = excluded.data", (c["id"], json.dumps(clean)))
    auth.db().commit()
    return jsonify(ok=True)


@bp.post("/devices")
def create():
    c = clients.need("editor")
    try:
        d = _check_device(request.form, c["id"])
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(url_for("devices.map_page"))
    cur = auth.db().execute(
        "INSERT INTO devices (client_id, name, kind, address, notes, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (c["id"], d["name"], d["kind"], d["address"], d["notes"], _now()))
    link_to = request.form.get("link_to", "")
    if link_to and _key_ok(c["id"], link_to):
        auth.db().execute("INSERT INTO device_links (client_id, a, b, label) VALUES (?, ?, ?, ?)",
                          (c["id"], link_to, f"d:{cur.lastrowid}", request.form.get("label", "")[:40].strip()))
    auth.db().commit()
    log.warning("audit: %r added device %r to %r", auth.current_user()["username"], d["name"], c["name"])
    flash(f"{d['name']} is on the map.", "ok")
    return redirect(url_for("devices.map_page"))


def _device(did: int, role: str) -> tuple[dict, dict]:
    c = clients.need(role)
    row = auth.db().execute("SELECT * FROM devices WHERE id = ? AND client_id = ?", (did, c["id"])).fetchone()
    if row is None:
        abort(404)
    return c, dict(row)


@bp.get("/devices/<int:did>")
def detail(did: int):
    c, d = _device(did, "viewer")
    key = f"d:{did}"
    names = {n["key"]: n["name"] for n in map_data(c)["nodes"]}
    links = [{**dict(r), "other": names.get(r["b"] if r["a"] == key else r["a"], "?")} for r in auth.db().execute(
        "SELECT * FROM device_links WHERE client_id = ? AND (a = ? OR b = ?) ORDER BY id", (c["id"], key, key))]
    others = [(k, n) for k, n in names.items() if k != key]
    return render_template("devices/detail.html", d=d, kinds=KINDS, links=links, others=others,
                           can_edit=clients.has("editor"))


@bp.post("/devices/<int:did>")
def update(did: int):
    c, d = _device(did, "editor")
    try:
        new = _check_device(request.form, c["id"], did)
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(url_for("devices.detail", did=did))
    auth.db().execute("UPDATE devices SET name = ?, kind = ?, address = ?, notes = ? WHERE id = ?",
                      (new["name"], new["kind"], new["address"], new["notes"], did))
    auth.db().commit()
    flash("Saved.", "ok")
    return redirect(url_for("devices.detail", did=did))


@bp.post("/devices/<int:did>/delete")
def delete(did: int):
    c, d = _device(did, "editor")
    key = f"d:{did}"
    auth.db().execute("DELETE FROM device_links WHERE client_id = ? AND (a = ? OR b = ?)", (c["id"], key, key))
    auth.db().execute("DELETE FROM devices WHERE id = ?", (did,))
    auth.db().commit()
    log.warning("audit: %r removed device %r from %r", auth.current_user()["username"], d["name"], c["name"])
    flash(f"{d['name']} is off the map. It didn't feel a thing.", "ok")
    return redirect(url_for("devices.map_page"))


@bp.post("/map/links")
def link_create():
    c = clients.need("editor")
    a, b = request.form.get("a", ""), request.form.get("b", "")
    back = request.form.get("back") or url_for("devices.map_page")
    back = back if back.startswith("/") and not back.startswith("//") else url_for("devices.map_page")
    if a == b or not (_key_ok(c["id"], a) and _key_ok(c["id"], b)):
        flash("Pick two different boxes for the cable.", "error")
        return redirect(back)
    auth.db().execute("INSERT INTO device_links (client_id, a, b, label) VALUES (?, ?, ?, ?)",
                      (c["id"], a, b, request.form.get("label", "")[:40].strip()))
    auth.db().commit()
    flash("Cable added.", "ok")
    return redirect(back)


@bp.post("/map/links/<int:lid>/delete")
def link_delete(lid: int):
    c = clients.need("editor")
    auth.db().execute("DELETE FROM device_links WHERE id = ? AND client_id = ?", (lid, c["id"]))
    auth.db().commit()
    back = request.form.get("back") or url_for("devices.map_page")
    flash("Cable removed.", "ok")
    return redirect(back if back.startswith("/") and not back.startswith("//") else url_for("devices.map_page"))


def init_app(app) -> None:
    app.register_blueprint(bp)
