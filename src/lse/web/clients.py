"""Clients (tenants): each client has its own servers, tunnel subnet and policies.

The roles and the picker work like Switch Config Builder:

* Super Admins (users with the ``admin`` role) see and manage every client.
* In a client, a member is Read-only (``viewer``), Configurator (``editor``:
  adds servers and changes their settings) or Admin (``admin``: also removes
  servers).
* ``users.all_clients`` gives a user that role in every client, also new ones.

After sign-in every user lands on the Clients page: pick a client (or, as a
Super Admin, create one), which opens that client's device map. The top bar
switches client at any time.

Every client gets a network index N (1..254) and with it the tunnel subnet
10.250.N.0/24 (see lse.netcfg).
"""

from __future__ import annotations

import logging
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from flask import Blueprint, abort, flash, g, jsonify, redirect, render_template, request, session, url_for

from .. import netcfg
from . import auth

bp = Blueprint("clients", __name__, template_folder="templates")
log = logging.getLogger("lse.clients")

ROLES = ("viewer", "editor", "admin")
RANK = {r: i for i, r in enumerate(ROLES)}
LABELS = {"viewer": "Read-only", "editor": "Configurator", "admin": "Admin"}
NAME_RE = re.compile(r"^[^<>\"'`\\]{1,80}$")
FIRST_CLIENT = "Default"

SCHEMA = """
CREATE TABLE IF NOT EXISTS clients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    net_index INTEGER NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS client_members (
    client_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    role TEXT NOT NULL DEFAULT 'viewer',
    PRIMARY KEY (client_id, user_id)
);
"""


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def migrate(conn: sqlite3.Connection, folder: Path) -> None:
    conn.executescript(SCHEMA)
    if conn.execute("SELECT COUNT(*) FROM clients").fetchone()[0] == 0:
        conn.execute("INSERT INTO clients (name, net_index, created_at) VALUES (?, 1, ?)", (FIRST_CLIENT, _now()))


# --------------------------------------------------------------- lookups
def _is_server_admin(user=None) -> bool:
    user = user or auth.current_user()
    return bool(user) and user["role"] == "admin"


def my_clients() -> list[dict]:
    """The clients the signed-in user can open, with their role in each."""
    if "my_clients" in g:
        return g.my_clients
    user = auth.current_user()
    if user is None:
        return []
    if _is_server_admin(user):
        rows = auth.db().execute("SELECT id, name, net_index, sample, 'admin' AS role FROM clients ORDER BY name COLLATE NOCASE")
        g.my_clients = [dict(r) for r in rows]
        return g.my_clients
    everywhere = user["all_clients"] if user["all_clients"] in RANK else None
    rows = auth.db().execute(
        "SELECT c.id, c.name, c.net_index, c.sample, m.role FROM clients c LEFT JOIN client_members m ON m.client_id = c.id "
        "AND m.user_id = ? WHERE m.user_id IS NOT NULL OR ? ORDER BY c.name COLLATE NOCASE",
        (user["id"], everywhere is not None))
    out = []
    for r in rows:
        roles = [x for x in (r["role"], everywhere) if x in RANK]
        out.append({"id": r["id"], "name": r["name"], "net_index": r["net_index"], "sample": r["sample"],
                    "role": max(roles, key=RANK.get)})
    g.my_clients = out
    return g.my_clients


def current() -> dict | None:
    """The client picked in the switcher (or the first one the user can open)."""
    mine = my_clients()
    want = session.get("client_id")
    for c in mine:
        if c["id"] == want:
            return c
    return mine[0] if mine else None


def role_in(cid: int) -> str | None:
    for c in my_clients():
        if c["id"] == cid:
            return c["role"]
    return None


def has(role: str, c: dict | None = None) -> bool:
    c = c if c is not None else current()
    return bool(c) and RANK[c["role"]] >= RANK[role]


def need(role: str) -> dict:
    """The current client if the user has at least ``role`` there; otherwise stop with 403/409."""
    c = current()
    if c is None:
        abort(409, "You are not in any client yet. Ask an admin to add you to one.")
    if not has(role, c):
        abort(403, f"You need the {LABELS[role]} role in {c['name']} for this.")
    return c


def is_sample(cid: int) -> bool:
    return any(c["id"] == cid and c.get("sample") for c in my_clients())


def can_see_secrets(c: dict | None = None) -> bool:
    return has("editor", c)


# ----------------------------------------------------------- the switcher
@bp.post("/clients/select")
def select():
    try:
        cid = int(request.form.get("client_id", ""))
    except ValueError:
        abort(400)
    if role_in(cid) is None:
        abort(403)
    session["client_id"] = cid
    session["client_chosen"] = True
    return redirect(auth._safe_next(request.form.get("next") or url_for("devices.map_page")))


@bp.get("/clients/pick")
def pick_page():
    """After sign-in: pick the client to work on."""
    want = request.args.get("next") or ""
    next_url = want if want.startswith("/") and not want.startswith("//") and "\\" not in want else ""
    db = auth.db()
    servers = {r[0]: r[1] for r in db.execute(
        "SELECT client_id, COUNT(*) FROM servers WHERE status != 'revoked' GROUP BY client_id")}
    devices = {r[0]: r[1] for r in db.execute("SELECT client_id, COUNT(*) FROM devices GROUP BY client_id")}
    counts = {c["id"]: {"servers": servers.get(c["id"], 0), "devices": devices.get(c["id"], 0)} for c in my_clients()}
    return render_template("pick_client.html", next_url=next_url, server_admin=_is_server_admin(), counts=counts,
                           can_manage=_is_server_admin() or any(c["role"] == "admin" for c in my_clients()))


def start_redirect():
    """Send everyone to the Clients page once per sign-in (it is cleared on every sign-in)."""
    if not session.get("client_chosen") and (my_clients() or _is_server_admin()):
        return redirect(url_for("clients.pick_page"))
    return None


# ----------------------------------------------------------- management
@bp.get("/clients")
def clients_page():
    if not (_is_server_admin() or any(c["role"] == "admin" for c in my_clients())):
        abort(403)
    counts = {r[0]: r[1] for r in auth.db().execute(
        "SELECT client_id, COUNT(*) FROM servers WHERE status != 'revoked' GROUP BY client_id")}
    rows = [{**c, "subnet": str(netcfg.client_subnet(c["net_index"])), "servers": counts.get(c["id"], 0)}
            for c in my_clients() if c["role"] == "admin"]
    return render_template("auth/clients.html", clients=rows, server_admin=_is_server_admin())


def create(name: str) -> tuple[int | None, str]:
    name = name.strip()
    if not NAME_RE.match(name):
        return None, "Client names are 1 to 80 characters, without quotes or angle brackets."
    if auth.db().execute("SELECT 1 FROM clients WHERE name = ?", (name,)).fetchone():
        return None, f"A client called {name} already exists."
    index = netcfg.next_free_index(r[0] for r in auth.db().execute("SELECT net_index FROM clients"))
    if index is None:
        return None, "All 254 client subnets are in use."
    cur = auth.db().execute("INSERT INTO clients (name, net_index, created_at) VALUES (?, ?, ?)", (name, index, _now()))
    auth.db().commit()
    log.warning("audit: %r created client %r (%s)", auth.current_user()["username"], name, netcfg.client_subnet(index))
    return cur.lastrowid, f"Client {name} created, with tunnel subnet {netcfg.client_subnet(index)}."


@bp.post("/clients")
@auth.admin_required
def clients_create():
    cid, message = create(request.form.get("name", ""))
    flash(message, "ok" if cid else "error")
    if cid and request.form.get("from") == "pick":
        session["client_id"] = cid
        session["client_chosen"] = True
        return redirect(url_for("devices.map_page"))
    return redirect(url_for("clients.pick_page" if request.form.get("from") == "pick" else "clients.clients_page"))


@bp.post("/clients/<int:cid>")
@auth.admin_required
def client_update(cid: int):
    row = auth.db().execute("SELECT * FROM clients WHERE id = ?", (cid,)).fetchone()
    if row is None:
        abort(404)
    action = request.form.get("action")
    if action == "rename":
        name = request.form.get("name", "").strip()
        if not NAME_RE.match(name):
            flash("Client names are 1 to 80 characters, without quotes or angle brackets.", "error")
        elif auth.db().execute("SELECT 1 FROM clients WHERE name = ? AND id != ?", (name, cid)).fetchone():
            flash(f"A client called {name} already exists.", "error")
        else:
            auth.db().execute("UPDATE clients SET name = ? WHERE id = ?", (name, cid))
            flash(f"Renamed to {name}.", "ok")
    elif action == "delete":
        if auth.db().execute("SELECT 1 FROM servers WHERE client_id = ? AND status != 'revoked'", (cid,)).fetchone():
            flash("Remove the client's servers first. A client with live tunnels can't just vanish.", "error")
        elif auth.db().execute("SELECT COUNT(*) FROM clients").fetchone()[0] <= 1:
            flash("You can't delete the last client.", "error")
        else:
            auth.db().execute("DELETE FROM servers WHERE client_id = ?", (cid,))
            auth.db().execute("DELETE FROM client_members WHERE client_id = ?", (cid,))
            from . import devices
            devices.forget_client(auth.db(), cid)
            auth.db().execute("DELETE FROM clients WHERE id = ?", (cid,))
            log.warning("audit: %r deleted client %r", auth.current_user()["username"], row["name"])
            flash(f"Client {row['name']} deleted.", "ok")
    else:
        abort(400)
    auth.db().commit()
    return redirect(url_for("clients.clients_page"))


def init_app(app) -> None:
    app.register_blueprint(bp)
    app.add_template_filter(lambda r: LABELS.get(r, r), "role_label")

    @app.context_processor
    def inject_clients():
        if auth.current_user() is None:
            return {}
        return {"my_clients": my_clients(), "current_client": current()}
