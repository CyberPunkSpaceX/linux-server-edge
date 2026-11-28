"""Managed servers: the list, adding one (enrollment token), settings, removal.

A server starts as ``pending`` with a one-time enrollment token. The install
command on the box uses the token to register (see agent.py) and the server
becomes ``enrolled``. Removing it sets ``revoked``: the hub drops its peer and
the Salt master drops its key on the next publish.

Every change ends with :func:`publish`, which writes the desired state for the
hub and the Salt master to the data volume (``<data>/hub/state.json``,
``<data>/salt/minions.json`` and ``<data>/salt/pillar/``). The portal itself
never runs ``wg``, ``nft`` or ``salt``.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import logging
import os
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path

from flask import Blueprint, abort, flash, redirect, render_template, request, session, url_for

from .. import netcfg
from . import auth, clients

bp = Blueprint("servers", __name__, template_folder="templates")
log = logging.getLogger("lse.servers")

TOKEN_MINUTES = 60
TOKEN_CHOICES = {15: "15 minutes", 60: "1 hour", 240: "4 hours", 1440: "24 hours"}
ONLINE_SECONDS = 180  # WireGuard handshakes every 2 minutes while traffic flows; keepalive is 25 s

SCHEMA = """
CREATE TABLE IF NOT EXISTS servers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',      -- pending, enrolled, revoked
    tunnel_ip TEXT UNIQUE,
    wg_pubkey TEXT,
    salt_pubkey TEXT,
    agent_secret TEXT,                            -- sha256 of the box's own secret
    hostname TEXT NOT NULL DEFAULT '',
    os_release TEXT NOT NULL DEFAULT '',
    default_route TEXT NOT NULL DEFAULT 'local',
    pfsense_ip TEXT NOT NULL DEFAULT '',
    pf_endpoint TEXT NOT NULL DEFAULT '',         -- pfsense_direct: the site pfSense's WireGuard endpoint
    pf_pubkey TEXT NOT NULL DEFAULT '',           -- ... its public key
    pf_address TEXT NOT NULL DEFAULT '',          -- ... and this box's address in that tunnel
    egress_mode TEXT NOT NULL DEFAULT 'open',
    egress_rules TEXT NOT NULL DEFAULT '[]',
    site_networks TEXT NOT NULL DEFAULT '[]',
    public_routes TEXT NOT NULL DEFAULT '[]',
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL DEFAULT '',
    enrolled_at TEXT,
    last_seen TEXT,
    UNIQUE (client_id, name)
);
CREATE TABLE IF NOT EXISTS enroll_tokens (
    token_hash TEXT PRIMARY KEY,
    server_id INTEGER NOT NULL,
    expires REAL NOT NULL,
    used REAL
);
"""


def migrate(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def minion_id(server_id: int) -> str:
    return f"lse-{server_id}"


# ------------------------------------------------------------- settings
def hub_dir() -> Path:
    """Written by the hub container (its public key, peer status); read-only for the portal."""
    return Path(os.environ.get("LSE_HUB_DIR", "/hub"))


def endpoint() -> str:
    """The public address boxes dial, host:port."""
    value = os.environ.get("LSE_WG_ENDPOINT", "").strip()
    if value and ":" not in value:
        value += f":{listen_port()}"
    return value


def listen_port() -> int:
    return int(os.environ.get("LSE_WG_PORT", "51820"))


def admin_nets() -> list[str]:
    """Who may open connections into the tunnel (to boxes and site networks): the homelab LAN by default."""
    raw = os.environ.get("LSE_ADMIN_NETS", "10.40.45.0/24")
    return [str(netcfg._net(x, "LSE_ADMIN_NETS")) for x in raw.replace(",", " ").split()]


def hub_public_key() -> str | None:
    try:
        return netcfg.wg_key((hub_dir() / "public_key").read_text())
    except (OSError, netcfg.Invalid):
        return None


def hub_status() -> dict:
    """Peer status from the hub (``wg show`` turned into JSON), or {} before the hub has written any."""
    try:
        return json.loads((hub_dir() / "status.json").read_text())
    except (OSError, ValueError):
        return {}


def online(server: dict, status: dict | None = None) -> bool:
    status = hub_status() if status is None else status
    peer = (status.get("peers") or {}).get(server.get("wg_pubkey") or "", {})
    return bool(peer.get("handshake")) and time.time() - peer["handshake"] < ONLINE_SECONDS


# -------------------------------------------------------------- publish
def _write(path: Path, data: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(data, encoding="utf-8")
    os.replace(tmp, path)


def publish(conn: sqlite3.Connection | None = None) -> dict:
    """Write the desired state for the hub and the Salt master. Safe to call any time."""
    conn = conn or auth.db()
    rows = [dict(r) for r in conn.execute("SELECT * FROM servers ORDER BY id")]
    from . import console, desktop
    portal_key = console.portal_public_key()
    state = netcfg.hub_state(rows, listen_port(), admin_nets())
    folder = auth.data_dir()
    with open(folder / ".publish.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        _write(folder / "hub" / "state.json", json.dumps(state, indent=1, sort_keys=True))
        pillar_dir = folder / "salt" / "pillar"
        pillar_dir.mkdir(parents=True, exist_ok=True)
        minions, top = {}, {"base": {}}
        for s in rows:
            if s["status"] != "enrolled" or not s["salt_pubkey"]:
                continue
            mid = minion_id(s["id"])
            data = netcfg.pillar(s, endpoint(), portal_key)
            data.update(desktop.pillar(s))
            _write(pillar_dir / f"{mid}.sls", json.dumps(data, indent=1, sort_keys=True))
            top["base"][mid] = [mid]
            minions[mid] = {"pub": s["salt_pubkey"], "hash": netcfg.config_hash(data)}
        for old in pillar_dir.glob("lse-*.sls"):
            if old.stem not in minions:
                old.unlink()
        _write(pillar_dir / "top.sls", json.dumps(top, indent=1, sort_keys=True))
        _write(folder / "salt" / "minions.json", json.dumps({"version": state["version"], "minions": minions},
                                                             indent=1, sort_keys=True))
    return state


# ------------------------------------------------------------ the pages
def _server(sid: int, role: str = "viewer") -> dict:
    c = clients.need(role)
    row = auth.db().execute("SELECT * FROM servers WHERE id = ? AND client_id = ? AND status != 'revoked'",
                            (sid, c["id"])).fetchone()
    if row is None:
        abort(404)
    return dict(row)


def _minutes() -> int:
    try:
        value = int(request.form.get("minutes", TOKEN_MINUTES))
    except ValueError:
        value = TOKEN_MINUTES
    return value if value in TOKEN_CHOICES else TOKEN_MINUTES


def new_token(sid: int, minutes: int = TOKEN_MINUTES) -> str:
    """A one-use install token. Only its hash is stored; it dies on first use or at expiry."""
    token = secrets.token_urlsafe(24)
    auth.db().execute("DELETE FROM enroll_tokens WHERE server_id = ? OR expires < ?", (sid, time.time()))
    auth.db().execute("INSERT INTO enroll_tokens (token_hash, server_id, expires) VALUES (?, ?, ?)",
                      (sha(token), sid, time.time() + minutes * 60))
    auth.db().commit()
    return token


def public_url() -> str:
    return (os.environ.get("LSE_PUBLIC_URL", "").strip() or request.host_url).rstrip("/")


@bp.get("/servers")
def list_page():
    if (r := clients.start_redirect()) is not None:
        return r
    c = clients.need("viewer")
    rows = [dict(r) for r in auth.db().execute(
        "SELECT * FROM servers WHERE client_id = ? AND status != 'revoked' ORDER BY name COLLATE NOCASE", (c["id"],))]
    status = hub_status()
    for s in rows:
        s["online"] = online(s, status)
    return render_template("servers/list.html", servers=rows, subnet=netcfg.client_subnet(c["net_index"]),
                           token_choices=TOKEN_CHOICES, token_default=TOKEN_MINUTES,
                           can_edit=clients.has("editor"), routes=netcfg.DEFAULT_ROUTES)


@bp.post("/servers")
def create():
    c = clients.need("editor")
    name = request.form.get("name", "").strip()
    if not clients.NAME_RE.match(name):
        flash("Server names are 1 to 80 characters, without quotes or angle brackets.", "error")
        return redirect(url_for("servers.list_page"))
    if auth.db().execute("SELECT 1 FROM servers WHERE client_id = ? AND name = ? AND status != 'revoked'",
                         (c["id"], name)).fetchone():
        flash(f"{c['name']} already has a server called {name}.", "error")
        return redirect(url_for("servers.list_page"))
    auth.db().execute("DELETE FROM servers WHERE client_id = ? AND name = ? AND status = 'revoked'", (c["id"], name))
    cur = auth.db().execute("INSERT INTO servers (client_id, name, created_at, created_by) VALUES (?, ?, ?, ?)",
                            (c["id"], name, _now(), auth.current_user()["username"]))
    sid = cur.lastrowid
    minutes = _minutes()
    session["enroll_token"] = {"sid": sid, "token": new_token(sid, minutes), "minutes": minutes}
    log.warning("audit: %r added server %r to %r", auth.current_user()["username"], name, c["name"])
    return redirect(url_for("servers.detail", sid=sid))


@bp.get("/servers/<int:sid>")
def detail(sid: int):
    s = _server(sid)
    shown = session.pop("enroll_token", None)
    token = shown["token"] if shown and shown.get("sid") == sid else None
    install = f"curl -fsSL {public_url()}/agent/install/{token} | sudo bash" if token else None
    pending = auth.db().execute("SELECT expires FROM enroll_tokens WHERE server_id = ? AND used IS NULL AND expires > ?",
                                (sid, time.time())).fetchone()
    return render_template("servers/detail.html", s=s, install=install,
                           token_label=TOKEN_CHOICES.get(shown["minutes"], "1 hour") if token else "",
                           token_choices=TOKEN_CHOICES, token_live=bool(pending),
                           online=online(s), can_edit=clients.has("editor"), can_admin=clients.has("admin"),
                           routes=netcfg.DEFAULT_ROUTES, egress_modes=netcfg.EGRESS_MODES,
                           rules_text=netcfg.rules_text(json.loads(s["egress_rules"])),
                           sites_text="\n".join(json.loads(s["site_networks"])),
                           public_text="\n".join(json.loads(s["public_routes"])),
                           minion=minion_id(sid), hub_ready=bool(hub_public_key() and endpoint()))


@bp.post("/servers/<int:sid>/settings")
def settings(sid: int):
    s = _server(sid, "editor")
    f = request.form
    try:
        route = f.get("default_route", "local")
        if route not in netcfg.DEFAULT_ROUTES:
            raise netcfg.Invalid("Pick a default route.")
        pfsense = netcfg.next_hop(f.get("pfsense_ip", ""))
        if route == "pfsense" and not pfsense:
            raise netcfg.Invalid("Give the pfSense address the hub should send this server's traffic to.")
        pf_endpoint = pf_pubkey = pf_address = ""
        if route == "pfsense_direct" or any(f.get(k, "").strip() for k in ("pf_endpoint", "pf_pubkey", "pf_address")):
            pf_endpoint = netcfg.endpoint(f.get("pf_endpoint", ""))
            pf_pubkey = netcfg.wg_key(f.get("pf_pubkey", ""))
            pf_address = netcfg.interface_address(f.get("pf_address", ""))
        mode = f.get("egress_mode", "open")
        if mode not in netcfg.EGRESS_MODES:
            raise netcfg.Invalid("Pick a firewall mode.")
        rules = netcfg.rules(f.get("egress_rules", ""))
        sites = netcfg.networks(f.get("site_networks", ""), "Site network")
        public = netcfg.networks(f.get("public_routes", ""), "Static route", public_only=True)
        others = {r["name"]: json.loads(r["site_networks"]) for r in auth.db().execute(
            "SELECT name, site_networks FROM servers WHERE id != ? AND status = 'enrolled'", (sid,))}
        if problem := netcfg.overlapping_sites(sites, others):
            raise netcfg.Invalid(problem)
    except netcfg.Invalid as exc:
        flash(str(exc), "error")
        return redirect(url_for("servers.detail", sid=sid))
    auth.db().execute(
        "UPDATE servers SET default_route = ?, pfsense_ip = ?, pf_endpoint = ?, pf_pubkey = ?, pf_address = ?, "
        "egress_mode = ?, egress_rules = ?, site_networks = ?, public_routes = ?, notes = ? WHERE id = ?",
        (route, pfsense, pf_endpoint, pf_pubkey, pf_address, mode, json.dumps(rules), json.dumps(sites), json.dumps(public),
         f.get("notes", "")[:4000], sid))
    auth.db().commit()
    publish()
    log.warning("audit: %r changed the settings of server %r", auth.current_user()["username"], s["name"])
    flash("Saved. The hub applies it within seconds and Salt pushes it to the server. If the server can't reach "
          "the hub afterwards, it rolls itself back.", "ok")
    return redirect(url_for("servers.detail", sid=sid))


@bp.post("/servers/<int:sid>/token")
def token(sid: int):
    _server(sid, "editor")
    minutes = _minutes()
    session["enroll_token"] = {"sid": sid, "token": new_token(sid, minutes), "minutes": minutes}
    return redirect(url_for("servers.detail", sid=sid))


@bp.post("/servers/<int:sid>/token/cancel")
def token_cancel(sid: int):
    _server(sid, "editor")
    auth.db().execute("DELETE FROM enroll_tokens WHERE server_id = ?", (sid,))
    auth.db().commit()
    flash("Install command cancelled. Anyone holding a copy now holds a very short shell script that fails.", "ok")
    return redirect(url_for("servers.detail", sid=sid))


@bp.post("/servers/<int:sid>/delete")
def delete(sid: int):
    s = _server(sid, "admin")
    auth.db().execute("UPDATE servers SET status = 'revoked', wg_pubkey = NULL, salt_pubkey = NULL, agent_secret = NULL, "
                      "tunnel_ip = NULL WHERE id = ?", (sid,))
    auth.db().execute("DELETE FROM enroll_tokens WHERE server_id = ?", (sid,))
    auth.db().commit()
    publish()
    log.warning("audit: %r removed server %r", auth.current_user()["username"], s["name"])
    flash(f"{s['name']} removed: its tunnel and Salt key are revoked. To wipe the agent off the box itself, run "
          "sudo lse-agent uninstall there.", "ok")
    return redirect(url_for("servers.list_page"))


@bp.get("/hub")
@auth.admin_required
def hub_page():
    status = hub_status()
    count = auth.db().execute("SELECT COUNT(*) FROM servers WHERE status = 'enrolled'").fetchone()[0]
    return render_template("servers/hub.html", public_key=hub_public_key(), endpoint=endpoint(), port=listen_port(),
                           status=status, count=count, net=netcfg.tunnel_net(), hub_ip=netcfg.hub_ip(),
                           admin_nets=admin_nets())


def init_app(app) -> None:
    app.register_blueprint(bp)
