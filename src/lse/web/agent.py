"""What the box on the other end talks to: the install script, registration, check-in.

None of these use a user's session. ``/agent/install/<token>`` and
``/agent/register`` need a valid enrollment token (one use, an hour). After
registration the box holds its own secret for ``/agent/checkin``.

The box makes its WireGuard and Salt key pairs itself and only sends the
public halves, so the private keys never leave it.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
import secrets
import shlex
import time
from datetime import datetime, timezone
from importlib import resources

from flask import Blueprint, Response, jsonify, request

from .. import netcfg
from . import auth, servers

bp = Blueprint("agent", __name__)
log = logging.getLogger("lse.agent")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _token_row(token: str):
    return auth.db().execute(
        "SELECT t.*, s.name, s.client_id, s.status FROM enroll_tokens t JOIN servers s ON s.id = t.server_id "
        "WHERE t.token_hash = ? AND t.used IS NULL AND t.expires > ? AND s.status != 'revoked'",
        (servers.sha(token), time.time())).fetchone()


def _fail_script(message: str, code: int) -> Response:
    body = f"#!/bin/sh\necho {shlex.quote('[lse] ' + message)} >&2\nexit 1\n"
    return Response(body, code, mimetype="text/x-shellscript")


@bp.get("/agent/install/<token>")
def install(token: str):
    row = _token_row(token)
    if row is None:
        return _fail_script("This install link is used up, expired or wrong. Make a new one on the server's page.", 404)
    if not (servers.hub_public_key() and servers.endpoint()):
        return _fail_script("The hub isn't ready yet (no WireGuard key or endpoint). Check the Hub page.", 503)
    script = resources.files("lse").joinpath("agent/install.sh").read_text(encoding="utf-8")
    values = {
        "__PORTAL__": servers.public_url(), "__TOKEN__": token, "__NAME__": row["name"],
        "__MINION__": servers.minion_id(row["server_id"]), "__HUB_IP__": str(netcfg.hub_ip()),
        "__SALT_VERSION__": os.environ.get("LSE_SALT_VERSION", "3007"),
    }
    for key, value in values.items():
        script = script.replace(key, shlex.quote(value))
    return Response(script, mimetype="text/x-shellscript", headers={"Cache-Control": "no-store"})


def _bad(message: str, code: int = 400):
    resp = jsonify(error=message)
    resp.status_code = code
    return resp


@bp.post("/agent/register")
def register():
    data = request.get_json(silent=True) or {}
    row = _token_row(str(data.get("token", "")))
    if row is None:
        log.warning("enrollment refused from %s: bad or used token", auth.client_ip())
        return _bad("The enrollment token is used up, expired or wrong.", 403)
    hub_key, endpoint = servers.hub_public_key(), servers.endpoint()
    if not (hub_key and endpoint):
        return _bad("The hub isn't ready yet.", 503)
    try:
        wg = netcfg.wg_key(data.get("wg_pubkey", ""))
        salt = netcfg.salt_key(data.get("salt_pubkey", ""))
    except netcfg.Invalid as exc:
        return _bad(str(exc))
    sid = row["server_id"]
    from . import console
    ssh_hostkey = console.host_key(data.get("ssh_hostkey", ""))
    db = auth.db()
    if db.execute("SELECT 1 FROM servers WHERE wg_pubkey = ? AND id != ?", (wg, sid)).fetchone():
        return _bad("Another server already uses that WireGuard key.", 409)
    server = db.execute("SELECT * FROM servers WHERE id = ?", (sid,)).fetchone()
    ip = server["tunnel_ip"]
    if not ip:
        index = db.execute("SELECT net_index FROM clients WHERE id = ?", (server["client_id"],)).fetchone()[0]
        used = [r[0] for r in db.execute("SELECT tunnel_ip FROM servers WHERE tunnel_ip IS NOT NULL")]
        ip = netcfg.next_tunnel_ip(index, used)
        if ip is None:
            return _bad("This client's tunnel subnet is full.", 409)
    secret = secrets.token_urlsafe(32)
    db.execute("UPDATE enroll_tokens SET used = ? WHERE token_hash = ?", (time.time(), row["token_hash"]))
    db.execute("UPDATE servers SET status = 'enrolled', tunnel_ip = ?, wg_pubkey = ?, salt_pubkey = ?, agent_secret = ?, "
               "ssh_hostkey = ?, hostname = ?, os_release = ?, enrolled_at = ?, last_seen = ? WHERE id = ?",
               (ip, wg, salt, servers.sha(secret), ssh_hostkey, str(data.get("hostname", ""))[:255],
                str(data.get("os_release", ""))[:255], _now(), _now(), sid))
    db.commit()
    servers.publish()
    log.warning("audit: server %r (%s) enrolled from %s as %s", row["name"], data.get("hostname", ""),
                auth.client_ip(), ip)
    return jsonify(server_id=sid, minion_id=servers.minion_id(sid), tunnel_ip=ip,
                   tunnel_net=str(netcfg.tunnel_net()), hub_ip=str(netcfg.hub_ip()), hub_pubkey=hub_key,
                   endpoint=endpoint, keepalive=25, agent_secret=secret)


@bp.post("/agent/checkin")
def checkin():
    try:
        sid = int(request.headers.get("X-LSE-Server", ""))
    except ValueError:
        return _bad("Unknown server.", 403)
    secret = request.headers.get("X-LSE-Secret", "")
    row = auth.db().execute("SELECT agent_secret FROM servers WHERE id = ? AND status = 'enrolled'", (sid,)).fetchone()
    if row is None or not row["agent_secret"] or not hmac.compare_digest(row["agent_secret"], servers.sha(secret)):
        return _bad("Unknown server.", 403)
    data = request.get_json(silent=True) or {}
    auth.db().execute("UPDATE servers SET last_seen = ?, os_release = COALESCE(NULLIF(?, ''), os_release) WHERE id = ?",
                      (_now(), str(data.get("os_release", ""))[:255], sid))
    auth.db().commit()
    return jsonify(ok=True, version=json.loads((auth.data_dir() / "hub" / "state.json").read_text()).get("version")
                   if (auth.data_dir() / "hub" / "state.json").exists() else None)


def init_app(app) -> None:
    app.register_blueprint(bp)
