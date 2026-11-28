"""Web terminal: SSH to a box and its serial consoles, over the tunnel, with an audit log.

Both kinds of session are SSH from the portal to the box's tunnel address, as
the ``lse`` user that Salt creates there:

* **SSH**: an interactive shell.
* **Serial console**: the same SSH connection runs ``picocom`` on the chosen
  port (``/dev/ttyUSB0``, ``/dev/serial/by-id/...``) at the chosen baud rate.
  Nothing listens for serial on the network, the baud rate is picked per
  session, and the session is logged like any other. (This replaces the
  ser2net idea: one listener, sshd, and only on the tunnel.)

The portal's SSH key is made on first use in ``<data>/ssh/`` and handed to the
boxes through the Salt pillar; on the box it only works from the hub's tunnel
address (``from="10.250.0.1"`` in authorized_keys). The box's SSH host key is
sent at enrollment, and the portal refuses any other, so a box can't be
impersonated inside the tunnel.

Every session is written to the ``console_sessions`` table (who, which box,
what, from where, when, how much) and its output to
``<data>/sessions/<id>.log``. Client Admins and Super Admins can read them on
the server's Sessions page. Logs older than ``LSE_SESSION_DAYS`` (90) go.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import shlex
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from flask import Response, abort, render_template, request
from werkzeug.exceptions import HTTPException

from . import auth, clients, servers

log = logging.getLogger("lse.console")

BAUDS = (1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400)
PORT_RE = re.compile(r"^/dev/(ttyUSB\d{1,3}|ttyACM\d{1,3}|ttyS\d{1,3}|serial/by-id/[A-Za-z0-9_.:+-]{1,200})$")
HOSTKEY_RE = re.compile(r"^(ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|ssh-rsa) [A-Za-z0-9+/=]{40,1200}( .*)?$")
SSH_USER = "lse"
IDLE_SECONDS = 30 * 60
MAX_LOG_BYTES = 20 * 1024 * 1024
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[()][A-Za-z0-9]|\x1b[=>]|\x1b\][^\x07]*\x07|\r")

SCHEMA = """
CREATE TABLE IF NOT EXISTS console_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL,
    client_id INTEGER NOT NULL,
    username TEXT NOT NULL,
    kind TEXT NOT NULL,            -- ssh or serial
    target TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    started REAL NOT NULL,
    ended REAL,
    bytes_in INTEGER NOT NULL DEFAULT 0,
    bytes_out INTEGER NOT NULL DEFAULT 0,
    result TEXT NOT NULL DEFAULT ''
);
"""


def migrate(conn) -> None:
    conn.executescript(SCHEMA)
    have = {r[1] for r in conn.execute("PRAGMA table_info(servers)")}
    if "ssh_hostkey" not in have:
        conn.execute("ALTER TABLE servers ADD COLUMN ssh_hostkey TEXT NOT NULL DEFAULT ''")


# ------------------------------------------------------------------ keys
def _key_path() -> Path:
    return auth.data_dir() / "ssh" / "portal_ed25519"


def portal_public_key() -> str:
    """The portal's SSH public key line, made on first use."""
    path = _key_path()
    if not path.exists():
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key = Ed25519PrivateKey.generate()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                serialization.NoEncryption())
        pub = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass  # another worker won the race
        else:
            with os.fdopen(fd, "wb") as fh:
                fh.write(pem)
            path.with_suffix(".pub").write_text(pub.decode() + " lse-portal\n")
    for _ in range(50):
        pub_path = path.with_suffix(".pub")
        if pub_path.exists() and pub_path.read_text().strip():
            return pub_path.read_text().strip()
        time.sleep(0.05)
    raise RuntimeError("portal SSH key is missing its public half")


def host_key(text: str) -> str:
    text = (text or "").strip()
    return text if HOSTKEY_RE.match(text) else ""


# ------------------------------------------------------------- checks
def check_port(port: str) -> str:
    if not PORT_RE.match(port or ""):
        abort(400, "Pick a serial port such as /dev/ttyUSB0.")
    return port


def check_baud(baud) -> int:
    try:
        value = int(baud)
    except (TypeError, ValueError):
        value = 0
    if value not in BAUDS:
        abort(400, "Pick a baud rate from the list.")
    return value


def serial_command(port: str, baud: int) -> str:
    """picocom on the box; Ctrl-A Ctrl-X leaves it."""
    return f"exec picocom --quiet --baud {baud} {shlex.quote(port)}"


def same_origin() -> bool:
    """WebSockets don't get CSRF tokens; refuse a socket opened from another web site."""
    origin = request.headers.get("Origin")
    if not origin:
        return False
    allowed = {request.host.lower()}
    public = os.environ.get("LSE_PUBLIC_URL", "").strip()
    if public:
        allowed.add(urlparse(public).netloc.lower())
    return urlparse(origin).netloc.lower() in allowed


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


# ------------------------------------------------------------- the SSH bit
def connect(server: dict):
    """An SSH connection to the box over the tunnel, checking its enrolled host key."""
    import paramiko
    if not server.get("ssh_hostkey"):
        raise RuntimeError("This box didn't send an SSH host key when it enrolled. Reinstall the agent.")
    kind, blob = server["ssh_hostkey"].split()[:2]
    client = paramiko.SSHClient()
    client.get_host_keys().add(server["tunnel_ip"], kind, paramiko.PKey.from_type_string(kind, base64.b64decode(blob)))
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    portal_public_key()
    client.connect(server["tunnel_ip"], 22, username=SSH_USER, key_filename=str(_key_path()), timeout=10,
                   allow_agent=False, look_for_keys=False, banner_timeout=10, auth_timeout=10)
    return client


def list_ports(server: dict) -> tuple[list[str], str]:
    """Serial ports on the box, or ([], why not)."""
    try:
        client = connect(server)
    except Exception as exc:  # noqa: BLE001 - shown to the person as is
        return [], f"Can't reach the box over SSH: {exc}"
    try:
        _, out, _ = client.exec_command("ls -1 /dev/serial/by-id/* /dev/ttyUSB* /dev/ttyACM* 2>/dev/null", timeout=10)
        ports = [p.strip() for p in out.read().decode(errors="replace").splitlines() if PORT_RE.match(p.strip())]
        return ports, "" if ports else "No USB serial adapters found. Plug one in and reload."
    finally:
        client.close()


# --------------------------------------------------------------- the pages
def console_page(sid: int):
    s = servers._server(sid, "editor")
    ports, problem = list_ports(s) if s["status"] == "enrolled" else ([], "The box isn't enrolled yet.")
    return render_template("servers/console.html", s=s, ports=ports, problem=problem, bauds=BAUDS,
                           can_audit=clients.has("admin"))


def sessions_page(sid: int):
    s = servers._server(sid, "admin")
    rows = [dict(r) for r in auth.db().execute(
        "SELECT * FROM console_sessions WHERE server_id = ? ORDER BY id DESC LIMIT 500", (sid,))]
    for r in rows:
        r["started_text"] = _stamp(r["started"])
        r["minutes"] = round(((r["ended"] or time.time()) - r["started"]) / 60, 1)
    return render_template("servers/sessions.html", s=s, sessions=rows)


def session_log(sid: int, nid: int):
    servers._server(sid, "admin")
    row = auth.db().execute("SELECT * FROM console_sessions WHERE id = ? AND server_id = ?", (nid, sid)).fetchone()
    if row is None:
        abort(404)
    path = _log_path(nid)
    text = strip_ansi(path.read_text(encoding="utf-8", errors="replace")) if path.exists() else "(no output)"
    return Response(text, mimetype="text/plain", headers={"X-Content-Type-Options": "nosniff"})


def _stamp(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _log_path(nid: int) -> Path:
    return auth.data_dir() / "sessions" / f"{nid}.log"


def cleanup(conn) -> None:
    days = int(os.environ.get("LSE_SESSION_DAYS", "90"))
    cutoff = time.time() - days * 86400
    for (nid,) in conn.execute("SELECT id FROM console_sessions WHERE started < ?", (cutoff,)).fetchall():
        _log_path(nid).unlink(missing_ok=True)
    conn.execute("DELETE FROM console_sessions WHERE started < ?", (cutoff,))


# ------------------------------------------------------------ the socket
def open_target(sid: int) -> tuple[dict, str, str, str | None]:
    """(server, kind, target, command) for this socket, or an HTTP error: origin, role, port and baud checks."""
    if not same_origin():
        abort(403, "This terminal can only be opened from the portal itself.")
    s = servers._server(sid, "editor")
    if s["status"] != "enrolled" or not s["tunnel_ip"]:
        abort(409, "The box isn't enrolled yet.")
    kind = request.args.get("kind", "ssh")
    if kind == "serial":
        port, baud = check_port(request.args.get("port", "")), check_baud(request.args.get("baud", "9600"))
        return s, kind, f"{port} @ {baud}", serial_command(port, baud)
    if kind == "ssh":
        return s, kind, f"{SSH_USER}@{s['tunnel_ip']}", None
    abort(400, "Pick SSH or a serial port.")


def terminal(ws, sid: int):
    """Bridge one browser terminal to one SSH channel until either side hangs up."""
    try:
        s, kind, target, command = open_target(sid)
    except HTTPException as exc:
        ws.send(f"\r\n\x1b[31m{exc.description}\x1b[0m\r\n")
        ws.close(reason=1008, message="refused")
        return
    user = auth.current_user()["username"]
    db = auth.db()
    cur = db.execute("INSERT INTO console_sessions (server_id, client_id, username, kind, target, ip, started) "
                     "VALUES (?, ?, ?, ?, ?, ?, ?)", (sid, s["client_id"], user, kind, target, auth.client_ip(), time.time()))
    db.commit()
    nid = cur.lastrowid
    log.warning("audit: %r opened %s on %r (%s), session %d", user, kind, s["name"], target, nid)
    _log_path(nid).parent.mkdir(parents=True, exist_ok=True)
    counts = {"in": 0, "out": 0}
    result = "closed"
    try:
        client = connect(s)
    except Exception as exc:  # noqa: BLE001
        ws.send(f"\r\n\x1b[31mCan't connect: {exc}\x1b[0m\r\n")
        _finish(nid, counts, f"connect failed: {exc}"[:200])
        return
    try:
        chan = client.get_transport().open_session()
        chan.get_pty(term="xterm-256color", width=120, height=32)
        if command:
            chan.exec_command(command)
            ws.send(f"\x1b[36m[lse] {target}. Leave with Ctrl-A then Ctrl-X.\x1b[0m\r\n")
        else:
            chan.invoke_shell()
        stop = threading.Event()
        with open(_log_path(nid), "ab") as transcript:
            def pump():
                while not stop.is_set():
                    data = chan.recv(32768)
                    if not data:
                        break
                    counts["out"] += len(data)
                    if counts["out"] < MAX_LOG_BYTES:
                        transcript.write(data)
                    ws.send(data.decode("utf-8", errors="replace"))
                stop.set()
                try:
                    ws.close()
                except Exception:  # noqa: BLE001
                    pass

            reader = threading.Thread(target=pump, daemon=True)
            reader.start()
            last = time.time()
            while not stop.is_set():
                msg = ws.receive(timeout=5)
                if msg is None:
                    if time.time() - last > IDLE_SECONDS:
                        result = "idle timeout"
                        ws.send("\r\n\x1b[33m[lse] Idle for 30 minutes, closing.\x1b[0m\r\n")
                        break
                    continue
                last = time.time()
                try:
                    frame = json.loads(msg)
                except ValueError:
                    continue
                if frame.get("t") == "i" and isinstance(frame.get("d"), str):
                    data = frame["d"].encode()
                    counts["in"] += len(data)
                    chan.send(data)
                elif frame.get("t") == "r":
                    try:
                        chan.resize_pty(width=max(10, min(500, int(frame["c"]))), height=max(5, min(200, int(frame["r"]))))
                    except (KeyError, TypeError, ValueError):
                        pass
            stop.set()
    except Exception as exc:  # noqa: BLE001 - the browser went away or SSH broke
        result = f"ended: {type(exc).__name__}"
    finally:
        client.close()
        _finish(nid, counts, result)


def _finish(nid: int, counts: dict, result: str) -> None:
    db = auth.db()
    db.execute("UPDATE console_sessions SET ended = ?, bytes_in = ?, bytes_out = ?, result = ? WHERE id = ?",
               (time.time(), counts["in"], counts["out"], result, nid))
    db.commit()


def init_app(app) -> None:
    from flask_sock import Sock
    sock = Sock(app)
    app.add_url_rule("/servers/<int:sid>/console", "console_page", console_page)
    app.add_url_rule("/servers/<int:sid>/sessions", "sessions_page", sessions_page)
    app.add_url_rule("/servers/<int:sid>/sessions/<int:nid>", "session_log", session_log)
    sock.route("/servers/<int:sid>/term", endpoint="terminal")(terminal)
