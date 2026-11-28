"""Remote desktop: an optional XFCE desktop with Firefox on a box, over RDP, in the browser.

What it's for: a GUI web browser *on the remote LAN* (Starlink dish pages,
a printer's web UI, a firewall that only speaks HTTPS on its LAN side).

How it fits together, all behind the portal's own sign-in:

* Turn it on per server (button on the server page). Salt installs XFCE,
  xrdp and Firefox (Mozilla's own .deb, not the snap) and makes a local
  user ``lse-desktop`` with a long random password that only the portal
  knows. xrdp listens on the box's **tunnel address only**.
* The browser draws the screen with guacamole-common-js (vendored in
  ``static/``) and talks to the portal over a WebSocket. The portal checks
  the session, role and Origin, then speaks the Guacamole protocol to
  **guacd** (the RDP engine from Apache Guacamole, a container on the hub
  node listening on 127.0.0.1:4822), which connects to the box over wg0.
  There is no Guacamole web app and no second login: the RDP password never
  reaches the browser.
* Every desktop session lands in the same session log as the terminals
  (who, when, from where, how many bytes). Screens aren't recorded.

The Guacamole protocol is text: each instruction is ``LEN.VALUE`` elements
joined by commas and ended with a semicolon, LEN counted in Unicode
characters, e.g. ``4.size,4.1024,3.768;``.
"""

from __future__ import annotations

import codecs
import logging
import os
import re
import secrets
import socket
import threading
import time
import uuid

from flask import abort, flash, redirect, render_template, request, url_for
from werkzeug.exceptions import HTTPException

from . import auth, clients, console, servers

log = logging.getLogger("lse.desktop")

DESKTOP_USER = "lse-desktop"
RDP_PORT = 3389
IDLE_SECONDS = 60 * 60
TZ_RE = re.compile(r"^[A-Za-z0-9_+\-/]{1,64}$")
MAX_INSTRUCTION = 8 * 1024 * 1024
# guacd's "error" status codes the browser understands (Guacamole.Status.Code)
UPSTREAM_ERROR, UPSTREAM_NOT_FOUND, CLIENT_FORBIDDEN = "514", "519", "771"


def migrate(conn) -> None:
    have = {r[1] for r in conn.execute("PRAGMA table_info(servers)")}
    if "desktop" not in have:
        conn.execute("ALTER TABLE servers ADD COLUMN desktop INTEGER NOT NULL DEFAULT 0")
    if "desktop_password" not in have:
        conn.execute("ALTER TABLE servers ADD COLUMN desktop_password TEXT NOT NULL DEFAULT ''")


def guacd_address() -> tuple[str, int]:
    host, _, port = os.environ.get("LSE_GUACD", "127.0.0.1:4822").rpartition(":")
    return host or "127.0.0.1", int(port or 4822)


def pillar(server: dict) -> dict:
    """The ``lse_desktop`` pillar key. Kept out of ``lse`` so the password never lands in /etc/lse/net.json."""
    if not server.get("desktop") or not server.get("desktop_password"):
        return {"lse_desktop": {"enabled": False, "user": DESKTOP_USER}}
    return {"lse_desktop": {"enabled": True, "user": DESKTOP_USER, "password": server["desktop_password"],
                            "bind": server["tunnel_ip"], "port": RDP_PORT}}


# ------------------------------------------------------------ protocol
def encode(*elements) -> str:
    return ",".join(f"{len(e)}.{e}" for e in map(str, elements)) + ";"


def parse(buf: str) -> tuple[list[list[str]], int]:
    """Complete instructions at the start of ``buf``, and where the unfinished rest begins."""
    out: list[list[str]] = []
    elems: list[str] = []
    pos = start = 0
    while True:
        dot = buf.find(".", pos, pos + 11)
        if dot == -1:
            if len(buf) - pos > 10:
                raise ValueError("bad element length")
            break
        digits = buf[pos:dot]
        if not digits.isdigit():
            raise ValueError("bad element length")
        end = dot + 1 + int(digits)
        if end >= len(buf):
            break
        elems.append(buf[dot + 1:end])
        pos = end + 1
        if buf[end] == ";":
            out.append(elems)
            elems = []
            start = pos
        elif buf[end] != ",":
            raise ValueError("bad element terminator")
    if len(buf) - start > MAX_INSTRUCTION:
        raise ValueError("instruction too long")
    return out, start


class Guacd:
    """One connection to guacd: send instructions, read whole ones back."""

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.decoder = codecs.getincrementaldecoder("utf-8")()
        self.buf = ""
        self.pending: list[list[str]] = []

    def send(self, text: str) -> None:
        self.sock.sendall(text.encode("utf-8"))

    def read_raw(self) -> str:
        """The next run of complete instructions as text ("" when guacd hangs up)."""
        while True:
            data = self.sock.recv(65536)
            if not data:
                return ""
            self.buf += self.decoder.decode(data)
            _, cut = parse(self.buf)
            if cut:
                raw, self.buf = self.buf[:cut], self.buf[cut:]
                return raw

    def read(self) -> list[str]:
        """The next single instruction (handshake only)."""
        while not self.pending:
            raw = self.read_raw()
            if not raw:
                raise ConnectionError("guacd closed the connection")
            self.pending, _ = parse(raw)
        return self.pending.pop(0)


def rdp_params(server: dict, width: int, height: int, dpi: int) -> dict:
    return {
        "hostname": server["tunnel_ip"], "port": str(RDP_PORT),
        "username": DESKTOP_USER, "password": server["desktop_password"],
        # xrdp's certificate is self-signed; the WireGuard tunnel is what proves who the box is.
        "security": "any", "ignore-cert": "true",
        "width": str(width), "height": str(height), "dpi": str(dpi), "color-depth": "24",
        "resize-method": "display-update", "server-layout": "en-us-qwerty",
        "enable-font-smoothing": "true", "disable-audio": "true", "disable-glyph-caching": "true",
    }


def handshake(g: Guacd, params: dict, width: int, height: int, dpi: int, tz: str) -> str:
    """Select RDP, answer guacd's list of parameters, and wait for "ready". Returns the connection id."""
    g.send(encode("select", "rdp"))
    ins = g.read()
    if ins[0] != "args":
        raise ConnectionError(f"guacd said {ins[0]!r} instead of args")
    g.send(encode("size", width, height, dpi) + encode("audio") + encode("video")
           + encode("image", "image/png", "image/jpeg", "image/webp") + encode("timezone", tz))
    values = [name if name.startswith("VERSION_") else params.get(name, "") for name in ins[1:]]
    g.send(encode("connect", *values))
    ins = g.read()
    if ins[0] == "error":
        raise ConnectionError(ins[1] if len(ins) > 1 else "guacd refused the connection")
    if ins[0] != "ready":
        raise ConnectionError(f"guacd said {ins[0]!r} instead of ready")
    return ins[1] if len(ins) > 1 else ""


# --------------------------------------------------------------- pages
def _enabled_server(sid: int) -> dict:
    s = servers._server(sid, "editor")
    if s["status"] != "enrolled" or not s["tunnel_ip"]:
        abort(409, "The box isn't enrolled yet.")
    if not s.get("desktop"):
        abort(409, "The desktop is off for this server. Turn it on from the server page first.")
    return s


def desktop_page(sid: int):
    s = _enabled_server(sid)
    return render_template("servers/desktop.html", s=s, can_audit=clients.has("admin"))


def toggle(sid: int):
    s = servers._server(sid, "editor")
    turn_on = request.form.get("enabled") == "1"
    db = auth.db()
    if turn_on:
        # A fresh password each time it's switched on; only the portal and the box ever see it.
        db.execute("UPDATE servers SET desktop = 1, desktop_password = ? WHERE id = ?", (secrets.token_urlsafe(24), sid))
    else:
        db.execute("UPDATE servers SET desktop = 0, desktop_password = '' WHERE id = ?", (sid,))
    db.commit()
    log.warning("audit: %r turned the desktop %s on %r", auth.current_user()["username"], "on" if turn_on else "off", s["name"])
    servers.publish()
    flash("Desktop is being installed. The first time takes 5 to 15 minutes (XFCE and Firefox are big)."
          if turn_on else "Desktop turned off. xrdp stops and the desktop user is locked; the packages stay.",
          "success" if turn_on else "info")
    return redirect(url_for("servers.detail", sid=sid))


def _size() -> tuple[int, int, int, str]:
    def num(name, default, lo, hi):
        try:
            return max(lo, min(hi, int(request.args.get(name, default))))
        except (TypeError, ValueError):
            return default
    tz = request.args.get("timezone", "UTC")
    return num("width", 1280, 640, 3840), num("height", 800, 480, 2160), num("dpi", 96, 72, 192), \
        tz if TZ_RE.match(tz) else "UTC"


def open_target(sid: int) -> dict:
    if not console.same_origin():
        abort(403, "The desktop can only be opened from the portal itself.")
    return _enabled_server(sid)


# --------------------------------------------------------------- socket
def tunnel(ws, sid: int):
    """Bridge one browser (guacamole-common-js) to guacd until either side hangs up."""
    lock = threading.Lock()

    def send(text: str) -> None:
        with lock:
            ws.send(text)

    def refuse(message: str, code: str) -> None:
        send(encode("error", message, code))
        try:
            ws.close(reason=1008, message="refused")
        except Exception:  # noqa: BLE001
            pass

    # The browser counts the tunnel as open once it sees its id.
    send(encode("", str(uuid.uuid4())))
    try:
        s = open_target(sid)
    except HTTPException as exc:
        refuse(exc.description or "Not allowed.", CLIENT_FORBIDDEN)
        return
    width, height, dpi, tz = _size()
    user = auth.current_user()["username"]
    target = f"rdp {DESKTOP_USER}@{s['tunnel_ip']}"
    db = auth.db()
    cur = db.execute("INSERT INTO console_sessions (server_id, client_id, username, kind, target, ip, started) "
                     "VALUES (?, ?, ?, 'desktop', ?, ?, ?)", (sid, s["client_id"], user, target, auth.client_ip(), time.time()))
    db.commit()
    nid = cur.lastrowid
    log.warning("audit: %r opened the desktop on %r, session %d", user, s["name"], nid)
    counts = {"in": 0, "out": 0}
    try:
        sock = socket.create_connection(guacd_address(), timeout=15)
    except OSError as exc:
        refuse(f"The remote desktop engine (guacd) isn't running on the hub: {exc}", UPSTREAM_NOT_FOUND)
        console._finish(nid, counts, f"guacd unreachable: {exc}"[:200])
        return
    result = "closed"
    g = Guacd(sock)
    try:
        try:
            handshake(g, rdp_params(s, width, height, dpi), width, height, dpi, tz)
        except (OSError, ConnectionError, ValueError) as exc:
            refuse(f"Can't start the desktop: {exc}", UPSTREAM_ERROR)
            result = f"handshake failed: {exc}"[:200]
            return
        sock.settimeout(None)
        stop = threading.Event()
        leftover = "".join(encode(*i) for i in g.pending)

        def pump():
            try:
                if leftover:
                    send(leftover)
                while not stop.is_set():
                    raw = g.read_raw()
                    if not raw:
                        break
                    counts["out"] += len(raw)
                    send(raw)
            except Exception:  # noqa: BLE001 - guacd or the browser went away
                pass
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
                    break
                continue
            if isinstance(msg, bytes):
                msg = msg.decode("utf-8", errors="replace")
            try:
                instructions, _ = parse(msg)
            except ValueError:
                result = "bad data from browser"
                break
            out = []
            for ins in instructions:
                if ins[0] == "":
                    if len(ins) > 1 and ins[1] == "ping":
                        send(encode(*ins))  # keep-alive: the browser wants its ping back
                    continue
                if ins[0] in ("key", "mouse", "clipboard", "size"):
                    last = time.time()
                out.append(encode(*ins))
            if out:
                data = "".join(out)
                counts["in"] += len(data)
                g.send(data)
        stop.set()
    except Exception as exc:  # noqa: BLE001
        result = f"ended: {type(exc).__name__}"
    finally:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        sock.close()
        console._finish(nid, counts, result)


def init_app(app) -> None:
    # guacamole-common-js asks for the "guacamole" WebSocket subprotocol; the terminal asks for none.
    app.config.setdefault("SOCK_SERVER_OPTIONS", {})["subprotocols"] = ["guacamole"]
    app.add_url_rule("/servers/<int:sid>/desktop", "desktop_page", desktop_page)
    app.add_url_rule("/servers/<int:sid>/desktop/toggle", "desktop_toggle", toggle, methods=["POST"])
    from flask_sock import Sock
    Sock(app).route("/servers/<int:sid>/desktop/tunnel", endpoint="desktop_tunnel")(tunnel)
