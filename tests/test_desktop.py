import queue
import socket
import threading

import pytest

from conftest import data_json
from test_console import FakeWS, _enroll


def test_encode_and_parse():
    from lse.web import desktop
    assert desktop.encode("size", 1024, 768) == "4.size,4.1024,3.768;"
    assert desktop.encode("") == "0.;"
    text = desktop.encode("key", 65, 1) + desktop.encode("clipboard", "héllo,;.") + "5.mouse,1.1"
    ins, cut = desktop.parse(text)
    assert ins == [["key", "65", "1"], ["clipboard", "héllo,;."]] and text[cut:] == "5.mouse,1.1"
    assert desktop.parse("") == ([], 0)
    for bad in ("x.key;", "3.keyX", "99999999999.a;"):
        with pytest.raises(ValueError):
            desktop.parse(bad)


def test_toggle_publishes_pillar_and_roles(admin, app, hub_ready, tmp_path):
    from lse.web import auth
    sid = _enroll(admin, app)
    assert admin.get(f"/servers/{sid}/desktop").status_code == 409
    pil = data_json(tmp_path, "salt", "pillar", f"lse-{sid}.sls")
    assert pil["lse_desktop"] == {"enabled": False, "user": "lse-desktop"}
    r = admin.post(f"/servers/{sid}/desktop/toggle", data={"csrf_token": admin.csrf, "enabled": "1"})
    assert r.status_code == 302
    pil = data_json(tmp_path, "salt", "pillar", f"lse-{sid}.sls")
    desk = pil["lse_desktop"]
    assert desk["enabled"] and len(desk["password"]) >= 30 and desk["bind"] == pil["lse"]["tunnel"]["address"]
    assert "password" not in str(pil["lse"])
    page = admin.get(f"/servers/{sid}").data.decode()
    assert "Turn the desktop off" in page and f"/servers/{sid}/desktop\"" in page
    page = admin.get(f"/servers/{sid}/desktop").data.decode()
    assert "guacamole-common-1.5.0.min.js" in page and desk["password"] not in page
    assert admin.get("/static/guacamole-common-1.5.0.min.js").status_code == 200
    # no CSRF token, no change
    assert admin.post(f"/servers/{sid}/desktop/toggle", data={"enabled": "0"}).status_code in (400, 403)
    admin.post(f"/servers/{sid}/desktop/toggle", data={"csrf_token": admin.csrf, "enabled": "0"})
    assert data_json(tmp_path, "salt", "pillar", f"lse-{sid}.sls")["lse_desktop"]["enabled"] is False
    with app.app_context():
        assert auth.db().execute("SELECT desktop_password FROM servers WHERE id = ?", (sid,)).fetchone()[0] == ""


class FakeGuacd:
    """Speaks just enough of guacd: args, ready, one frame, then echoes what the browser sends."""

    def __init__(self):
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.port = self.srv.getsockname()[1]
        self.got = queue.Queue()
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        from lse.web import desktop
        conn, _ = self.srv.accept()
        g = desktop.Guacd(conn)
        assert g.read() == ["select", "rdp"]
        conn.sendall(desktop.encode("args", "VERSION_1_5_0", "hostname", "port", "username", "password",
                                    "ignore-cert", "unknown-thing").encode())
        for _ in range(6):  # size audio video image timezone connect
            ins = g.read()
            self.got.put(ins)
            if ins[0] == "connect":
                break
        conn.sendall((desktop.encode("ready", "$abc") + desktop.encode("size", 0, 800, 600)).encode())
        while True:
            try:
                ins = g.read()
            except ConnectionError:
                break
            self.got.put(ins)
            if ins[0] == "disconnect":
                conn.close()
                break


def _as_admin(admin, app):
    from flask import g, session
    from lse.web import auth
    with admin.session_transaction() as sess:
        uid = sess["uid"]
    session.update(uid=uid)
    g.user = auth.db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()


def test_tunnel_bridges_browser_and_guacd(admin, app, hub_ready, monkeypatch):
    from lse.web import auth, desktop
    sid = _enroll(admin, app)
    admin.post(f"/servers/{sid}/desktop/toggle", data={"csrf_token": admin.csrf, "enabled": "1"})
    fake = FakeGuacd()
    monkeypatch.setenv("LSE_GUACD", f"127.0.0.1:{fake.port}")
    ws = FakeWS([desktop.encode("", "ping", "123"), desktop.encode("key", 65, 1),
                 desktop.encode("disconnect")])
    with app.test_request_context(f"/servers/{sid}/desktop/tunnel?width=1600&height=900&dpi=96&timezone=America/Edmonton",
                                  headers={"Origin": "http://localhost"}):
        _as_admin(admin, app)
        desktop.tunnel(ws, sid)
        pw = auth.db().execute("SELECT desktop_password FROM servers WHERE id = ?", (sid,)).fetchone()[0]
    got = []
    while not fake.got.empty():
        got.append(fake.got.get())
    assert got[0] == ["size", "1600", "900", "96"] and ["timezone", "America/Edmonton"] in got
    connect = next(i for i in got if i[0] == "connect")
    assert connect[1:] == ["VERSION_1_5_0", "10.250.1.1", "3389", "lse-desktop", pw, "true", ""]
    assert ["key", "65", "1"] in got and not any(i[0] == "" for i in got)  # pings never reach guacd
    joined = "".join(ws.sent)
    assert ws.sent[0].startswith("0.,36.")  # tunnel id first
    assert "0.,4.ping,3.123;" in joined and "4.size,1.0,3.800,3.600;" in joined and pw not in joined
    with app.app_context():
        row = dict(auth.db().execute("SELECT * FROM console_sessions WHERE kind = 'desktop'").fetchone())
    assert row["target"] == "rdp lse-desktop@10.250.1.1" and row["ended"] and row["bytes_in"] > 0


def test_tunnel_refuses_when_off_or_foreign(admin, app, hub_ready):
    from lse.web import desktop
    sid = _enroll(admin, app)
    for origin, want in (("http://localhost", "desktop is off"), ("https://evil.example", "only be opened")):
        ws = FakeWS([])
        with app.test_request_context(f"/servers/{sid}/desktop/tunnel", headers={"Origin": origin}):
            _as_admin(admin, app)
            desktop.tunnel(ws, sid)
        assert ws.closed and "5.error," in ws.sent[1] and want in ws.sent[1]


def test_tunnel_reports_missing_guacd(admin, app, hub_ready, monkeypatch):
    from lse.web import desktop
    sid = _enroll(admin, app)
    admin.post(f"/servers/{sid}/desktop/toggle", data={"csrf_token": admin.csrf, "enabled": "1"})
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    monkeypatch.setenv("LSE_GUACD", f"127.0.0.1:{port}")
    ws = FakeWS([])
    with app.test_request_context(f"/servers/{sid}/desktop/tunnel", headers={"Origin": "http://localhost"}):
        _as_admin(admin, app)
        desktop.tunnel(ws, sid)
    assert "guacd" in ws.sent[1] and "3.519;" in ws.sent[1]
