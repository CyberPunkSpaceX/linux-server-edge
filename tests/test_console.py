import json
import queue

import pytest
from werkzeug.exceptions import HTTPException

from conftest import SALT_PUB, data_json, login, wg_pub

HOSTKEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl root@box"


def _enroll(admin, app, name="oob-1", seed=1):
    r = admin.post("/servers", data={"name": name, "csrf_token": admin.csrf})
    sid = int(r.location.rsplit("/", 1)[1])
    token = admin.get(r.location).data.decode().split("/agent/install/")[1].split(" ")[0]
    r = app.test_client().post("/agent/register", json={"token": token, "wg_pubkey": wg_pub(seed), "salt_pubkey": SALT_PUB,
                                                        "ssh_hostkey": HOSTKEY})
    assert r.status_code == 200
    return sid


def test_portal_key_reaches_pillar_and_hostkey_is_kept(admin, app, hub_ready, tmp_path):
    from lse.web import auth
    sid = _enroll(admin, app)
    ssh = data_json(tmp_path, "salt", "pillar", f"lse-{sid}.sls")["lse"]["ssh"]
    assert ssh["portal_key"].startswith("ssh-ed25519 ") and ssh["from"] == "10.250.0.1" and ssh["user"] == "lse"
    assert oct((tmp_path / "data" / "ssh" / "portal_ed25519").stat().st_mode)[-3:] == "600"
    with app.app_context():
        assert auth.db().execute("SELECT ssh_hostkey FROM servers WHERE id = ?", (sid,)).fetchone()[0] == HOSTKEY


def test_checks():
    from lse.web import console
    assert console.check_port("/dev/ttyUSB0") == "/dev/ttyUSB0"
    assert console.check_port("/dev/serial/by-id/usb-FTDI_FT232R_USB_UART_A10KZP3Q-if00-port0")
    for bad in ("/dev/sda", "/dev/ttyUSB0; reboot", "../../etc/passwd", ""):
        with pytest.raises(HTTPException):
            console.check_port(bad)
    assert console.check_baud("115200") == 115200
    with pytest.raises(HTTPException):
        console.check_baud("1234")
    assert console.serial_command("/dev/ttyUSB0", 9600) == "exec picocom --quiet --baud 9600 /dev/ttyUSB0"
    assert console.host_key("ssh-rsa nope") == "" and console.host_key(HOSTKEY) == HOSTKEY
    assert console.strip_ansi("\x1b[31mred\x1b[0m\r\n") == "red\n"


def test_console_page_roles(admin, app, hub_ready, monkeypatch):
    from lse.web import console
    monkeypatch.setattr(console, "list_ports", lambda s: (["/dev/ttyUSB0"], ""))
    sid = _enroll(admin, app)
    page = admin.get(f"/servers/{sid}/console").data.decode()
    assert "/dev/ttyUSB0" in page and "115200" in page
    admin.post("/users", data={"csrf_token": admin.csrf, "username": "ro", "password": "long-enough-pw",
                               "level": "viewer", "scope": "all"})
    v = app.test_client()
    login(v, "ro", "long-enough-pw")
    assert v.get(f"/servers/{sid}/console").status_code == 403
    assert v.get(f"/servers/{sid}/sessions").status_code == 403


def test_terminal_refuses_other_origin(admin, app, hub_ready):
    from lse.web import console
    sid = _enroll(admin, app)
    with app.test_request_context(f"/servers/{sid}/term?kind=ssh", headers={"Origin": "https://evil.example"}):
        with pytest.raises(HTTPException) as exc:
            console.open_target(sid)
        assert exc.value.code == 403


class FakeWS:
    def __init__(self, frames):
        self.inbox = queue.Queue()
        for f in frames:
            self.inbox.put(f)
        self.sent = []
        self.closed = False

    def receive(self, timeout=None):
        if self.closed:
            raise RuntimeError("closed")
        try:
            return self.inbox.get(timeout=0.2)
        except queue.Empty:
            return None

    def send(self, data):
        self.sent.append(data)

    def close(self, reason=None, message=None):
        self.closed = True


class FakeChan:
    def __init__(self):
        self.got = b""
        self.out = queue.Queue()
        self.out.put(b"\x1b[32mSwitch>\x1b[0m ")
        self.cmd = None
        self.size = None

    def get_pty(self, **kw): pass
    def invoke_shell(self): self.cmd = "shell"
    def exec_command(self, cmd): self.cmd = cmd
    def resize_pty(self, width, height): self.size = (width, height)

    def send(self, data):
        self.got += data
        if b"exit" in self.got:
            self.out.put(b"bye\r\n")
            self.out.put(b"")

    def recv(self, n):
        return self.out.get()


class FakeClient:
    def __init__(self, chan):
        self.chan = chan
        self.closed = False

    def get_transport(self):
        return self

    def open_session(self):
        return self.chan

    def close(self):
        self.closed = True


def test_terminal_bridge_and_audit(admin, app, hub_ready, monkeypatch, tmp_path):
    from lse.web import console
    sid = _enroll(admin, app)
    chan = FakeChan()
    client = FakeClient(chan)
    monkeypatch.setattr(console, "connect", lambda s: client)
    ws = FakeWS([json.dumps({"t": "r", "c": 100, "r": 30}), json.dumps({"t": "i", "d": "show ver\r"}),
                 "not json", json.dumps({"t": "i", "d": "exit\r"})])
    with admin.session_transaction() as sess:
        uid = sess["uid"]
    with app.test_request_context(f"/servers/{sid}/term?kind=serial&port=/dev/ttyUSB0&baud=9600",
                                  headers={"Origin": "http://localhost"}):
        from flask import session
        from lse.web import auth
        session.update(uid=uid)
        from flask import g
        g.user = auth.db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        console.terminal(ws, sid)
    assert chan.cmd == "exec picocom --quiet --baud 9600 /dev/ttyUSB0"
    assert chan.size == (100, 30) and b"show ver\r" in chan.got
    assert any("Switch>" in s for s in ws.sent) and client.closed
    with app.app_context():
        row = dict(auth.db().execute("SELECT * FROM console_sessions").fetchone())
    assert row["kind"] == "serial" and row["target"] == "/dev/ttyUSB0 @ 9600" and row["ended"] and row["bytes_in"] > 0
    log = admin.get(f"/servers/{sid}/sessions/{row['id']}").data.decode()
    assert "Switch>" in log and "\x1b" not in log
    assert b"/dev/ttyUSB0 @ 9600" in admin.get(f"/servers/{sid}/sessions").data
