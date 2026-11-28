import base64
import json
import os

import pytest


@pytest.fixture(autouse=True)
def _env(monkeypatch, tmp_path):
    monkeypatch.setenv("USM_REQUIRE_2FA_ADMINS", "false")
    monkeypatch.setenv("USM_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("USM_HUB_DIR", str(tmp_path / "hub"))
    monkeypatch.setenv("USM_WG_ENDPOINT", "wg.example.com:51820")
    monkeypatch.setenv("USM_PUBLIC_URL", "https://servers.example.com")
    for name in ("USM_TUNNEL_NET", "USM_ADMIN_NETS", "USM_USERNAME", "USM_PASSWORD"):
        monkeypatch.delenv(name, raising=False)


def wg_pub(seed: int = 1) -> str:
    return base64.b64encode(bytes([seed]) * 32).decode()


SALT_PUB = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n-----END PUBLIC KEY-----\n"


@pytest.fixture
def hub_ready(tmp_path):
    hub = tmp_path / "hub"
    hub.mkdir(exist_ok=True)
    (hub / "public_key").write_text(wg_pub(99) + "\n")
    return hub


@pytest.fixture
def app():
    from usm.web import create_app
    app = create_app()
    app.config.update(TESTING=True)
    return app


def login(client, username="admin", password="admin"):
    r = client.post("/login", data={"username": username, "password": password})
    assert r.status_code == 302, r.data
    with client.session_transaction() as s:
        return s["csrf"]


@pytest.fixture
def admin(app):
    """Signed-in Super Admin with a real password (the first admin/admin must change it)."""
    from usm.web import auth
    with app.app_context():
        auth.db().execute("UPDATE users SET password_hash = ?, must_change = 0 WHERE username = 'admin'",
                          (auth._hash("correct-horse-battery"),))
        auth.db().commit()
    c = app.test_client()
    c.csrf = login(c, "admin", "correct-horse-battery")
    return c


def data_json(tmp_path, *parts):
    return json.loads((tmp_path / "data").joinpath(*parts).read_text())
