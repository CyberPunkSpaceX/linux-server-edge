"""Web portal for Linux Server Edge.

Settings (environment variables):

* ``LSE_DATA_DIR``: database, session key and the published desired state (default /data).
* ``LSE_HUB_DIR``: the hub container's folder, read-only here: hub public key and status (default /hub).
* ``LSE_PUBLIC_URL``: the address people and boxes use, for example https://servers.cyberpunkx.ca.
* ``LSE_WG_ENDPOINT``: host:port boxes dial, for example wg.cyberpunkx.ca:51820.
* ``LSE_ADMIN_NETS``: networks allowed to open connections to boxes over the tunnel (default 10.40.45.0/24).
* ``LSE_TUNNEL_NET``: the tunnel network (default 10.250.0.0/16).
* ``LSE_USERNAME`` / ``LSE_PASSWORD`` (or ``LSE_PASSWORD_FILE``), ``LSE_SECURE_COOKIES``,
  ``LSE_REQUIRE_2FA``, ``LSE_REQUIRE_2FA_ADMINS``: sign-in, as in Switch Config Builder (see auth.py).
"""

from __future__ import annotations

import logging

from flask import Flask, redirect, render_template, url_for
from werkzeug.exceptions import HTTPException

from .. import __version__
from . import agent, auth, clients, console, desktop, devices, servers


def create_app() -> Flask:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    app = Flask(__name__)
    auth.init_app(app)
    clients.init_app(app)
    servers.init_app(app)
    devices.init_app(app)
    agent.init_app(app)
    console.init_app(app)
    desktop.init_app(app)
    with app.app_context():
        # Rewrite the desired state on start, so the hub and Salt catch up after an upgrade.
        servers.publish(auth.db())
        auth._close_db()

    @app.get("/")
    def index():
        if (r := clients.start_redirect()) is not None:
            return r
        return redirect(url_for("devices.map_page"))

    @app.get("/help")
    def help_page():
        return render_template("help.html")

    @app.get("/healthz")
    def healthz():
        return {"ok": True, "version": __version__}

    @app.errorhandler(HTTPException)
    def http_error(exc: HTTPException):
        if exc.response is not None:
            return exc.response
        return render_template("error.html", code=exc.code, message=exc.description), exc.code

    @app.context_processor
    def inject_version():
        return {"app_version": __version__}

    return app
