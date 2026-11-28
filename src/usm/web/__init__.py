"""Web portal for Ubuntu Server Manager.

Settings (environment variables):

* ``USM_DATA_DIR``: database, session key and the published desired state (default /data).
* ``USM_HUB_DIR``: the hub container's folder, read-only here: hub public key and status (default /hub).
* ``USM_PUBLIC_URL``: the address people and boxes use, for example https://servers.cyberpunkx.ca.
* ``USM_WG_ENDPOINT``: host:port boxes dial, for example wg.cyberpunkx.ca:51820.
* ``USM_ADMIN_NETS``: networks allowed to open connections to boxes over the tunnel (default 10.40.45.0/24).
* ``USM_TUNNEL_NET``: the tunnel network (default 10.250.0.0/16).
* ``USM_USERNAME`` / ``USM_PASSWORD`` (or ``USM_PASSWORD_FILE``), ``USM_SECURE_COOKIES``,
  ``USM_REQUIRE_2FA``, ``USM_REQUIRE_2FA_ADMINS``: sign-in, as in Switch Config Builder (see auth.py).
"""

from __future__ import annotations

import logging

from flask import Flask, redirect, render_template, url_for
from werkzeug.exceptions import HTTPException

from .. import __version__
from . import agent, auth, clients, servers


def create_app() -> Flask:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    app = Flask(__name__)
    auth.init_app(app)
    clients.init_app(app)
    servers.init_app(app)
    agent.init_app(app)
    with app.app_context():
        # Rewrite the desired state on start, so the hub and Salt catch up after an upgrade.
        servers.publish(auth.db())
        auth._close_db()

    @app.get("/")
    def index():
        if (r := clients.start_redirect()) is not None:
            return r
        return redirect(url_for("servers.list_page"))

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
