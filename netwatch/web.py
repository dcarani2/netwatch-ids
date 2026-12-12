"""Read-only alert dashboard (Flask).

Binds to 127.0.0.1 by default so it isn't exposed to the network. Jinja
auto-escapes everything rendered into the page, which matters here: alert
fields like DNS query names come straight from network traffic, so an attacker
controls them. Without escaping, a crafted query name could inject script into
the dashboard.
"""
from __future__ import annotations

import time

from flask import Flask, abort, jsonify, redirect, render_template, request, url_for

from .store import AlertStore

SEVERITIES = ("low", "medium", "high")


def create_app(db_path: str) -> Flask:
    app = Flask(__name__)
    store = AlertStore(db_path)

    @app.template_filter("clock")
    def clock(ts):
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))

    def filters():
        sev = request.args.get("severity") or None
        if sev and sev not in SEVERITIES:
            abort(400)
        det = request.args.get("detector") or None
        return sev, det

    @app.get("/")
    def index():
        sev, det = filters()
        alerts = store.recent(limit=300, severity=sev, detector=det)
        counts = store.counts()
        detectors = sorted({c["detector"] for c in counts})
        totals = {s: sum(c["n"] for c in counts if c["severity"] == s) for s in SEVERITIES}
        return render_template("index.html", alerts=alerts, totals=totals,
                               detectors=detectors, sev=sev, det=det)

    @app.post("/ack/<int:alert_id>")
    def ack(alert_id: int):
        store.ack(alert_id)
        return redirect(request.referrer or url_for("index"))

    @app.get("/api/alerts")
    def api_alerts():
        sev, det = filters()
        limit = min(int(request.args.get("limit", 100)), 1000)
        return jsonify(store.recent(limit=limit, severity=sev, detector=det))

    return app
