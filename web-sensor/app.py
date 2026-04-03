#!/usr/bin/env python3
"""
Lure Web Sensor — Fake Corporate Portal honeypot.
Logs all credentials, admin access attempts, and recon paths to /app/logs/unified_log.json.
Now captures: path, user_agent, event_type, method.
"""

import os
import json
import datetime

from flask import Flask, request, render_template, redirect, url_for

app = Flask(__name__)
LOG_FILE = "/app/logs/unified_log.json"

os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)


# ── Logging ───────────────────────────────────────────────────────────────────

def log_event(event_type: str, username: str = "", password: str = "", path: str = ""):
    ip = request.headers.get("X-Forwarded-For", request.remote_addr).split(",")[0].strip()
    ua = request.headers.get("User-Agent", "")
    entry = {
        "timestamp":  datetime.datetime.utcnow().isoformat() + "Z",
        "service":    "HTTP",
        "ip":         ip,
        "username":   username,
        "password":   password,
        "path":       path or request.path,
        "user_agent": ua,
        "method":     request.method,
        "event_type": event_type,
    }
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")
    print(f"[HTTP] {event_type} | {ip} | {username}:{password} | {path or request.path} | UA={ua[:40]}")


# ── Routes ────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    status = request.args.get("status", "")
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        log_event("Login Attempt", username=username, password=password)
        return redirect(url_for("login", status="invalid"))
    else:
        log_event("Page Visit", path="/login")
    return render_template("login.html", status=status)


@app.route("/admin", defaults={"path": ""}, strict_slashes=False)
@app.route("/admin/<path:path>")
def admin(path):
    full_path = ("/admin/" + path).rstrip("/") or "/admin"
    log_event("Unauthorized Access", path=full_path)
    return render_template("admin.html"), 403


# ── Honey routes — catch common scanner probes ────────────────────────────────

HONEY_PATHS = [
    "/robots.txt", "/.env", "/.env.local", "/.env.production",
    "/wp-login.php", "/wp-admin/", "/phpMyAdmin/", "/phpmyadmin/",
    "/config.php", "/config.json", "/web.config", "/appsettings.json",
    "/backup.zip", "/backup.tar.gz", "/db_backup.sql",
    "/server-status", "/server-info", "/_profiler",
    "/api/users", "/api/v1/users", "/api/admin", "/api/keys",
    "/swagger.json", "/swagger-ui.html", "/openapi.json",
    "/actuator", "/actuator/health", "/actuator/env",
    "/.git/HEAD", "/.git/config",
    "/console", "/shell", "/cmd", "/exec",
]

for _honey_path in HONEY_PATHS:
    def _make_honey(p):
        def _honey():
            log_event("Recon Probe", path=p)
            return "", 404
        _honey.__name__ = "honey_" + p.replace("/", "_").replace(".", "_")
        return _honey
    app.add_url_rule(_honey_path, endpoint="honey_" + _honey_path[-20:].replace("/","_").replace(".","_"), view_func=_make_honey(_honey_path))


# ── Health check ──────────────────────────────────────────────────────────────

@app.route("/health")
def health():
    return {"status": "ok"}, 200


# ── Catch-all for unmatched paths ─────────────────────────────────────────────

@app.errorhandler(404)
def not_found(e):
    log_event("Unknown Probe", path=request.path)
    return "", 404


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
