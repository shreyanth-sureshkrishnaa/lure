#!/usr/bin/env python3
"""
Lure Analytics Dashboard — Flask-based unified honeypot analytics interface.
Serves a data-heavy, minimalist web UI with a JSON API backend.
Reads /app/logs/unified_log.json written by ssh-sensor and web-sensor.
"""

import json
import os
import time
from collections import Counter, defaultdict
from pathlib import Path
from datetime import datetime, timezone, timedelta

from flask import Flask, jsonify, render_template, request, Response

app = Flask(__name__)
LOG_FILE = "/app/logs/unified_log.json"
START_TIME = time.time()


# -- Data layer ----------------------------------------------------------------

def load_events() -> list[dict]:
    path = Path(LOG_FILE)
    if not path.exists():
        return []
    events = []
    try:
        with path.open() as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        events.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
    except OSError:
        pass
    return events


def build_analytics(events: list[dict]) -> dict:
    ssh_events  = [e for e in events if e.get("service") == "SSH"]
    http_events = [e for e in events if e.get("service") == "HTTP"]

    # Top attackers
    ip_counter = Counter()
    ip_ssh     = Counter()
    ip_http    = Counter()
    for e in events:
        ip = e.get("ip", "unknown")
        ip_counter[ip] += 1
        if e.get("service") == "SSH":
            ip_ssh[ip] += 1
        else:
            ip_http[ip] += 1

    # Threat score = weighted sum (SSH=1.5 pts each, HTTP=1 pt each)
    top_attackers = [
        {
            "ip":           ip,
            "total":        count,
            "ssh_hits":     ip_ssh[ip],
            "web_hits":     ip_http[ip],
            "threat_score": round(ip_ssh[ip] * 1.5 + ip_http[ip] * 1.0),
        }
        for ip, count in ip_counter.most_common(15)
    ]

    # Password frequency
    passwords = [e.get("password") for e in events if e.get("password")]
    pw_counts = Counter(passwords).most_common(20)
    password_chart = [{"password": pw, "count": cnt} for pw, cnt in pw_counts]

    # Timeline: bucket events by hour (for long-range view)
    hourly: dict[str, dict] = defaultdict(lambda: {"ssh": 0, "http": 0})
    # Timeline: bucket events by minute (for real-time view — last 60 min)
    minutely: dict[str, dict] = defaultdict(lambda: {"ssh": 0, "http": 0})
    # Timeline: bucket events by 1s (for live pulse — last 60s)
    live_pulse: dict[str, dict] = defaultdict(lambda: {"ssh": 0, "http": 0})
    for e in events:
        ts = e.get("timestamp", "")
        if len(ts) >= 13:
            bucket = ts[:13]  # "YYYY-MM-DDTHH"
            svc = e.get("service", "HTTP")
            hourly[bucket]["ssh" if svc == "SSH" else "http"] += 1
        if len(ts) >= 16:
            min_bucket = ts[:16]  # "YYYY-MM-DDTHH:MM"
            svc = e.get("service", "HTTP")
            minutely[min_bucket]["ssh" if svc == "SSH" else "http"] += 1
        if len(ts) >= 19:
            # "YYYY-MM-DDTHH:MM:SS" -> bucket by 1s
            pulse_bucket = ts[:19]
            svc = e.get("service", "HTTP")
            live_pulse[pulse_bucket]["ssh" if svc == "SSH" else "http"] += 1

    timeline = [
        {"hour": h, "ssh": v["ssh"], "http": v["http"]}
        for h, v in sorted(hourly.items())[-48:]
    ]

    timeline_minutes = [
        {"minute": m, "ssh": v["ssh"], "http": v["http"]}
        for m, v in sorted(minutely.items())[-60:]
    ]

    timeline_live = [
        {"timestamp": p, "ssh": v["ssh"], "http": v["http"]}
        for p, v in sorted(live_pulse.items())[-60:]  # last 60 seconds
    ]

    timeline = [
        {"hour": h, "ssh": v["ssh"], "http": v["http"]}
        for h, v in sorted(hourly.items())[-48:]
    ]

    # Events per minute (last 60 seconds)
    now_ts = datetime.now(timezone.utc).timestamp()
    recent_60s = [e for e in events if _age_seconds(e.get("timestamp", ""), now_ts) <= 60]
    epm = len(recent_60s)

    # Recent events
    recent = sorted(events, key=lambda e: e.get("timestamp", ""), reverse=True)[:50]

    # Log file size
    log_path = Path(LOG_FILE)
    log_size = log_path.stat().st_size if log_path.exists() else 0

    return {
        "metrics": {
            "ssh_hits":    len(ssh_events),
            "web_hits":    len(http_events),
            "total":       len(events),
            "unique_ips":  len({e.get("ip") for e in events if e.get("ip")}),
            "epm":         epm,
            "uptime_s":    int(time.time() - START_TIME),
            "log_size_kb": round(log_size / 1024, 1),
        },
        "top_attackers":  top_attackers,
        "password_chart": password_chart,
        "timeline":       timeline,
        "timeline_minutes": timeline_minutes,
        "timeline_live":    timeline_live,
        "recent_events":  recent,
    }


def _age_seconds(ts: str, now: float) -> float:
    """Return how many seconds ago a ISO timestamp was."""
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return now - dt.timestamp()
    except Exception:
        return 9999


def build_service_stats(events: list[dict], service: str) -> dict:
    svc_events = [e for e in events if e.get("service") == service]

    ips        = Counter([e.get("ip", "unknown") for e in svc_events]).most_common(15)
    user_counts = Counter([e.get("username", "unknown") for e in svc_events if e.get("username")]).most_common(15)
    pw_counts   = Counter([e.get("password", "unknown") for e in svc_events if e.get("password")]).most_common(15)

    # SSH: commands + timeline
    commands = []
    cmd_taxonomy: dict[str, list] = {"recon": [], "privesc": [], "lateral": [], "exfil": [], "other": []}
    if service == "SSH":
        cmds_raw = [e.get("command") for e in svc_events if e.get("command")]
        commands = cmds_raw

        for cmd in cmds_raw:
            c = cmd.lower()
            if any(k in c for k in ["id", "whoami", "uname", "ps", "netstat", "ss ", "ip ", "arp", "ifconfig", "cat /etc", "cat /proc", "ls /", "env", "history", "who", "w "]):
                cmd_taxonomy["recon"].append(cmd)
            elif any(k in c for k in ["sudo", "su ", "chmod", "chown", "passwd", "find.*perm", "setuid", "suid"]):
                cmd_taxonomy["privesc"].append(cmd)
            elif any(k in c for k in ["ssh", "scp", "rsync", "nc ", "ncat", "socat"]):
                cmd_taxonomy["lateral"].append(cmd)
            elif any(k in c for k in ["curl", "wget", "python3 -m http", "ftp", "cat ~/.ssh", "cat ~/.bash_history", "find.*key", "find.*pem"]):
                cmd_taxonomy["exfil"].append(cmd)
            else:
                cmd_taxonomy["other"].append(cmd)

    # HTTP: paths + user agents + event types
    paths = []
    user_agents = []
    event_types = []
    if service == "HTTP":
        paths       = [e.get("path") or e.get("command", "") for e in svc_events if (e.get("path") or e.get("command"))]
        user_agents = [e.get("user_agent", "") for e in svc_events if e.get("user_agent")]
        event_types = [e.get("event_type", "Unknown") for e in svc_events if e.get("event_type")]

    # Timeline: hourly for this service
    hourly: dict[str, int] = defaultdict(int)
    for e in svc_events:
        ts = e.get("timestamp", "")
        if len(ts) >= 13:
            hourly[ts[:13]] += 1
    timeline = [{"hour": h, "count": c} for h, c in sorted(hourly.items())[-48:]]

    return {
        "count":       len(svc_events),
        "top_ips":     [{"ip": ip, "count": cnt} for ip, cnt in ips],
        "top_users":   [{"user": u, "count": cnt} for u, cnt in user_counts],
        "top_passwords": [{"password": p, "count": cnt} for p, cnt in pw_counts],
        "commands":    [{"command": c, "count": cnt} for c, cnt in Counter(commands).most_common(20)] if commands else [],
        "cmd_taxonomy": {k: len(v) for k, v in cmd_taxonomy.items()},
        "paths":       [{"path": p, "count": cnt} for p, cnt in Counter(paths).most_common(20)] if paths else [],
        "user_agents": [{"ua": ua, "count": cnt} for ua, cnt in Counter(user_agents).most_common(10)] if user_agents else [],
        "event_types": [{"type": et, "count": cnt} for et, cnt in Counter(event_types).most_common()] if event_types else [],
        "timeline":    timeline,
    }


# -- Routes --------------------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/stats/ssh")
def ssh_stats():
    return render_template("stats/ssh.html")


@app.route("/stats/http")
def http_stats():
    return render_template("stats/http.html")


@app.route("/logs")
def log_explorer():
    return render_template("log_explorer.html")


@app.route("/api/data")
def api_data():
    events = load_events()
    return jsonify(build_analytics(events))


@app.route("/api/stats/<service>")
def api_service_stats(service):
    service = service.upper()
    events = load_events()
    return jsonify(build_service_stats(events, service))


@app.route("/api/events")
def api_events():
    """Paginated, filterable event log endpoint."""
    events = load_events()
    page   = int(request.args.get("page", 1))
    per    = int(request.args.get("per", 50))
    svc    = request.args.get("service", "").upper()
    q      = request.args.get("q", "").lower()

    filtered = events
    if svc:
        filtered = [e for e in filtered if e.get("service") == svc]
    if q:
        filtered = [e for e in filtered if q in json.dumps(e).lower()]

    filtered = sorted(filtered, key=lambda e: e.get("timestamp", ""), reverse=True)
    total    = len(filtered)
    start    = (page - 1) * per
    page_data = filtered[start:start + per]

    return jsonify({"total": total, "page": page, "per": per, "events": page_data})


@app.route("/api/export")
def api_export():
    """Download the raw unified log as JSONL."""
    path = Path(LOG_FILE)
    if not path.exists():
        return Response("", mimetype="application/x-ndjson")
    return Response(
        path.read_text(),
        mimetype="application/x-ndjson",
        headers={"Content-Disposition": "attachment; filename=lure_events.jsonl"},
    )


@app.route("/health")
def health():
    return {"status": "ok"}, 200


if __name__ == "__main__":
    port = int(os.getenv("DASHBOARD_PORT", "8501"))
    app.run(host="0.0.0.0", port=port, debug=False)
