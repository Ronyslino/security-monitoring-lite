"""Run: python app.py  ->  http://127.0.0.1:5000   (checks run in the background every `interval_seconds`)"""
import os
import threading
import time
from flask import Flask, render_template, redirect, request, jsonify
from monitor.engine import Monitor

PORT = int(os.environ.get("PORT", 5000))
app = Flask(__name__)
mon = Monitor(port=PORT)
STATE = {"last": [], "at": 0}
INTERVAL = int(os.environ.get("MONITOR_INTERVAL", mon.cfg["interval_seconds"]))


def loop():
    time.sleep(1.5)                      # let the web server start, so the uptime check can reach it
    while True:
        STATE["last"], STATE["at"] = mon.run_once(), time.time()
        time.sleep(INTERVAL)


def spark(points, w=220, h=44):
    vals = [p["value"] for p in points if p["value"] is not None]
    if len(vals) < 2:
        return ""
    lo, hi = min(vals), max(vals)
    span = (hi - lo) or 1
    step = w / (len(vals) - 1)
    pts = " ".join(f"{i * step:.1f},{h - 4 - (v - lo) / span * (h - 8):.1f}" for i, v in enumerate(vals))
    return f'<svg width="{w}" height="{h}" viewBox="0 0 {w} {h}"><polyline points="{pts}" fill="none" stroke="#22d3ee" stroke-width="2"/></svg>'


@app.route("/health")
def health():
    return jsonify(status="ok", last_run=STATE["at"])


@app.route("/")
def dashboard():
    since = time.time() - 3600
    rows = [dict(r, chart=spark(mon.history(r["check"], r["target"], since))) for r in STATE["last"]]
    alerts = mon.alerts()
    return render_template("dashboard.html", rows=rows, at=STATE["at"], alerts=alerts, interval=INTERVAL,
                           open_alerts=[a for a in alerts if not a["resolved"]])


@app.route("/alerts")
def alerts():
    return render_template("alerts.html", alerts=mon.alerts(200))


@app.post("/accept")
def accept():
    mon.accept_change(request.form["path"])
    return redirect("/")


@app.post("/run")
def run_now():
    STATE["last"], STATE["at"] = mon.run_once(), time.time()
    return redirect("/")


app.jinja_env.filters["t"] = lambda ts: time.strftime("%d %b %H:%M:%S", time.localtime(ts)) if ts else "—"

if __name__ == "__main__":
    threading.Thread(target=loop, daemon=True).start()
    app.run(host="127.0.0.1", port=PORT)
