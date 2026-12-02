# security-monitoring-lite — essential security monitoring for one server

![tests](https://github.com/Ronyslino/security-monitoring-lite/actions/workflows/tests.yml/badge.svg)
![python](https://img.shields.io/badge/python-3.11%2B-blue) ![license](https://img.shields.io/badge/license-MIT-green)

The monitoring a small company should have on day one, in one process: **host health**, **uptime and latency**,
**TLS certificate expiry**, **failed SSH logins**, **file integrity** of sensitive configuration files and
**unexpected listening ports**. Checks run on a schedule, results are kept in SQLite, alerts open and **resolve on
their own**, and notifications go to the console or a Slack/Teams-compatible **webhook**.

![Dashboard](docs/screenshots/dashboard.png)

*The screenshot is from a real run: the file `watched/app.env` was edited while monitoring was active, and the alert fired within one cycle.*

## Checks

| Check | What it measures | Alert when |
|---|---|---|
| `cpu`, `memory`, `disk` | load per core, RAM and disk usage | above the thresholds in `monitors.yaml` |
| `uptime` | HTTP status and response time of each URL | down, HTTP ≥ 400 or slower than `max_ms` |
| `tls` | days to certificate expiry (https targets) | fewer than `tls_min_days` |
| `ssh` | failed logins in the auth log, top source IPs | more than `max_failed` |
| `fim` | SHA-256 of watched files against a stored baseline | content changed (accept the change in the UI) |
| `ports` | listening TCP ports from `/proc/net/tcp` | a port is not in the allow-list |

## Architecture

```mermaid
flowchart LR
  CFG[monitors.yaml] --> S[Scheduler<br/>every N seconds]
  S --> C[Checks: host · uptime · TLS · SSH · FIM · ports]
  C --> DB[(SQLite: samples, alerts, baselines)]
  C --> A{Alert state}
  A -->|fail| O[Open alert → notify]
  A -->|pass| R[Resolve alert → notify]
  O & R --> N[Console / webhook]
  DB --> UI[Dashboard with 1-hour sparklines]
```

## Quick start

```bash
git clone https://github.com/Ronyslino/security-monitoring-lite.git
cd security-monitoring-lite
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python app.py                       # http://127.0.0.1:5000 — checks run every 30 s
python -m monitor once              # one pass in the terminal
export MONITOR_WEBHOOK_URL=https://hooks.slack.com/services/...   # optional notifications
pytest -q
```

Linux is required for the CPU, memory and port checks (they read `/proc`); the others work everywhere.

## Try it

1. Start the app. After the first cycle the dashboard shows 8 checks. The SSH check alerts, because the sample auth log contains a brute-force attack.
2. Simulate tampering with `echo "DEBUG=true" >> watched/app.env`. Within one cycle the `fim` check turns red and an alert opens.
3. Either undo the edit (the alert **resolves** by itself) or press **accept change** to store the new baseline.
4. Point `ssh_log.path` to `/var/log/auth.log`, add your websites under `http:` and your config files under `file_integrity:`.
5. Open **Alerts** to see when each alert opened and resolved.

## Expected results

- `ssh`: **72 failed logins** in the sample log, top source `203.0.113.50 (60)` → alert.
- `fim`: both watched files *unchanged* on first run (baseline created); an edit raises an alert, reverting it resolves it.
- `uptime`: the console's own `/health` endpoint answers `HTTP 200` in a few milliseconds.
- `ports`: alerts list any listening port not in `ports.allowed`. Add your own services there.

## Screenshots

![Alert history](docs/screenshots/alerts.png)

## Project structure

```
monitor/checks.py   the six check families
monitor/engine.py   scheduler pass, storage, alert state machine, notifications
monitors.yaml       targets, thresholds, watched files, allowed ports
app.py              Flask dashboard + background scheduler
```

## Limitations

- One machine per instance; for fleets, ship the same results to a central store (Prometheus, Loki, Elastic).
- File integrity is hash-based and periodic, not real-time (inotify/auditd would make it immediate).

## Author

**Ronys Lino Madeira** — AI & cybersecurity engineer, founder of [TOVSEC](https://tovsec.com). MIT licence.
