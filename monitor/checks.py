"""Individual checks. Each returns a list of results: dict(check, target, value, unit, ok, detail)."""
from __future__ import annotations
import hashlib
import os
import re
import shutil
import socket
import ssl
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def R(check, target, value, unit, ok, detail=""):
    return dict(check=check, target=target, value=value, unit=unit, ok=bool(ok), detail=detail)


def host(cfg):
    out = []
    try:
        load1 = os.getloadavg()[0] / (os.cpu_count() or 1)
        out.append(R("cpu", "this host", round(load1, 2), "load/core", load1 <= cfg["cpu_load_per_core_max"]))
    except OSError:
        pass
    try:
        mem = dict((l.split(":")[0], int(l.split()[1])) for l in open("/proc/meminfo"))
        used = 100 * (1 - mem["MemAvailable"] / mem["MemTotal"])
        out.append(R("memory", "this host", round(used, 1), "%", used <= cfg["memory_used_pct_max"]))
    except (OSError, KeyError):
        pass
    du = shutil.disk_usage("/")
    pct = 100 * du.used / du.total
    out.append(R("disk", "/", round(pct, 1), "%", pct <= cfg["disk_used_pct_max"], f"{du.free // 2**30} GiB free"))
    return out


def http(targets, port):
    out = []
    for t in targets:
        url = t["url"].replace("{port}", str(port))
        t0 = time.time()
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                code = r.status
            ms = round((time.time() - t0) * 1000)
            out.append(R("uptime", t["name"], ms, "ms", code < 400 and ms <= t.get("max_ms", 1000), f"HTTP {code}"))
        except Exception as e:
            out.append(R("uptime", t["name"], None, "ms", False, f"DOWN: {type(e).__name__}"))
        if url.startswith("https://"):
            out.append(tls(url.split("/")[2], t.get("tls_min_days", 21), t["name"]))
    return out


def tls(hostname, min_days, name):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=5) as s, ctx.wrap_socket(s, server_hostname=hostname) as c:
            exp = datetime.strptime(c.getpeercert()["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days = (exp - datetime.now(timezone.utc)).days
        return R("tls", name, days, "days", days >= min_days, f"expires {exp:%Y-%m-%d}")
    except Exception as e:
        return R("tls", name, None, "days", False, f"TLS check failed: {type(e).__name__}")


SSH_FAIL = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+)")


def ssh_log(cfg):
    p = Path(cfg["path"]) if os.path.isabs(cfg["path"]) else ROOT / cfg["path"]
    if not p.exists():
        return [R("ssh", str(p), None, "failed", True, "log not found")]
    fails = SSH_FAIL.findall(p.read_text(errors="ignore")[-2_000_000:])
    ips = {}
    for _, ip in fails:
        ips[ip] = ips.get(ip, 0) + 1
    top = ", ".join(f"{ip} ({n})" for ip, n in sorted(ips.items(), key=lambda x: -x[1])[:3])
    return [R("ssh", p.name, len(fails), "failed logins", len(fails) <= cfg["max_failed"], top)]


def file_integrity(paths, baseline: dict):
    out = []
    for raw in paths:
        p = Path(raw) if os.path.isabs(raw) else ROOT / raw
        if not p.exists():
            out.append(R("fim", raw, None, "sha256", False, "file missing")); continue
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        old = baseline.setdefault(raw, h)
        out.append(R("fim", raw, h[:12], "sha256", h == old, "unchanged" if h == old else f"CHANGED (baseline {old[:12]})"))
    return out


def listening_ports(allowed):
    ports = set()
    for f in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            for line in open(f).readlines()[1:]:
                parts = line.split()
                if parts[3] == "0A":                       # LISTEN
                    ports.add(int(parts[1].split(":")[1], 16))
        except OSError:
            pass
    extra = sorted(p for p in ports if p not in allowed and p < 32768)
    return [R("ports", "listening", len(ports), "ports", not extra, "unexpected: " + ", ".join(map(str, extra)) if extra else "all expected")]
