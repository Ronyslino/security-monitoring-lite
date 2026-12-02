"""Run all checks, store the results, open/resolve alerts and notify."""
from __future__ import annotations
import json
import os
import sqlite3
import time
import urllib.request
from pathlib import Path
import yaml
from . import checks

ROOT = Path(__file__).resolve().parents[1]


class Monitor:
    def __init__(self, cfg_path=ROOT / "monitors.yaml", db_path=None, port=5000):
        self.cfg = yaml.safe_load(Path(cfg_path).read_text())
        self.port = port
        self.db = sqlite3.connect(db_path or ROOT / "monitor.db", check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""create table if not exists sample(ts real, check_ text, target text, value real, ok int, detail text);
            create table if not exists alert(id integer primary key, check_ text, target text, opened real, resolved real, detail text);
            create table if not exists baseline(path text primary key, sha text);""")
        self.notified = []

    def _baseline(self):
        return {r["path"]: r["sha"] for r in self.db.execute("select * from baseline")}

    def run_once(self, now=None) -> list[dict]:
        now = now or time.time()
        c, base = self.cfg, self._baseline()
        res = checks.host(c["host"]) + checks.http(c.get("http", []), self.port) + checks.ssh_log(c["ssh_log"]) \
            + checks.file_integrity(c.get("file_integrity", []), base) + checks.listening_ports(set(c["ports"]["allowed"]))
        for p, h in base.items():
            self.db.execute("insert or ignore into baseline values(?,?)", (p, h))
        for r in res:
            v = r["value"] if isinstance(r["value"], (int, float)) else None
            self.db.execute("insert into sample values(?,?,?,?,?,?)", (now, r["check"], r["target"], v, int(r["ok"]), r["detail"]))
            self._alert(r, now)
        self.db.commit()
        return res

    def _alert(self, r, now):
        open_ = self.db.execute("select * from alert where check_=? and target=? and resolved is null", (r["check"], r["target"])).fetchone()
        if not r["ok"] and not open_:
            self.db.execute("insert into alert(check_,target,opened,detail) values(?,?,?,?)", (r["check"], r["target"], now, r["detail"] or str(r["value"])))
            self.notify(f"🔴 ALERT {r['check']} · {r['target']}: {r['detail'] or r['value']}")
        elif r["ok"] and open_:
            self.db.execute("update alert set resolved=? where id=?", (now, open_["id"]))
            self.notify(f"🟢 RESOLVED {r['check']} · {r['target']}")

    def notify(self, text):
        self.notified.append(text)
        print(text, flush=True)
        url = os.environ.get(self.cfg.get("webhook_env", ""), "")
        if url.startswith("https://"):
            try:
                urllib.request.urlopen(urllib.request.Request(url, data=json.dumps({"text": text}).encode(),
                                                              headers={"Content-Type": "application/json"}), timeout=5)
            except Exception as e:
                print("webhook failed:", e)

    def accept_change(self, path):
        """Accept the current content of a watched file as the new baseline."""
        self.db.execute("delete from baseline where path=?", (path,))
        self.db.commit()

    def history(self, check, target, since):
        return [dict(r) for r in self.db.execute("select ts,value,ok from sample where check_=? and target=? and ts>=? order by ts", (check, target, since))]

    def alerts(self, limit=50):
        return [dict(r) for r in self.db.execute("select * from alert order by resolved is not null, opened desc limit ?", (limit,))]
