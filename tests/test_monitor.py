from monitor.engine import Monitor
from monitor import checks


def test_alert_opens_and_resolves(tmp_path):
    f = tmp_path / "conf"; f.write_text("a=1")
    m = Monitor(db_path=":memory:")
    m.cfg["file_integrity"] = [str(f)]; m.cfg["http"] = []
    m.run_once(now=1)
    assert not any(a["check_"] == "fim" for a in m.alerts())
    f.write_text("a=2")                                    # tamper
    m.run_once(now=2)
    fim = [a for a in m.alerts() if a["check_"] == "fim"]
    assert len(fim) == 1 and fim[0]["resolved"] is None
    m.accept_change(str(f)); m.run_once(now=3)             # accept the new content
    assert [a for a in m.alerts() if a["check_"] == "fim"][0]["resolved"] == 3


def test_ssh_sample_triggers():
    r = checks.ssh_log({"path": "samples/auth.log", "max_failed": 20})[0]
    assert r["value"] == 72 and not r["ok"] and r["detail"].startswith("203.0.113.50 (60)")


def test_host_checks_present():
    names = {r["check"] for r in checks.host({"cpu_load_per_core_max": 99, "memory_used_pct_max": 100, "disk_used_pct_max": 100})}
    assert "disk" in names
