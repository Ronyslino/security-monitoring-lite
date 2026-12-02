"""CLI: python -m monitor            (run every interval, print alerts)
        python -m monitor once       (single pass)"""
import sys, time
from .engine import Monitor

m = Monitor()
while True:
    for r in m.run_once():
        print(f"  {'OK ' if r['ok'] else 'BAD'} {r['check']:7} {r['target']:22} {r['value']} {r['unit']}  {r['detail']}")
    if len(sys.argv) > 1 and sys.argv[1] == "once":
        break
    time.sleep(m.cfg["interval_seconds"])
