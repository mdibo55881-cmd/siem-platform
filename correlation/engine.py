import os
import sys
from collections import defaultdict, deque
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "db"))

from database import insert_alert

FAIL_THRESHOLD = 5        # failed attempts
WINDOW_SECONDS = 60       # within this many seconds
ESCALATION_WINDOW = 300   # after brute force, watch for privilege escalation this long

failed_attempts = defaultdict(deque)   # ip -> timestamps of failures
brute_force_ips = {}                   # ip -> time brute force was detected


def _to_ts(iso: str) -> float:
    return datetime.fromisoformat(iso).timestamp()


def _raise_alert(log, rule, severity, description):
    alert = {
        "timestamp": datetime.now().isoformat(),
        "rule": rule,
        "severity": severity,
        "source_ip": log["source_ip"],
        "user": log["user"],
        "description": description,
    }
    insert_alert(alert)
    print(f"[ALERT][{severity}] {rule} - {description}")
    return alert


def evaluate(log: dict):
    """Takes one parsed log and returns a list of alerts (possibly empty)."""
    alerts = []
    now = _to_ts(log["timestamp"])
    ip = log["source_ip"]

    # Rule 1: Brute force
    if log["event_id"] == 4625:
        q = failed_attempts[ip]
        q.append(now)
        while q and now - q[0] > WINDOW_SECONDS:
            q.popleft()
        if len(q) >= FAIL_THRESHOLD and ip not in brute_force_ips:
            brute_force_ips[ip] = now
            alerts.append(_raise_alert(
                log, "Brute Force", "High",
                f"{len(q)} failed logins from {ip} within {WINDOW_SECONDS}s"))

    # Rule 2: Multi-stage (brute force followed by privilege escalation)
    if log["event_id"] == 4672 and ip in brute_force_ips:
        if now - brute_force_ips[ip] <= ESCALATION_WINDOW:
            alerts.append(_raise_alert(
                log, "Brute Force + Privilege Escalation", "Critical",
                f"{ip} did brute force then privilege escalation as {log['user']}"))
            del brute_force_ips[ip]

    return alerts