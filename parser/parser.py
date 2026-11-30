import re
from datetime import datetime

# ---------- Linux Syslog ----------
# مثال: Nov 30 10:15:32 server1 sshd[1234]: Failed password for admin from 192.168.1.50 port 22 ssh2
SYSLOG_RE = re.compile(
    r'^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+'
    r'(?P<host>\S+)\s+(?P<proc>[\w\-/]+)(?:\[\d+\])?:\s+(?P<msg>.*)$'
)
FAILED_RE = re.compile(r'Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d\.]+)')
ACCEPTED_RE = re.compile(r'Accepted \w+ for (?P<user>\S+) from (?P<ip>[\d\.]+)')
SUDO_RE = re.compile(r'(?P<user>\S+)\s*:.*COMMAND=')


def parse_syslog(line: str, source_ip: str = "unknown"):
    m = SYSLOG_RE.match(line.strip())
    if not m:
        return None

    year = datetime.now().year
    ts = datetime.strptime(
        f"{year} {m['month']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S"
    ).isoformat()

    msg = m["msg"]
    event_id, event_type, user, ip = 0, "other", None, source_ip

    f = FAILED_RE.search(msg)
    a = ACCEPTED_RE.search(msg)
    s = SUDO_RE.search(msg)

    if f:
        event_id, event_type, user, ip = 4625, "failed_login", f["user"], f["ip"]
    elif a:
        event_id, event_type, user, ip = 4624, "successful_login", a["user"], a["ip"]
    elif s and m["proc"] == "sudo":
        event_id, event_type, user = 4672, "privilege_escalation", s["user"]

    return {
        "timestamp": ts,
        "source_ip": ip,
        "host": m["host"],
        "event_id": event_id,
        "user": user,
        "type": event_type,
        "source": "linux",
        "raw": line.strip(),
    }


# ---------- Windows Events ----------
WINDOWS_TYPES = {
    4624: "successful_login",
    4625: "failed_login",
    4672: "privilege_escalation",
}


def parse_windows(event: dict):
    """event dict مثال:
    {"EventID":4625,"TimeCreated":"2026-11-30T10:15:32","Computer":"WIN-PC",
     "TargetUserName":"admin","IpAddress":"192.168.1.50"}
    """
    try:
        eid = int(event["EventID"])
    except (KeyError, ValueError, TypeError):
        return None

    return {
        "timestamp": event.get("TimeCreated", datetime.now().isoformat()),
        "source_ip": event.get("IpAddress", "unknown"),
        "host": event.get("Computer", "unknown"),
        "event_id": eid,
        "user": event.get("TargetUserName"),
        "type": WINDOWS_TYPES.get(eid, "other"),
        "source": "windows",
        "raw": str(event),
    }
