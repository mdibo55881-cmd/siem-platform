import os
import sys
import socket
import threading

# عشان نقدر نستورد من parser و db
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "parser"))
sys.path.insert(0, os.path.join(ROOT, "db"))

from fastapi import FastAPI, Request
import uvicorn

from parser import parse_syslog, parse_windows
from database import init_db, insert_log

app = FastAPI(title="SIEM Collector")

SYSLOG_PORT = 5514
API_PORT = 8000


# ---------- Linux Syslog (UDP) ----------
def syslog_listener():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", SYSLOG_PORT))
    print(f"[+] Syslog listener on UDP {SYSLOG_PORT}")
    while True:
        data, addr = sock.recvfrom(4096)
        line = data.decode(errors="ignore").strip()
        log = parse_syslog(line, source_ip=addr[0])
        if log:
            insert_log(log)
            print("[syslog]", log["type"], log["source_ip"], log["user"])


# ---------- Windows Events (HTTP) ----------
@app.post("/ingest/windows")
async def ingest_windows(request: Request):
    event = await request.json()
    log = parse_windows(event)
    if not log:
        return {"status": "error", "detail": "invalid event"}
    insert_log(log)
    print("[windows]", log["type"], log["source_ip"], log["user"])
    return {"status": "ok"}


@app.get("/health")
def health():
    return {"status": "running"}


if __name__ == "__main__":
    init_db()
    threading.Thread(target=syslog_listener, daemon=True).start()
    uvicorn.run(app, host="0.0.0.0", port=API_PORT)