from engine import evaluate
from datetime import datetime

def mk(eid, ip="10.0.0.5", user="admin"):
    return {"timestamp": datetime.now().isoformat(), "source_ip": ip,
            "host": "WIN-PC", "event_id": eid, "user": user,
            "type": "x", "source": "windows", "raw": ""}

for _ in range(5):
    evaluate(mk(4625))
evaluate(mk(4672))