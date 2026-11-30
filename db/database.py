import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "siem.db")


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_conn()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            source_ip TEXT,
            host TEXT,
            event_id INTEGER,
            user TEXT,
            type TEXT,
            source TEXT,
            raw TEXT
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            rule TEXT,
            severity TEXT,
            source_ip TEXT,
            user TEXT,
            description TEXT
        )
    """)
    conn.commit()
    conn.close()


def insert_log(log: dict):
    conn = get_conn()
    conn.execute(
        "INSERT INTO logs (timestamp, source_ip, host, event_id, user, type, source, raw) "
        "VALUES (:timestamp, :source_ip, :host, :event_id, :user, :type, :source, :raw)",
        log,
    )
    conn.commit()
    conn.close()


def insert_alert(alert: dict):
    conn = get_conn()
    conn.execute(
        "INSERT INTO alerts (timestamp, rule, severity, source_ip, user, description) "
        "VALUES (:timestamp, :rule, :severity, :source_ip, :user, :description)",
        alert,
    )
    conn.commit()
    conn.close()


if __name__ == "__main__":
    init_db()
    print("Database initialized:", DB_PATH)