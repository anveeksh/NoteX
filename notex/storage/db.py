from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

DB_PATH = Path(__file__).resolve().parents[2] / "notex.db"

SCHEMA = r"""
PRAGMA journal_mode=WAL;

CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    ts TEXT NOT NULL,
    host TEXT NOT NULL,
    source TEXT NOT NULL,
    event_type TEXT NOT NULL,
    src_ip TEXT,
    user TEXT,
    action TEXT,
    path TEXT,
    status INTEGER,
    raw TEXT,
    extra_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_src ON events(src_ip);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);

CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    ts_first TEXT NOT NULL,
    ts_last TEXT NOT NULL,
    severity TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    entity TEXT,
    count INTEGER NOT NULL,
    confidence REAL NOT NULL,
    summary TEXT NOT NULL,
    details_json TEXT,
    ts_bucket TEXT NOT NULL,
    UNIQUE(rule_id, entity, ts_bucket)
);

CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts_last);
CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts(rule_id);
"""

def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH.as_posix(), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

def init_db() -> None:
    conn = connect()
    try:
        conn.executescript(SCHEMA)
        conn.commit()
    finally:
        conn.close()

def reset_db() -> None:
    conn = connect()
    try:
        conn.execute("DELETE FROM events;")
        conn.execute("DELETE FROM alerts;")
        conn.commit()
    finally:
        conn.close()

def insert_events(rows: Iterable[Dict[str, Any]]) -> int:
    conn = connect()
    try:
        cur = conn.cursor()
        n = 0
        for r in rows:
            cur.execute(
                """INSERT OR IGNORE INTO events
                (id, ts, host, source, event_type, src_ip, user, action, path, status, raw, extra_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    r["id"], r["ts"], r.get("host","localhost"), r.get("source","unknown"), r.get("event_type","unknown"),
                    r.get("src_ip"), r.get("user"), r.get("action"), r.get("path"), r.get("status"),
                    r.get("raw"), r.get("extra_json")
                )
            )
            n += cur.rowcount
        conn.commit()
        return n
    finally:
        conn.close()

def query_events(where_sql: str = "", params: Tuple[Any, ...] = (), limit: int = 500) -> List[Dict[str, Any]]:
    conn = connect()
    try:
        sql = "SELECT * FROM events"
        if where_sql:
            sql += " WHERE " + where_sql
        sql += " ORDER BY ts DESC LIMIT ?"
        rows = conn.execute(sql, (*params, limit)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()

def count_events() -> int:
    conn = connect()
    try:
        return int(conn.execute("SELECT COUNT(*) AS c FROM events").fetchone()["c"])
    finally:
        conn.close()

def newest_event_ts() -> Optional[str]:
    conn = connect()
    try:
        row = conn.execute("SELECT ts FROM events ORDER BY ts DESC LIMIT 1").fetchone()
        return row["ts"] if row else None
    finally:
        conn.close()

def insert_alert(alert: Dict[str, Any]) -> bool:
    conn = connect()
    try:
        cur = conn.cursor()
        cur.execute(
            """INSERT OR IGNORE INTO alerts
            (id, ts_first, ts_last, severity, rule_id, entity, count, confidence, summary, details_json, ts_bucket)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                alert["id"], alert["ts_first"], alert["ts_last"], alert["severity"], alert["rule_id"],
                alert.get("entity"), int(alert["count"]), float(alert["confidence"]), alert["summary"],
                alert.get("details_json"), alert["ts_bucket"]
            )
        )
        conn.commit()
        return cur.rowcount == 1
    finally:
        conn.close()

def query_alerts(limit: int = 200) -> List[Dict[str, Any]]:
    conn = connect()
    try:
        rows = conn.execute("SELECT * FROM alerts ORDER BY ts_last DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()

def count_alerts() -> int:
    conn = connect()
    try:
        return int(conn.execute("SELECT COUNT(*) AS c FROM alerts").fetchone()["c"])
    finally:
        conn.close()
