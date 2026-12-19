"""SQLite persistence.

Privacy by design (KVKK): message *text* is never stored. We keep only the
risk result, a 64-bit similarity fingerprint and — for high-risk messages
only — a masked template where links, numbers and amounts are replaced
with placeholders, so campaigns can be tracked without personal data.
"""
from __future__ import annotations

import sqlite3
import threading
import time
from typing import Any, Iterable

SCHEMA = """
CREATE TABLE IF NOT EXISTS analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT, channel TEXT, risk REAL, level TEXT, category TEXT,
    tier TEXT, latency_ms REAL, campaign_id INTEGER, created_at REAL
);
CREATE TABLE IF NOT EXISTS feedback (
    analysis_id INTEGER, user_id TEXT, verdict TEXT, created_at REAL
);
CREATE TABLE IF NOT EXISTS number_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    number TEXT, reporter_id TEXT, category TEXT, channel TEXT, created_at REAL
);
CREATE INDEX IF NOT EXISTS ix_number_reports ON number_reports(number);
CREATE TABLE IF NOT EXISTS reporters (
    user_id TEXT PRIMARY KEY, trust REAL DEFAULT 0.5,
    confirmed INTEGER DEFAULT 0, rejected INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS domain_blocklist (
    domain TEXT PRIMARY KEY, source TEXT, created_at REAL
);
CREATE TABLE IF NOT EXISTS campaigns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT, template TEXT, category TEXT,
    first_seen REAL, last_seen REAL, hits INTEGER DEFAULT 0, confirmed INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS campaign_hits (
    campaign_id INTEGER, user_id TEXT, channel TEXT, reported INTEGER DEFAULT 0, created_at REAL
);
CREATE TABLE IF NOT EXISTS circles (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, created_at REAL
);
CREATE TABLE IF NOT EXISTS members (
    circle_id INTEGER, user_id TEXT, display_name TEXT, role TEXT,
    share_alerts INTEGER DEFAULT 1, allowlist TEXT DEFAULT '[]',
    PRIMARY KEY (circle_id, user_id)
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    circle_id INTEGER, recipient_id TEXT, subject_user_id TEXT,
    kind TEXT, message TEXT, created_at REAL, read INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS user_events (
    user_id TEXT, kind TEXT, created_at REAL
);
CREATE TABLE IF NOT EXISTS points (
    user_id TEXT, delta INTEGER, reason TEXT, status TEXT, ref TEXT, created_at REAL
);
CREATE TABLE IF NOT EXISTS quiz_answers (
    user_id TEXT, question_id TEXT, correct INTEGER, created_at REAL
);
"""


class Store:
    def __init__(self, path: str = ":memory:") -> None:
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def execute(self, sql: str, params: Iterable[Any] = ()) -> int:
        with self._lock:
            cur = self._conn.execute(sql, tuple(params))
            self._conn.commit()
            return cur.lastrowid

    def query(self, sql: str, params: Iterable[Any] = ()) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, tuple(params)).fetchall()]

    def one(self, sql: str, params: Iterable[Any] = ()) -> dict | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def event(self, user_id: str | None, kind: str) -> None:
        if user_id:
            self.execute("INSERT INTO user_events VALUES (?,?,?)", (user_id, kind, time.time()))

    def close(self) -> None:
        with self._lock:
            self._conn.close()
