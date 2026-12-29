"""SQLite persistence for incidents + audit log.

SQLite (stdlib) keeps M1 zero-install; the store interface is small enough
to swap for Postgres when multi-tenant scale-out happens (see ARCHITECTURE).
Incidents are stored as JSON documents; audit events as rows (append-only).
"""
from __future__ import annotations

import json
import sqlite3
import threading

from .models import AuditEvent, Incident


class Store:
    def __init__(self, path: str = ":memory:"):
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._lock = threading.Lock()
        with self._lock:
            self._db.executescript(
                """
                CREATE TABLE IF NOT EXISTS incidents(
                    id TEXT PRIMARY KEY, fingerprint TEXT, state TEXT,
                    service TEXT, doc TEXT);
                CREATE TABLE IF NOT EXISTS audit(
                    id TEXT PRIMARY KEY, incident_id TEXT, actor TEXT,
                    action TEXT, detail TEXT, ts REAL);
                """)
            self._db.commit()

    def save_incident(self, inc: Incident) -> None:
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO incidents VALUES (?,?,?,?,?)",
                (inc.id, inc.fingerprint, inc.state.value, inc.service,
                 json.dumps(inc.to_dict())))
            self._db.commit()

    def get_incident(self, incident_id: str) -> Incident | None:
        with self._lock:
            row = self._db.execute("SELECT doc FROM incidents WHERE id=?",
                                   (incident_id,)).fetchone()
        return Incident.from_dict(json.loads(row[0])) if row else None

    def list_incidents(self) -> list[Incident]:
        with self._lock:
            rows = self._db.execute(
                "SELECT doc FROM incidents ORDER BY rowid DESC").fetchall()
        return [Incident.from_dict(json.loads(r[0])) for r in rows]

    def seen_fingerprints(self) -> set[str]:
        with self._lock:
            rows = self._db.execute(
                "SELECT fingerprint FROM incidents WHERE fingerprint != ''"
            ).fetchall()
        return {r[0] for r in rows}

    def append_audit(self, events: list[AuditEvent]) -> None:
        with self._lock:
            self._db.executemany(
                "INSERT OR IGNORE INTO audit VALUES (?,?,?,?,?,?)",
                [(e.id, e.incident_id, e.actor, e.action, e.detail, e.timestamp)
                 for e in events])
            self._db.commit()

    def audit_for(self, incident_id: str) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT actor, action, detail, ts FROM audit "
                "WHERE incident_id=? ORDER BY ts, rowid", (incident_id,)).fetchall()
        return [{"actor": a, "action": b, "detail": d, "timestamp": t}
                for a, b, d, t in rows]
