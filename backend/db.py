"""SQLite persistence layer for ChronoTrace with SHA-256 chain-of-custody."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

DEFAULT_DB_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data",
    "chronotrace.db",
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def compute_sha256(payload: bytes | str) -> str:
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class Database:
    """Thread-safe lightweight SQLite wrapper for forensic cases & evidence."""

    def __init__(self, db_path: str | None = None) -> None:
        self.db_path = db_path or DEFAULT_DB_PATH
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        self._init_schema()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS cases (
                    id TEXT PRIMARY KEY,
                    code TEXT NOT NULL,
                    title TEXT NOT NULL,
                    suspect_name TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    home_location TEXT NOT NULL,
                    home_lat REAL NOT NULL,
                    home_lon REAL NOT NULL,
                    incident_time TEXT,
                    incident_location TEXT,
                    incident_lat REAL,
                    incident_lon REAL,
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    title TEXT NOT NULL,
                    content TEXT NOT NULL,
                    location_name TEXT,
                    lat REAL,
                    lon REAL,
                    confidence REAL NOT NULL DEFAULT 0.9,
                    reliability_tier TEXT NOT NULL DEFAULT 'HIGH',
                    is_alibi_claim INTEGER NOT NULL DEFAULT 0,
                    claim_category TEXT,
                    raw_payload TEXT,
                    source_file TEXT,
                    sha256_hash TEXT NOT NULL,
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_events_case_time
                    ON events(case_id, timestamp);

                CREATE TABLE IF NOT EXISTS notes (
                    id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL,
                    event_id TEXT,
                    author TEXT NOT NULL,
                    body TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'INFO',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS custody_log (
                    id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    artifact_name TEXT NOT NULL,
                    sha256_hash TEXT NOT NULL,
                    details TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
                );
                """
            )

    def _row_to_case(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "code": row["code"],
            "title": row["title"],
            "suspect_name": row["suspect_name"],
            "summary": row["summary"],
            "home_location": row["home_location"],
            "home_lat": row["home_lat"],
            "home_lon": row["home_lon"],
            "incident_time": row["incident_time"],
            "incident_location": row["incident_location"],
            "incident_lat": row["incident_lat"],
            "incident_lon": row["incident_lon"],
            "status": row["status"],
            "tags": json.loads(row["tags_json"] or "[]"),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _row_to_event(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "case_id": row["case_id"],
            "source_type": row["source_type"],
            "timestamp": row["timestamp"],
            "title": row["title"],
            "content": row["content"],
            "location_name": row["location_name"],
            "lat": row["lat"],
            "lon": row["lon"],
            "confidence": float(row["confidence"]),
            "reliability_tier": row["reliability_tier"],
            "is_alibi_claim": bool(row["is_alibi_claim"]),
            "claim_category": row["claim_category"],
            "raw_payload": row["raw_payload"],
            "source_file": row["source_file"],
            "sha256_hash": row["sha256_hash"],
            "metadata": json.loads(row["metadata_json"] or "{}"),
            "created_at": row["created_at"],
        }

    def list_cases(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT c.*,
                       (SELECT COUNT(*) FROM events e WHERE e.case_id = c.id) AS event_count
                FROM cases c
                ORDER BY c.code ASC, c.created_at DESC
                """
            ).fetchall()
            out = []
            for r in rows:
                item = self._row_to_case(r)
                item["event_count"] = r["event_count"]
                out.append(item)
            return out

    def get_case(self, case_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
            return self._row_to_case(row) if row else None

    def create_case(self, data: dict[str, Any]) -> dict[str, Any]:
        now = utc_now_iso()
        case_id = data.get("id") or f"case-{uuid.uuid4().hex[:8]}"
        code = data.get("code") or f"CT-{datetime.now().year}-{uuid.uuid4().hex[:3].upper()}"
        tags = data.get("tags") or []
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO cases (
                    id, code, title, suspect_name, summary,
                    home_location, home_lat, home_lon,
                    incident_time, incident_location, incident_lat, incident_lon,
                    status, tags_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case_id,
                    code,
                    data["title"],
                    data["suspect_name"],
                    data.get("summary", ""),
                    data.get("home_location", "Primary Residence"),
                    float(data.get("home_lat", 40.7484)),
                    float(data.get("home_lon", -73.9857)),
                    data.get("incident_time"),
                    data.get("incident_location"),
                    float(data["incident_lat"]) if data.get("incident_lat") is not None else None,
                    float(data["incident_lon"]) if data.get("incident_lon") is not None else None,
                    data.get("status", "ACTIVE"),
                    json.dumps(tags),
                    now,
                    now,
                ),
            )
            self._log_custody_conn(
                conn,
                case_id,
                "CASE_CREATED",
                code,
                compute_sha256(f"{case_id}|{code}|{now}"),
                f"Case '{data['title']}' initialized for suspect {data['suspect_name']}",
            )
        return self.get_case(case_id)  # type: ignore[return-value]

    def delete_case(self, case_id: str) -> bool:
        with self.connect() as conn:
            cur = conn.execute("DELETE FROM cases WHERE id = ?", (case_id,))
            return cur.rowcount > 0

    def list_events(self, case_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM events WHERE case_id = ? ORDER BY timestamp ASC, id ASC",
                (case_id,),
            ).fetchall()
            return [self._row_to_event(r) for r in rows]

    def add_events(
        self,
        case_id: str,
        events: list[dict[str, Any]],
        artifact_name: str = "manual-entry",
        action: str = "EVIDENCE_INGESTED",
    ) -> list[dict[str, Any]]:
        now = utc_now_iso()
        inserted_ids: list[str] = []
        with self.connect() as conn:
            exists = conn.execute("SELECT id FROM cases WHERE id = ?", (case_id,)).fetchone()
            if not exists:
                raise ValueError(f"Case not found: {case_id}")

            batch_hash_input = []
            for ev in events:
                ev_id = ev.get("id") or f"ev-{uuid.uuid4().hex[:10]}"
                raw = ev.get("raw_payload") or json.dumps(
                    {
                        "source_type": ev["source_type"],
                        "timestamp": ev["timestamp"],
                        "title": ev["title"],
                        "content": ev["content"],
                        "location_name": ev.get("location_name"),
                    },
                    sort_keys=True,
                )
                ev_hash = ev.get("sha256_hash") or compute_sha256(raw)
                batch_hash_input.append(ev_hash)
                conn.execute(
                    """
                    INSERT OR REPLACE INTO events (
                        id, case_id, source_type, timestamp, title, content,
                        location_name, lat, lon, confidence, reliability_tier,
                        is_alibi_claim, claim_category, raw_payload, source_file,
                        sha256_hash, metadata_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ev_id,
                        case_id,
                        str(ev["source_type"]).upper(),
                        ev["timestamp"],
                        ev["title"],
                        ev["content"],
                        ev.get("location_name"),
                        float(ev["lat"]) if ev.get("lat") is not None else None,
                        float(ev["lon"]) if ev.get("lon") is not None else None,
                        float(ev.get("confidence", 0.9)),
                        ev.get("reliability_tier", "HIGH"),
                        1 if ev.get("is_alibi_claim") else 0,
                        ev.get("claim_category"),
                        raw,
                        ev.get("source_file", artifact_name),
                        ev_hash,
                        json.dumps(ev.get("metadata") or {}),
                        now,
                    ),
                )
                inserted_ids.append(ev_id)

            conn.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now, case_id))
            self._log_custody_conn(
                conn,
                case_id,
                action,
                artifact_name,
                compute_sha256("|".join(batch_hash_input) or now),
                f"Ingested {len(events)} record(s) from {artifact_name}",
            )

        with self.connect() as conn:
            placeholders = ",".join("?" for _ in inserted_ids)
            rows = conn.execute(
                f"SELECT * FROM events WHERE id IN ({placeholders}) ORDER BY timestamp ASC",
                inserted_ids,
            ).fetchall()
            return [self._row_to_event(r) for r in rows]

    def delete_event(self, case_id: str, event_id: str) -> bool:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT title, sha256_hash FROM events WHERE id = ? AND case_id = ?",
                (event_id, case_id),
            ).fetchone()
            if not row:
                return False
            conn.execute("DELETE FROM events WHERE id = ? AND case_id = ?", (event_id, case_id))
            self._log_custody_conn(
                conn,
                case_id,
                "EVIDENCE_REMOVED",
                row["title"],
                row["sha256_hash"],
                f"Removed evidence item {event_id}",
            )
            conn.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (utc_now_iso(), case_id))
            return True

    def list_notes(self, case_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM notes WHERE case_id = ? ORDER BY created_at DESC",
                (case_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def add_note(
        self,
        case_id: str,
        body: str,
        author: str = "Lead Investigator",
        event_id: str | None = None,
        severity: str = "INFO",
    ) -> dict[str, Any]:
        note_id = f"note-{uuid.uuid4().hex[:8]}"
        now = utc_now_iso()
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO notes (id, case_id, event_id, author, body, severity, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (note_id, case_id, event_id, author, body, severity.upper(), now),
            )
            self._log_custody_conn(
                conn,
                case_id,
                "NOTE_ADDED",
                note_id,
                compute_sha256(f"{note_id}|{body}"),
                f"Investigator note ({severity.upper()}) added by {author}",
            )
            row = conn.execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()
            return dict(row)

    def list_custody(self, case_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM custody_log WHERE case_id = ? ORDER BY created_at DESC LIMIT 100",
                (case_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def _log_custody_conn(
        self,
        conn: sqlite3.Connection,
        case_id: str,
        action: str,
        artifact_name: str,
        sha256_hash: str,
        details: str,
    ) -> None:
        conn.execute(
            """
            INSERT INTO custody_log (id, case_id, action, artifact_name, sha256_hash, details, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (f"log-{uuid.uuid4().hex[:8]}", case_id, action, artifact_name, sha256_hash, details, utc_now_iso()),
        )

    def has_cases(self) -> bool:
        with self.connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS c FROM cases").fetchone()
            return bool(row and row["c"] > 0)
