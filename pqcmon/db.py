"""SQLite storage: endpoints, scans, and one observation per endpoint per scan.

Findings and regressions are not stored. They are derived by querying
observations, so there is never a stored verdict that can drift out of step
with the evidence it came from.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_DB = Path.home() / ".pqcmon" / "pqcmon.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS endpoints (
    id        INTEGER PRIMARY KEY,
    kind      TEXT NOT NULL CHECK (kind IN ('tls', 'ssh')),
    host      TEXT NOT NULL,
    port      INTEGER NOT NULL,
    label     TEXT,
    added_at  TEXT NOT NULL,
    active    INTEGER NOT NULL DEFAULT 1,
    UNIQUE (kind, host, port)
);

CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY,
    started_at  TEXT NOT NULL,
    finished_at TEXT
);

CREATE TABLE IF NOT EXISTS observations (
    id          INTEGER PRIMARY KEY,
    scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    endpoint_id INTEGER NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    observed_at TEXT NOT NULL,
    status      TEXT NOT NULL CHECK (status IN ('pq', 'classical', 'error')),
    group_name  TEXT,
    offered     TEXT,
    detail      TEXT,
    error       TEXT
);

CREATE INDEX IF NOT EXISTS idx_obs_endpoint ON observations (endpoint_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_obs_scan ON observations (scan_id);
"""


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect(path: Path | str | None = None) -> sqlite3.Connection:
    """Open the database, creating the file and schema if needed.

    Pass ':memory:' for tests.
    """
    if path is None:
        path = DEFAULT_DB
    if str(path) != ":memory:":
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    return conn


def add_endpoint(
    conn: sqlite3.Connection,
    kind: str,
    host: str,
    port: int | None = None,
    label: str | None = None,
) -> int:
    """Add an endpoint, or return the existing id if it is already tracked."""
    if kind not in ("tls", "ssh"):
        raise ValueError(f"kind must be 'tls' or 'ssh', got {kind!r}")
    if port is None:
        port = 443 if kind == "tls" else 22
    cur = conn.execute(
        "INSERT OR IGNORE INTO endpoints (kind, host, port, label, added_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (kind, host, port, label, utcnow()),
    )
    conn.commit()
    if cur.lastrowid:
        return cur.lastrowid
    row = conn.execute(
        "SELECT id FROM endpoints WHERE kind = ? AND host = ? AND port = ?",
        (kind, host, port),
    ).fetchone()
    return row["id"]


def active_endpoints(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM endpoints WHERE active = 1 ORDER BY kind, host, port"
    ).fetchall()


def start_scan(conn: sqlite3.Connection) -> int:
    cur = conn.execute("INSERT INTO scans (started_at) VALUES (?)", (utcnow(),))
    conn.commit()
    return cur.lastrowid


def finish_scan(conn: sqlite3.Connection, scan_id: int) -> None:
    conn.execute("UPDATE scans SET finished_at = ? WHERE id = ?", (utcnow(), scan_id))
    conn.commit()


def record(
    conn: sqlite3.Connection,
    scan_id: int,
    endpoint_id: int,
    status: str,
    group_name: str | None = None,
    offered: str | None = None,
    detail: str | None = None,
    error: str | None = None,
) -> int:
    cur = conn.execute(
        "INSERT INTO observations "
        "(scan_id, endpoint_id, observed_at, status, group_name, offered, detail, error) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (scan_id, endpoint_id, utcnow(), status, group_name, offered, detail, error),
    )
    conn.commit()
    return cur.lastrowid


def latest_observations(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    """The most recent observation for every active endpoint."""
    return conn.execute(
        """
        SELECT e.id AS endpoint_id, e.kind, e.host, e.port, e.label,
               o.status, o.group_name, o.offered, o.detail, o.error, o.observed_at
        FROM endpoints e
        JOIN observations o ON o.id = (
            SELECT id FROM observations
            WHERE endpoint_id = e.id ORDER BY id DESC LIMIT 1
        )
        WHERE e.active = 1
        ORDER BY e.kind, e.host, e.port
        """
    ).fetchall()


def history(conn: sqlite3.Connection, endpoint_id: int, limit: int = 50) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM observations WHERE endpoint_id = ? ORDER BY id DESC LIMIT ?",
        (endpoint_id, limit),
    ).fetchall()


def scan_observations(conn: sqlite3.Connection, scan_id: int) -> list[sqlite3.Row]:
    return conn.execute(
        """
        SELECT o.*, e.kind, e.host, e.port, e.label
        FROM observations o JOIN endpoints e ON e.id = o.endpoint_id
        WHERE o.scan_id = ? ORDER BY e.kind, e.host, e.port
        """,
        (scan_id,),
    ).fetchall()


def recent_scans(conn: sqlite3.Connection, limit: int = 20) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
